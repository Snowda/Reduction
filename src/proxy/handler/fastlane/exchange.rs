// One request on the raw data plane, in serve_request's order: admission, route + queue, the retry loop over
// backends, then the response. Every policy step is the hyper path's own function; only the I/O differs.
use std::mem::take;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use http::request::Parts;
use http::{Method, Response, StatusCode};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tracing::{debug, warn};

use super::super::admission::{AdmittedClient, RouteInfo, admit_peer, admit_route, reject_before_routing};
use super::super::selection::ResolvedRoute;
use super::super::attempt::{
	ForwardFailure, RequestCtx, RetryState, Selected, Skip, StatusRetry, handle_forward_error, record_reply,
	retry_on_status, select_and_gate,
};
use super::super::guards::{ConnPermitGuard, ResponseGuards};
use super::super::outcome::{Refusal, exhausted_error, record_completion};
use super::super::policy::{Reply, remaining_budget};
use super::super::state::ProxyState;
use super::client::{ClientIo, Disposition};
use super::deadline::Timers;
use super::fields::{ClientClose, is_valid_value};
use super::h2::{H2Template, attempt_head, forward_h2, relay_h2};
use super::local::write_refusal;
use super::relay::{RelayLimits, relay};
use super::request::{Plane, Replay, RequestFacts, Template};
use super::response::{RequestMethod, ResponseFacts};
use super::upstream::{Lane, forward_raw};
use crate::circuit::HalfOpenGuard;
use crate::config::BackendConfig;
use crate::error::{ReductionError, Result};
use crate::metrics::ActiveConnectionGuard;
use crate::proxy::pool::{H2Body, RawLease, Shard};
use crate::tls::PeerIdentity;
use crate::transport::ConnectAddr;

// What stays fixed for every request on one downstream connection.
pub struct ConnCtx<'a> {
	pub state: &'static ProxyState,
	pub peer: ConnectAddr,
	pub signal: &'a watch::Sender<()>,
	pub shard: Shard,
}

impl ConnCtx<'_> {
	// hyper's graceful shutdown turns keep-alive off, so a head written after the signal says close.
	fn closing(&self, requested: ClientClose) -> ClientClose {
		if requested == ClientClose::Close || self.signal.is_closed() {
			return ClientClose::Close;
		}
		return ClientClose::KeepAlive;
	}
}

// A request ready to forward: its facts, the upstream head templates, the buffered body and when its body read began.
pub struct Exchange<'r> {
	pub facts: RequestFacts,
	pub template: &'r mut Template,
	pub body: Bytes,
	pub start: Instant,
}

// How each attempt builds its upstream request on the route's plane.
enum Plan<'t> {
	H1 { template: &'t mut Vec<u8>, len: usize },
	H2 { template: &'t mut H2Template, method: Method },
}

// A backend response head, its body still to come.
enum Answer {
	H1(ResponseFacts),
	H2(Response<H2Body>),
}

impl Answer {
	fn status(&self) -> StatusCode {
		return match self {
			Self::H1(facts) => facts.status,
			Self::H2(response) => response.status(),
		};
	}

	fn reply(&self) -> Reply {
		return match self {
			Self::H1(facts) => Reply { status: facts.status, retry_after: facts.retry_after },
			Self::H2(response) => Reply::of(response.status(), response.headers()),
		};
	}
}

// What a forward leaves for the relay. serve_exchange owns it, so the lease stays in place from checkout to body end.
#[derive(Default)]
struct Slot {
	lease: Option<RawLease>,
	answer: Option<Answer>,
}

struct Admitted {
	start: Instant,
	client_ip: IpAddr,
	client_identity: Option<PeerIdentity>,
	active_conn: ActiveConnectionGuard,
	route: RouteInfo,
}

// How the attempts ended: the slot holds a response to relay (these are its per-attempt guards), or a refusal.
enum Outcome {
	Relay {
		conn: Option<ConnPermitGuard>,
		half_open: Option<HalfOpenGuard>,
	},
	Refused(Refusal),
}

// `start` is when the body read began, so the request deadline covers the body as on hyper's path.
fn admit(ctx: &ConnCtx<'_>, resolved: ResolvedRoute, start: Instant) -> std::result::Result<Admitted, Refusal> {
	let state: &'static ProxyState = ctx.state;
	let AdmittedClient {
		client_ip,
		client_identity,
		..
	} = admit_peer(state, Some(ctx.peer))?;
	let active_conn: ActiveConnectionGuard = state.metrics.connection_guard();
	if let Some(refusal) = reject_before_routing(state, client_ip, client_identity.as_ref()) {
		return Err(refusal);
	}
	let route: RouteInfo = admit_route(state, resolved, client_identity.as_ref(), start)?;
	return Ok(Admitted {
		start,
		client_ip,
		client_identity,
		active_conn,
		route,
	});
}

// The template plus this backend's Host and the body, in one buffer for one write.
fn finish_request(template: &mut Vec<u8>, template_len: usize, backend: &BackendConfig, body: &[u8]) -> Result<()> {
	if !is_valid_value(&backend.host) {
		return Err(ReductionError::Forward("invalid host header".into()));
	}
	template.truncate(template_len);
	template.extend_from_slice(b"host: ");
	template.extend_from_slice(backend.host.as_bytes());
	template.extend_from_slice(b"\r\n\r\n");
	template.extend_from_slice(body);
	return Ok(());
}

// Build this attempt's request for `backend` and forward it on the plan's plane.
async fn forward(
	state: &ProxyState,
	backend: &BackendConfig,
	(remaining, lane): (Duration, &mut Lane<'_, '_>),
	plan: &mut Plan<'_>,
	(body, method, is_last): (&Bytes, RequestMethod, bool),
	lease: &mut Option<RawLease>,
) -> Result<Answer> {
	return match plan {
		Plan::H1 { template, len } => {
			finish_request(template, *len, backend, body)?;
			Ok(Answer::H1(forward_raw(state, backend, (remaining, lane), (template.as_slice(), method), lease).await?))
		}
		Plan::H2 { template, method: verb } => {
			let head: Parts = attempt_head(template, verb, backend, is_last)?;
			Ok(Answer::H2(forward_h2(state, backend, (remaining, lane), head, body.clone()).await?))
		}
	};
}

// One forward on `selected`: Ok(Some) wins, Ok(None) retries, Err ends the loop with a refusal. A response held
// for a later attempt leaves the slot: only this retry path moves a lease.
async fn attempt_once(
	ctx: &RequestCtx<'_>,
	attempt: u32,
	(remaining, lane): (Duration, &mut Lane<'_, '_>),
	selected: Selected<'_>,
	(plan, body, method): (&mut Plan<'_>, &Bytes, RequestMethod),
	(slot, retry): (&mut Slot, &mut RetryState<Slot>),
) -> std::result::Result<Option<Outcome>, Refusal> {
	debug!(backend = selected.backend.id.as_str(), attempt, "forwarding request");
	let is_last: bool = attempt + 1 >= ctx.max_attempts;
	let request: (&Bytes, RequestMethod, bool) = (body, method, is_last);
	let answer: Answer = match forward(ctx.state, selected.backend, (remaining, lane), plan, request, &mut slot.lease).await {
		Ok(answer) => answer,
		Err(e) => {
			return match handle_forward_error(ctx, attempt, selected.backend, selected.sel_label, e, retry).await {
				ForwardFailure::Retry => Ok(None),
				ForwardFailure::Refuse(refusal) => Err(refusal),
			};
		}
	};
	let status: StatusCode = answer.status();
	let reply: Reply = answer.reply();
	slot.answer = Some(answer);
	let backend: &BackendConfig = selected.backend;
	if retry_on_status(ctx, attempt, backend, selected.sel_label, reply, &mut retry.failed_backends).await
		== StatusRetry::Retry
	{
		retry.last_response = Some(take(slot));
		return Ok(None);
	}
	record_reply(ctx, backend, reply);
	record_completion(ctx.state, ctx.start, status, ctx.backend_id.as_str());
	return Ok(Some(Outcome::Relay {
		conn: Some(selected.conn),
		half_open: selected.half_open,
	}));
}

async fn run_attempts(
	ctx: &RequestCtx<'_>,
	deadline: Instant,
	plan: &mut Plan<'_>,
	(body, method): (&Bytes, RequestMethod),
	lane: &mut Lane<'_, '_>,
	slot: &mut Slot,
) -> Outcome {
	let connect_budget: Duration = ctx.state.timeouts.connect.get();
	let mut retry: RetryState<Slot> = RetryState::default();
	for attempt in 0..ctx.max_attempts {
		let Some(remaining) = remaining_budget(deadline, connect_budget) else {
			warn!(attempt, "retry budget exhausted");
			break;
		};
		let selected: Selected<'_> = match select_and_gate(ctx, attempt, &mut retry) {
			Ok(selected) => selected,
			Err(Skip::Break) => break,
			Err(Skip::Continue) => continue,
			Err(Skip::Refuse(refusal)) => return Outcome::Refused(refusal),
		};
		let request: (&mut Plan<'_>, &Bytes, RequestMethod) = (&mut *plan, body, method);
		match attempt_once(ctx, attempt, (remaining, &mut *lane), selected, request, (&mut *slot, &mut retry)).await {
			Ok(Some(outcome)) => return outcome,
			Ok(None) => {}
			Err(refusal) => return Outcome::Refused(refusal),
		}
	}
	if let Some(Slot { lease, answer: Some(answer) }) = retry.last_response {
		record_completion(ctx.state, ctx.start, answer.status(), ctx.backend_id.as_str());
		*slot = Slot { lease, answer: Some(answer) };
		return Outcome::Relay {
			conn: None,
			half_open: None,
		};
	}
	return Outcome::Refused(exhausted_error(
		ctx.state,
		ctx.start,
		ctx.backend_id.as_str(),
		retry.last_error,
	));
}

pub async fn serve_exchange<IO: AsyncRead + AsyncWrite + Unpin>(
	client: &mut ClientIo<IO>,
	ctx: &ConnCtx<'_>,
	exchange: Exchange<'_>,
	timers: &mut Timers<'_>,
) -> Disposition {
	let Exchange {
		facts,
		template,
		body,
		start,
	} = exchange;
	let RequestFacts {
		method: request_method,
		client_close: requested,
		replay,
		route: resolved,
		plane,
		..
	} = facts;
	let method: RequestMethod = if request_method == Method::HEAD {
		RequestMethod::Head
	} else {
		RequestMethod::Other
	};
	let admitted: Admitted = match admit(ctx, resolved, start) {
		Ok(admitted) => admitted,
		Err(refusal) => return write_refusal(client, refusal, method, ctx.closing(requested)).await,
	};
	let state: &'static ProxyState = ctx.state;
	let max_attempts: u32 = match replay {
		Replay::Permitted => state.retry_config.max_retries + 1,
		Replay::Once => 1,
	};
	let RouteInfo {
		backend_id,
		pool,
		key,
		request_timeout,
		response_idle_timeout,
		queue_permit,
		queue_guard,
	} = admitted.route;
	let req_ctx: RequestCtx<'_> = RequestCtx {
		state,
		pool: &pool,
		client_ip: admitted.client_ip,
		client_identity: admitted.client_identity,
		backend_id,
		start: admitted.start,
		max_attempts,
		key,
	};
	let deadline: Instant = admitted.start + request_timeout;
	let mut lane: Lane<'_, '_> = Lane {
		shard: ctx.shard,
		deadline: &mut timers.request,
	};
	let mut plan: Plan<'_> = match plane {
		Plane::H1 => Plan::H1 {
			len: template.h1.len(),
			template: &mut template.h1,
		},
		Plane::H2 => Plan::H2 {
			template: &mut template.h2,
			method: request_method,
		},
	};
	let mut slot: Slot = Slot::default();
	let outcome: Outcome = run_attempts(&req_ctx, deadline, &mut plan, (&body, method), &mut lane, &mut slot).await;
	let (conn, half_open): (Option<ConnPermitGuard>, Option<HalfOpenGuard>) = match outcome {
		Outcome::Relay { conn, half_open } => (conn, half_open),
		Outcome::Refused(refusal) => {
			drop((admitted.active_conn, queue_guard, queue_permit));
			return write_refusal(client, refusal, method, ctx.closing(requested)).await;
		}
	};
	let guards: ResponseGuards = ResponseGuards {
		_active_conn: admitted.active_conn,
		_queue_depth: queue_guard,
		_queue_permit: queue_permit,
		_conn: conn,
		_half_open: half_open,
	};
	let limits: RelayLimits = RelayLimits {
		idle_timeout: response_idle_timeout,
		max_body_bytes: u64::from(state.proxy_config.max_response_body_bytes),
	};
	let terms: (ClientClose, RelayLimits) = (ctx.closing(requested), limits);
	let disposition: Disposition = match slot.answer.take() {
		Some(Answer::H1(facts)) => relay(client, &mut slot.lease, facts, terms, &mut timers.idle).await,
		Some(Answer::H2(response)) => relay_h2(client, response, method, terms, &mut timers.idle).await,
		None => Disposition::Close,
	};
	drop(guards);
	return disposition;
}

#[cfg(test)]
mod tests {
	use std::net::SocketAddr;
	use std::num::NonZeroU32;
	use std::result::Result;

	use ahash::AHashSet;
	use arrayvec::ArrayString;
	use ipnet::IpNet;

	use super::super::testutil::{
		BACKEND_ID, Backend, Drive, Ending, Greeting, KEEP_ALIVE_READ, PEER, Run, backend_config, drive, drive_with, refused_addr,
		routed, spawn_backend, state, state_with, status_lines,
	};
	use super::*;
	use crate::acl::AccessControl;
	use crate::config::{CircuitBreakerConfig, DeviceIdSource, HttpAuthzEntry, MAX_BACKEND_ID_LEN, RetryConfig};
	use crate::error::Result as ReductionResult;
	use crate::proxy::handler::{ReloadableState, TestProxyStateParams};
	use crate::proxy::http_authz::HttpAuthz;
	use crate::test_support::{generate_ca, generate_signed_uid_cert};
	use crate::test_support::Fail;

	const RETRIES: u32 = 2;
	const GET_UNAVAILABLE: &[u8] = b"GET /unavailable HTTP/1.1\r\n\r\n";
	const POST_UNAVAILABLE: &[u8] = b"POST /unavailable HTTP/1.1\r\nContent-Length: 1\r\n\r\nx";
	const GET: &[u8] = b"GET / HTTP/1.1\r\n\r\n";
	const LISTED: &str = "metrics-feed.molt";

	fn with_retries(params: TestProxyStateParams) -> TestProxyStateParams {
		return TestProxyStateParams {
			retry_config: RetryConfig {
				max_retries: RETRIES,
				..params.retry_config
			},
			..params
		};
	}

	// The breaker opens on the first failure, so every later attempt finds its only backend skipped.
	fn trips_at_once(params: TestProxyStateParams) -> TestProxyStateParams {
		return TestProxyStateParams {
			circuit_breaker_config: CircuitBreakerConfig {
				failure_threshold: NonZeroU32::MIN,
				..params.circuit_breaker_config
			},
			..with_retries(params)
		};
	}

	#[test]
	fn closing_follows_the_request_then_the_shutdown_signal() -> Result<(), Fail> {
		let state: &'static ProxyState = state(PEER.0)?;
		let (signal, receiver) = watch::channel(());
		let ctx: ConnCtx<'_> = ConnCtx {
			state,
			peer: PEER,
			signal: &signal,
			shard: Shard::FIRST,
		};
		assert_eq!(ctx.closing(ClientClose::KeepAlive), ClientClose::KeepAlive);
		assert_eq!(ctx.closing(ClientClose::Close), ClientClose::Close, "the client's close always wins");
		drop(receiver);
		assert_eq!(ctx.closing(ClientClose::KeepAlive), ClientClose::Close, "after the signal keep-alive is off");
		return Ok(());
	}

	#[test]
	fn finish_request_replaces_the_previous_host_and_body() -> Result<(), Fail> {
		let mut template: Vec<u8> = b"GET / HTTP/1.1\r\n".to_vec();
		let len: usize = template.len();
		let first: BackendConfig = backend_config(PEER.0)?.with_host("one").map_err(|err| fail!("{err:?}"))?;
		let second: BackendConfig = backend_config(PEER.0)?.with_host("two").map_err(|err| fail!("{err:?}"))?;
		finish_request(&mut template, len, &first, b"body-1").map_err(|err| fail!("{err:?}"))?;
		finish_request(&mut template, len, &second, b"b2").map_err(|err| fail!("{err:?}"))?;
		assert_eq!(template, b"GET / HTTP/1.1\r\nhost: two\r\n\r\nb2", "each attempt rewrites from the template");
		let bad: BackendConfig = backend_config(PEER.0)?.with_host("bad\u{1}host").map_err(|err| fail!("{err:?}"))?;
		let refused: ReductionResult<()> = finish_request(&mut template, len, &bad, b"");
		assert!(matches!(refused, Err(ReductionError::Forward(_))), "{refused:?}");
		assert!(template.ends_with(b"b2"), "a refused host leaves the buffer untouched");
		return Ok(());
	}

	#[tokio::test]
	async fn a_denied_peer_is_answered_locally_without_a_backend_attempt() -> Result<(), Fail> {
		let mut backend: Backend = spawn_backend(Greeting::Serve).await?;
		let deny: IpNet = "127.0.0.0/8".parse().map_err(|err| fail!("{err:?}"))?;
		let state: &'static ProxyState = state_with(backend.addr, |params: TestProxyStateParams| {
			return TestProxyStateParams {
				reloadable: ReloadableState {
					acl: AccessControl::new(vec![], vec![deny]),
					..params.reloadable
				},
				..params
			};
		})?;
		let run: Run = drive(state, b"GET / HTTP/1.1\r\n\r\n").await?;
		let text: String = run.text();
		assert_eq!(status_lines(&text), ["HTTP/1.1 403 Forbidden"], "{text}");
		assert_eq!(run.ending, Ending::Open, "a local answer keeps the connection");
		assert!(backend.take_requests().is_empty());
		return Ok(());
	}

	// The fast path takes the same gate as hyper's: the backend sees only the listed caller.
	#[tokio::test]
	async fn a_listed_backend_refuses_every_other_caller_without_a_backend_attempt() -> Result<(), Fail> {
		let mut backend: Backend = spawn_backend(Greeting::Serve).await?;
		let backend_id: ArrayString<MAX_BACKEND_ID_LEN> = ArrayString::from(BACKEND_ID).map_err(|err| fail!("{err:?}"))?;
		let entry: HttpAuthzEntry = HttpAuthzEntry {
			backend_id,
			allowed_cns: vec![ArrayString::from(LISTED).map_err(|err| fail!("{err:?}"))?],
			allowed_spkis: Vec::new(),
		};
		let targets: AHashSet<ArrayString<MAX_BACKEND_ID_LEN>> = [backend_id].into_iter().collect();
		let http_authz: HttpAuthz = HttpAuthz::new(&[entry], &targets).map_err(|err| fail!("{err:?}"))?;
		let state: &'static ProxyState = state_with(backend.addr, |params: TestProxyStateParams| {
			return TestProxyStateParams { http_authz, ..params };
		})?;
		let as_peer = |name: &str| -> Result<ConnectAddr, Fail> {
			return Ok(ConnectAddr(PEER.0, Some(PeerIdentity::from_cn_for_test(name, [9u8; 32])?)));
		};

		let device: Run = drive_with(state, Drive { peer: as_peer("edge-device-0042")?, ..Drive::new(GET) }).await?;
		let text: String = device.text();
		assert_eq!(status_lines(&text), ["HTTP/1.1 403 Forbidden"], "{text}");
		assert!(text.ends_with("caller not admitted to this backend"), "{text}");
		let anonymous: Run = drive(state, GET).await?;
		assert_eq!(status_lines(&anonymous.text()), ["HTTP/1.1 403 Forbidden"], "{}", anonymous.text());
		assert!(backend.take_requests().is_empty(), "a refused caller never reaches the backend");

		let listed: Run = drive_with(state, Drive { peer: as_peer(LISTED)?, ..Drive::new(GET) }).await?;
		assert_eq!(status_lines(&listed.text()), ["HTTP/1.1 200 OK"], "{}", listed.text());
		assert_eq!(backend.take_requests().len(), 1, "only the failed check kept the others out");
		return Ok(());
	}

	// The fast path holds a CN-only leaf to its list under `uid`. `BACKEND_ID` has no entry, so it is open to devices.
	#[tokio::test]
	async fn under_uid_a_cn_only_leaf_gets_no_open_backend_without_a_backend_attempt() -> Result<(), Fail> {
		let mut backend: Backend = spawn_backend(Greeting::Serve).await?;
		let elsewhere: ArrayString<MAX_BACKEND_ID_LEN> = ArrayString::from("elsewhere").map_err(|err| fail!("{err:?}"))?;
		let entry: HttpAuthzEntry = HttpAuthzEntry {
			backend_id: elsewhere,
			allowed_cns: vec![ArrayString::from(LISTED).map_err(|err| fail!("{err:?}"))?],
			allowed_spkis: Vec::new(),
		};
		let targets: AHashSet<ArrayString<MAX_BACKEND_ID_LEN>> = [elsewhere].into_iter().collect();
		let http_authz: HttpAuthz = HttpAuthz::new(&[entry], &targets).map_err(|err| fail!("{err:?}"))?;
		let state: &'static ProxyState = state_with(backend.addr, |params: TestProxyStateParams| {
			return TestProxyStateParams { http_authz, device_id_source: DeviceIdSource::Uid, ..params };
		})?;
		let as_peer = |identity: PeerIdentity| -> ConnectAddr {
			return ConnectAddr(PEER.0, Some(identity));
		};

		let listed: PeerIdentity = PeerIdentity::from_cn_for_test(LISTED, [9u8; 32])?;
		let service: Run = drive_with(state, Drive { peer: as_peer(listed), ..Drive::new(GET) }).await?;
		assert!(service.text().ends_with("caller not admitted to this backend"), "{}", service.text());
		let unlisted: PeerIdentity = PeerIdentity::from_cn_for_test("edge-device-0042", [8u8; 32])?;
		let old_device: Run = drive_with(state, Drive { peer: as_peer(unlisted), ..Drive::new(GET) }).await?;
		assert!(old_device.text().ends_with("client certificate lacks a uid attribute"), "{}", old_device.text());
		assert!(backend.take_requests().is_empty(), "a refused leaf never reaches the backend");

		let ca = generate_ca()?;
		let leaf = generate_signed_uid_cert(&ca, "edge-device-0042", "edge-device-0042", vec![])?;
		let bound: PeerIdentity = PeerIdentity::from_leaf_der(leaf.cert.der()).map_err(|err| fail!("{err:?}"))?;
		let device: Run = drive_with(state, Drive { peer: as_peer(bound), ..Drive::new(GET) }).await?;
		assert_eq!(status_lines(&device.text()), ["HTTP/1.1 200 OK"], "{}", device.text());
		assert_eq!(backend.take_requests().len(), 1, "only the missing `uid` kept the others out");
		return Ok(());
	}

	#[tokio::test]
	async fn a_draining_proxy_answers_503_and_honours_connection_close() -> Result<(), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		state.shutdown.cancel();
		let run: Run = drive(state, b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n").await?;
		let text: String = run.text();
		assert_eq!(status_lines(&text), ["HTTP/1.1 503 Service Unavailable"], "{text}");
		assert!(text.contains("\r\nretry-after: 5\r\n") && text.contains("\r\nconnection: close\r\n"), "{text}");
		assert!(text.ends_with("server is shutting down"), "{text}");
		assert_eq!(run.ending, Ending::Closed);
		let head: Run = drive(state, b"HEAD / HTTP/1.1\r\n\r\n").await?;
		assert!(head.text().ends_with("\r\n\r\n"), "a HEAD answer has no body: {}", head.text());
		return Ok(());
	}

	#[tokio::test]
	async fn a_retryable_status_is_retried_up_to_max_attempts() -> Result<(), Fail> {
		let mut backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state_with(backend.addr, with_retries)?;
		let run: Run = drive(state, GET_UNAVAILABLE).await?;
		let text: String = run.text();
		assert_eq!(status_lines(&text), ["HTTP/1.1 503 Service Unavailable"], "{text}");
		assert!(text.ends_with("busy"), "the final attempt's response is relayed: {text}");
		assert_eq!(backend.take_requests().len(), 1 + RETRIES as usize);
		return Ok(());
	}

	#[tokio::test]
	async fn a_post_is_retried_only_with_an_idempotency_key() -> Result<(), Fail> {
		let mut backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state_with(backend.addr, with_retries)?;
		let once: Run = drive(state, POST_UNAVAILABLE).await?;
		assert!(once.text().ends_with("busy"), "{}", once.text());
		assert_eq!(backend.take_requests().len(), 1, "a POST without a key is sent once");
		let keyed: Run = drive(state, b"POST /unavailable HTTP/1.1\r\nIdempotency-Key: k\r\nContent-Length: 1\r\n\r\nx").await?;
		assert!(keyed.text().ends_with("busy"), "{}", keyed.text());
		let sent: Vec<Vec<u8>> = backend.take_requests();
		assert_eq!(sent.len(), 1 + RETRIES as usize, "a keyed POST may be replayed");
		assert!(sent.iter().all(|raw: &Vec<u8>| raw.ends_with(b"\r\n\r\nx")), "every replay carries the body");
		return Ok(());
	}

	#[tokio::test]
	async fn an_open_breaker_after_a_retryable_status_relays_that_status() -> Result<(), Fail> {
		let mut backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state_with(backend.addr, trips_at_once)?;
		let run: Run = drive(state, GET_UNAVAILABLE).await?;
		assert!(run.text().ends_with("busy"), "{}", run.text());
		assert_eq!(backend.take_requests().len(), 1, "the open breaker skips the later attempts");
		return Ok(());
	}

	#[tokio::test]
	async fn an_unreachable_backend_is_a_502_after_every_attempt() -> Result<(), Fail> {
		let addr: SocketAddr = refused_addr().await?;
		// Windows answers a refused loopback connect only after its SYN retries, close to a second.
		let request: Drive<'_> = Drive {
			window: KEEP_ALIVE_READ,
			..Drive::new(b"GET / HTTP/1.1\r\n\r\n")
		};
		let retried: &'static ProxyState = state_with(addr, with_retries)?;
		let run: Run = drive_with(retried, request).await?;
		assert_eq!(status_lines(&run.text()), ["HTTP/1.1 502 Bad Gateway"], "{}", run.text());
		assert_eq!(run.ending, Ending::Open);
		// With the breaker open after the first miss the loop runs out of attempts instead.
		let tripped: &'static ProxyState = state_with(addr, trips_at_once)?;
		let exhausted: Run = drive_with(
			tripped,
			Drive {
				window: KEEP_ALIVE_READ,
				..Drive::new(b"GET / HTTP/1.1\r\n\r\n")
			},
		)
		.await?;
		assert_eq!(status_lines(&exhausted.text()), ["HTTP/1.1 502 Bad Gateway"], "{}", exhausted.text());
		assert!(exhausted.text().ends_with("backend error"), "{}", exhausted.text());
		return Ok(());
	}

	#[tokio::test]
	async fn an_invalid_backend_host_is_never_dialed() -> Result<(), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let reloadable: ReloadableState = routed(vec![backend_config(backend.addr)?.with_host("bad\u{1}host").map_err(|err| fail!("{err:?}"))?])?;
		let state: &'static ProxyState = state_with(backend.addr, move |params: TestProxyStateParams| {
			return TestProxyStateParams { reloadable, ..params };
		})?;
		let run: Run = drive(state, b"GET / HTTP/1.1\r\n\r\n").await?;
		assert_eq!(status_lines(&run.text()), ["HTTP/1.1 502 Bad Gateway"], "{}", run.text());
		assert_eq!(backend.accepted(), 0, "no connection is made for a host the proxy cannot write");
		return Ok(());
	}

	#[tokio::test]
	async fn a_response_with_a_bad_length_is_a_502() -> Result<(), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let run: Run = drive(state, b"GET /bad HTTP/1.1\r\n\r\n").await?;
		assert_eq!(status_lines(&run.text()), ["HTTP/1.1 502 Bad Gateway"], "{}", run.text());
		assert_eq!(state.conn_pool.pooled_raw_h1_conns(&backend.addr), 0, "the broken upstream is not pooled");
		return Ok(());
	}
}
