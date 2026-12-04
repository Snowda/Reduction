// Classify a downstream request head for the raw data plane and write its upstream head template in place.
// Anything this path does not reproduce exactly goes to hyper untouched, so hyper stays the oracle for it.
use http::{HeaderMap, Method};

use super::fields::{ClientClose, MAX_HEADERS, PeerFields, has_token, is_hop_by_hop, is_nominated, is_proxy_owned, parse_digits};
use super::h2::{H2Template, write_h2_template};
use super::super::headers::HEADER_IDEMPOTENCY_KEY;
use super::super::policy::is_idempotent_method;
use super::super::selection::{Resolution, ResolvedRoute};
use super::super::split::{Caller, count_offer, resolve_request};
use super::super::state::ProxyState;
use crate::balancer::BackendPool;
use crate::config::{BackendConfig, BackendProtocol, TransportKind};
use crate::proxy::pool::ConnPool;
use crate::transport::ConnectAddr;

// httparse's minor version for HTTP/1.1.
const HTTP_11_MINOR: u8 = 1;
// Request bodies this path buffers whole; larger ones keep hyper's streaming path.
pub const BODY_LIMIT: u64 = 64 * 1024;
const MAX_TARGET_LEN: usize = 8 * 1024;

// Whether a failed attempt may resend the body (policy::is_retry_permitted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replay {
	Permitted,
	Once,
}

// The upstream protocol every member of a route's pool speaks, so the raw plane knows which head to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plane {
	H1,
	H2,
}

// The upstream heads a connection rewrites in place, one per plane.
#[derive(Default)]
pub struct Template {
	pub h1: Vec<u8>,
	pub h2: H2Template,
}

pub struct RequestFacts {
	pub method: Method,
	pub head_len: usize,
	pub body_len: usize,
	pub client_close: ClientClose,
	pub replay: Replay,
	pub route: ResolvedRoute,
	pub plane: Plane,
}

// Why `classify` has no facts yet: the head is still partial, or hyper serves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotReady {
	Partial,
	Handoff,
}

pub struct ClassifyInput<'a> {
	pub state: &'a ProxyState,
	pub listener: Option<&'a str>,
	// The connection's address and identity: a split picks its variant from them, as on hyper's path.
	pub peer: ConnectAddr,
	// The connection's client address and identity fields for an HTTP/2 upstream. HTTP/1.1 heads write them from `peer`.
	pub peer_headers: &'a HeaderMap,
}

// Framing facts of the request fields; None when a field needs hyper (transfer coding, upgrade, expect, ...).
struct FieldFacts {
	body_len: u64,
	client_close: ClientClose,
	has_idempotency_key: bool,
}

// Origin-form targets made only of unreserved, sub-delim and pchar bytes: http::Uri accepts all of them
// verbatim, so forwarding the bytes equals re-encoding the parsed URI. A fragment or anything else goes to hyper.
fn is_plain_origin_form(target: &str) -> bool {
	return target.starts_with('/')
		&& target.len() <= MAX_TARGET_LEN
		&& target
			.bytes()
			.all(|b: u8| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?%".contains(&b));
}

fn scan_fields(fields: &[httparse::Header<'_>]) -> Option<FieldFacts> {
	let mut facts: FieldFacts = FieldFacts {
		body_len: 0,
		client_close: ClientClose::KeepAlive,
		has_idempotency_key: false,
	};
	let mut seen_length: bool = false;
	let mut seen_key: bool = false;
	for field in fields {
		let name: &str = field.name;
		if ["transfer-encoding", "upgrade", "expect"]
			.iter()
			.any(|refused: &&str| name.eq_ignore_ascii_case(refused))
		{
			return None;
		}
		if name.eq_ignore_ascii_case("content-length") {
			if seen_length {
				return None;
			}
			seen_length = true;
			facts.body_len = parse_digits(field.value)?;
		} else if name.eq_ignore_ascii_case("connection") && has_token(field.value, "close") {
			facts.client_close = ClientClose::Close;
		} else if name.eq_ignore_ascii_case(HEADER_IDEMPOTENCY_KEY.as_str()) && !seen_key {
			seen_key = true;
			facts.has_idempotency_key = !field.value.is_empty();
		}
	}
	return Some(facts);
}

fn uses_tls_h2(backend: &BackendConfig) -> bool {
	return backend.transport == TransportKind::Tcp
		&& !backend.scheme.is_plaintext()
		&& backend.protocol == BackendProtocol::H2;
}

// Every member must take one raw path: TLS HTTP/1.1 keep-alive or TLS HTTP/2, not wakeable, not behind a tunnel.
// An inject_header goes to hyper: the head template is per pool, and that header is per backend.
fn pool_plane(pool: &BackendPool, conn_pool: &ConnPool) -> Option<Plane> {
	let is_direct: bool = pool.backends.iter().all(|backend: &BackendConfig| {
		return !backend.is_wakeable
			&& backend.inject_header.is_none()
			&& !conn_pool
				.tunnel_registry()
				.is_some_and(|registry| registry.is_tunnel_backend(backend.id.as_str()));
	});
	if !is_direct {
		return None;
	}
	if pool.backends.iter().all(BackendConfig::uses_h1_keepalive) {
		return Some(Plane::H1);
	}
	if pool.backends.iter().all(uses_tls_h2) {
		return Some(Plane::H2);
	}
	return None;
}

// The upstream head up to (not including) Host and the blank line, which each attempt appends for its backend.
fn write_template(method: &str, target: &str, fields: &[httparse::Header<'_>], peer_fields: &PeerFields, out: &mut Vec<u8>) {
	out.clear();
	out.extend_from_slice(method.as_bytes());
	out.push(b' ');
	out.extend_from_slice(target.as_bytes());
	out.extend_from_slice(b" HTTP/1.1\r\n");
	fields
		.iter()
		.filter(|field: &&httparse::Header<'_>| {
			return !is_hop_by_hop(field.name) && !is_proxy_owned(field.name) && !is_nominated(field.name, fields);
		})
		.for_each(|field: &httparse::Header<'_>| {
			out.extend_from_slice(field.name.as_bytes());
			out.extend_from_slice(b": ");
			out.extend_from_slice(field.value);
			out.extend_from_slice(b"\r\n");
		});
	peer_fields.write_lines(out);
}

// Parse `buf`'s head. `Ok` leaves the upstream template in `template`. Nothing here has side effects,
// so a `Handoff` lets hyper serve the same bytes as if the raw path never looked.
pub fn classify(buf: &[u8], input: &ClassifyInput<'_>, template: &mut Template) -> Result<RequestFacts, NotReady> {
	let mut fields: [httparse::Header<'_>; MAX_HEADERS] = [httparse::EMPTY_HEADER; MAX_HEADERS];
	let mut req: httparse::Request<'_, '_> = httparse::Request::new(&mut fields);
	let head_len: usize = match req.parse(buf) {
		Ok(httparse::Status::Complete(len)) => len,
		Ok(httparse::Status::Partial) => return Err(NotReady::Partial),
		Err(_) => return Err(NotReady::Handoff),
	};
	let (Some(method_text), Some(target), Some(HTTP_11_MINOR)) = (req.method, req.path, req.version) else {
		return Err(NotReady::Handoff);
	};
	let Ok(method) = Method::from_bytes(method_text.as_bytes()) else {
		return Err(NotReady::Handoff);
	};
	if method == Method::CONNECT || !is_plain_origin_form(target) {
		return Err(NotReady::Handoff);
	}
	let Some(facts) = scan_fields(req.headers) else {
		return Err(NotReady::Handoff);
	};
	let body_limit: u64 = BODY_LIMIT.min(u64::from(input.state.proxy_config.max_request_body_bytes));
	if facts.body_len > body_limit {
		return Err(NotReady::Handoff);
	}
	let path: &str = target.split_once('?').map_or(target, |(path, _)| path);
	let caller: Caller<'_> = Caller {
		identity: input.peer.1.as_ref(),
		ip: input.peer.0.ip(),
	};
	let Resolution { route: Ok(route), offer } = resolve_request(input.state, input.listener, path, caller) else {
		return Err(NotReady::Handoff);
	};
	let Some(plane) = pool_plane(&route.pool, &input.state.conn_pool) else {
		return Err(NotReady::Handoff);
	};
	let Ok(body_len) = usize::try_from(facts.body_len) else {
		return Err(NotReady::Handoff);
	};
	match plane {
		// Built for each request, so the connection's future does not hold it.
		Plane::H1 => {
			let Some(peer_fields) = PeerFields::new(input.peer) else {
				return Err(NotReady::Handoff);
			};
			write_template(method_text, target, req.headers, &peer_fields, &mut template.h1);
		}
		Plane::H2 => {
			if write_h2_template(target, req.headers, input.peer_headers, &mut template.h2).is_none() {
				return Err(NotReady::Handoff);
			}
		}
	}
	let replay: Replay = if is_idempotent_method(&method) || facts.has_idempotency_key {
		Replay::Permitted
	} else {
		Replay::Once
	};
	// Ok is final: this lane serves the request, and hyper never resolves it again.
	count_offer(input.state, offer.as_ref());
	return Ok(RequestFacts {
		method,
		head_len,
		body_len,
		client_close: facts.client_close,
		replay,
		route,
		plane,
	});
}

#[cfg(test)]
mod tests {
	use std::net::SocketAddr;

	use ahash::AHashMap;
	use arrayvec::ArrayString;

	use super::super::fields::PeerFields;
	use super::super::testutil::{PEER, backend_config, state_with};
	use super::super::super::selection::resolve_backend_pool;
	use super::*;
	use crate::acl::AccessControl;
	use crate::config::{
		BackendScheme, InjectHeader, MAX_BACKEND_ID_LEN, MAX_COMMON_NAME_LEN, RouteConfig, SplitTarget, Stickiness,
	};
	use crate::proxy::handler::{ReloadableState, TestProxyStateParams};
	use crate::proxy::router::Router;
	use crate::tls::identity::{IdentitySource, PeerIdentity, SPKI_SHA256_LEN};
	use crate::test_support::Fail;

	const LANE_PROBE: &[u8] = b"GET /x HTTP/1.1\r\nHost: front\r\n\r\n";
	const LANE_DEVICES: u32 = 1_000;

	fn plane(backends: Vec<BackendConfig>) -> Result<Option<Plane>, Fail> {
		let pool: BackendPool = BackendPool::new(backends).map_err(|err| fail!("{err:?}"))?;
		return Ok(pool_plane(&pool, &ConnPool::new()));
	}

	#[test]
	fn a_pool_takes_the_raw_plane_only_when_every_member_speaks_one_protocol() -> Result<(), Fail> {
		let addr: SocketAddr = PEER.0;
		let h1 = || -> Result<BackendConfig, Fail> { return backend_config(addr) };
		let h2 = || -> Result<BackendConfig, Fail> { return Ok(backend_config(addr)?.with_protocol(BackendProtocol::H2)) };
		assert_eq!(plane(vec![h1()?])?, Some(Plane::H1));
		assert_eq!(plane(vec![h2()?, h2()?])?, Some(Plane::H2));
		assert_eq!(plane(vec![h1()?, h2()?])?, None, "a mixed pool goes to hyper");
		let cleartext: BackendConfig = BackendConfig {
			scheme: BackendScheme::Http,
			..h2()?
		};
		assert_eq!(plane(vec![cleartext])?, None, "cleartext HTTP/1.1 is hyper's");
		let quic: BackendConfig = BackendConfig {
			transport: TransportKind::Quic,
			..h2()?
		};
		assert_eq!(plane(vec![quic])?, None);
		let injected: BackendConfig =
			h2()?.with_inject_header(InjectHeader::new("x-proxy-auth", "UNUSED").map_err(|err| err.to_string()).map_err(|err| fail!("{err}"))?);
		assert_eq!(plane(vec![injected, h2()?])?, None, "one injected member sends the pool to hyper");
		let wakeable: BackendConfig = BackendConfig { is_wakeable: true, ..h2()? };
		assert_eq!(plane(vec![wakeable])?, None, "a cold start parks in hyper's path");
		return Ok(());
	}

	fn parsed<'h, 'b>(head: &'b [u8], fields: &'h mut [httparse::Header<'b>]) -> Result<httparse::Request<'h, 'b>, Fail> {
		let mut req: httparse::Request<'h, 'b> = httparse::Request::new(fields);
		return match req.parse(head) {
			Ok(httparse::Status::Complete(_)) => Ok(req),
			other => Err(fail!("{other:?}")),
		};
	}

	#[test]
	fn origin_form_is_strict() {
		assert!(is_plain_origin_form("/api/echo?x=1&y=%20"));
		assert!(is_plain_origin_form("/"));
		["*", "http://h/x", "/a#frag", "/a b", "/a\"b", "/a{b}", "/a|b", "/a\\b", "/a^b", "/a`b", ""]
			.iter()
			.for_each(|bad: &&str| assert!(!is_plain_origin_form(bad), "{bad}"));
		assert!(!is_plain_origin_form(&format!("/{}", "a".repeat(MAX_TARGET_LEN))));
	}

	#[test]
	fn fields_needing_hyper_are_refused() -> Result<(), Fail> {
		let refused: [&[u8]; 5] = [
			b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
			b"GET / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n",
			b"POST / HTTP/1.1\r\nExpect: 100-continue\r\n\r\n",
			b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
			b"POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\n",
		];
		refused.into_iter().try_for_each(|head: &[u8]| -> Result<(), Fail> {
			let mut fields: [httparse::Header<'_>; MAX_HEADERS] = [httparse::EMPTY_HEADER; MAX_HEADERS];
			let req = parsed(head, &mut fields)?;
			assert!(scan_fields(req.headers).is_none(), "{:?}", String::from_utf8_lossy(head));
			return Ok(());
		})?;
		// Neither plane codes a body, so content codings pass through the raw lane as plain fields.
		let relayed: [&[u8]; 2] = [
			b"POST / HTTP/1.1\r\nContent-Encoding: zstd\r\n\r\n",
			b"GET / HTTP/1.1\r\nAccept-Encoding: gzip, zstd\r\n\r\n",
		];
		relayed.into_iter().try_for_each(|head: &[u8]| -> Result<(), Fail> {
			let mut fields: [httparse::Header<'_>; MAX_HEADERS] = [httparse::EMPTY_HEADER; MAX_HEADERS];
			let req = parsed(head, &mut fields)?;
			assert!(scan_fields(req.headers).is_some(), "{:?}", String::from_utf8_lossy(head));
			return Ok(());
		})?;
		return Ok(());
	}

	#[test]
	fn fields_give_length_close_and_key() -> Result<(), Fail> {
		let head: &[u8] =
			b"POST / HTTP/1.1\r\ncontent-length: 48\r\nConnection: close\r\nIdempotency-Key: k\r\nIdempotency-Key:\r\n\r\n";
		let mut fields: [httparse::Header<'_>; MAX_HEADERS] = [httparse::EMPTY_HEADER; MAX_HEADERS];
		let req = parsed(head, &mut fields)?;
		let facts: FieldFacts = scan_fields(req.headers).ok_or("eligible")?;
		assert_eq!(facts.body_len, 48);
		assert_eq!(facts.client_close, ClientClose::Close);
		assert!(facts.has_idempotency_key, "the first Idempotency-Key decides, as HeaderMap::get does");
		return Ok(());
	}

	#[test]
	fn template_keeps_end_to_end_fields_only() -> Result<(), Fail> {
		let head: &[u8] = b"POST /api/echo?q=1 HTTP/1.1\r\nHost: client\r\nConnection: keep-alive, X-Hop\r\nX-Hop: 1\r\n\
			TE: trailers\r\nX-Forwarded-For: 6.6.6.6\r\nForwarded: for=x\r\nX-Reduction-Client-Id: forged\r\n\
			Content-Type: application/json\r\nContent-Length: 2\r\nX-Multi: a\r\nX-Multi: b\r\n\r\n";
		let mut fields: [httparse::Header<'_>; MAX_HEADERS] = [httparse::EMPTY_HEADER; MAX_HEADERS];
		let req = parsed(head, &mut fields)?;
		let peer: SocketAddr = "1.2.3.4:5".parse().map_err(|err| fail!("{err:?}"))?;
		let peer_fields: PeerFields = PeerFields::new(ConnectAddr(peer, None)).ok_or("peer fields")?;
		let mut out: Vec<u8> = Vec::new();
		write_template("POST", "/api/echo?q=1", req.headers, &peer_fields, &mut out);
		assert_eq!(
			String::from_utf8_lossy(&out),
			"POST /api/echo?q=1 HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\
			X-Multi: a\r\nX-Multi: b\r\nx-forwarded-for: 1.2.3.4\r\nx-real-ip: 1.2.3.4\r\n"
		);
		return Ok(());
	}

	// "/" split 90/10 between a "stable" and a "canary" pool of one HTTP/1.1 member each.
	fn split_state() -> Result<&'static ProxyState, Fail> {
		let pool_id = |id: &str| -> Result<ArrayString<MAX_BACKEND_ID_LEN>, Fail> {
			return ArrayString::from(id).map_err(|err| fail!("{id}: {err:?}"));
		};
		let pools: AHashMap<ArrayString<MAX_BACKEND_ID_LEN>, BackendPool> = ["stable", "canary"]
			.iter()
			.map(|pool| -> Result<(ArrayString<MAX_BACKEND_ID_LEN>, BackendPool), Fail> {
				let member: BackendConfig = BackendConfig { id: pool_id(pool)?, ..backend_config(PEER.0)? }.with_pool(pool).map_err(|err| fail!("{err:?}"))?;
				return Ok((pool_id(pool)?, BackendPool::new(vec![member]).map_err(|err| fail!("{err:?}"))?));
			})
			.collect::<Result<_, _>>()?;
		let route: RouteConfig = RouteConfig {
			path_prefix: ArrayString::from("/").map_err(|err| fail!("{err:?}"))?,
			backend_id: None,
			timeout: None,
			is_wakeable: false,
			stickiness: Stickiness::Identity,
			allows_spill_on_exhaustion: false,
			split: vec![
				SplitTarget { backend_id: pool_id("stable")?, weight: 90.0 },
				SplitTarget { backend_id: pool_id("canary")?, weight: 10.0 },
			],
		};
		let reloadable: ReloadableState =
			ReloadableState { router: Router::new(&[route]), backend_pools: pools, acl: AccessControl::new(vec![], vec![]) };
		return state_with(PEER.0, |params: TestProxyStateParams| return TestProxyStateParams { reloadable, ..params });
	}

	fn uid_peer(n: u32) -> Result<PeerIdentity, Fail> {
		let name: String = format!("dev-{n}");
		let device_id: ArrayString<MAX_COMMON_NAME_LEN> = ArrayString::from(&name).map_err(|err| fail!("{name}: {err:?}"))?;
		return Ok(PeerIdentity {
			device_id,
			source: IdentitySource::Uid,
			common_name: Some(device_id),
			dns_san: None,
			spki_sha256: [0; SPKI_SHA256_LEN],
		});
	}

	// The variant the fast lane resolves for `peer`, or None when it hands the request to hyper.
	fn fast_lane_variant(state: &ProxyState, peer: ConnectAddr) -> Result<Option<ArrayString<MAX_BACKEND_ID_LEN>>, Fail> {
		let headers: HeaderMap = PeerFields::new(peer).and_then(|fields: PeerFields| fields.headers()).ok_or("peer headers")?;
		let input: ClassifyInput<'_> = ClassifyInput { state, listener: None, peer, peer_headers: &headers };
		return Ok(classify(LANE_PROBE, &input, &mut Template::default()).ok().map(|facts: RequestFacts| facts.route.backend_id));
	}

	// Check 8: the fast lane and hyper's lane put each device on the same variant, and both variants get devices.
	// The control: the same devices with no identity all share one address, so one variant takes them all. A fast
	// lane keyed by address would match that control, not hyper.
	#[test]
	fn both_lanes_put_each_device_on_the_same_variant() -> Result<(), Fail> {
		let state: &'static ProxyState = split_state()?;
		let (agreed, canary): (u32, u32) = (0..LANE_DEVICES).try_fold((0, 0), |(agreed, canary), n| -> Result<(u32, u32), Fail> {
			let peer: ConnectAddr = ConnectAddr(PEER.0, Some(uid_peer(n)?));
			let fast: ArrayString<MAX_BACKEND_ID_LEN> = fast_lane_variant(state, peer)?.ok_or("a plain GET takes the fast lane")?;
			let hyper: ArrayString<MAX_BACKEND_ID_LEN> =
				resolve_backend_pool(&state.reloadable, None, "/x", Caller { identity: peer.1.as_ref(), ip: peer.0.ip() })
					.map_err(|err| fail!("{err:?}"))?
					.backend_id;
			return Ok((agreed + u32::from(fast == hyper), canary + u32::from(fast.as_str() == "canary")));
		})?;
		assert_eq!(agreed, LANE_DEVICES, "a device resolved to a different variant on each lane");
		assert!(canary > 0 && canary < LANE_DEVICES, "both variants take devices: {canary} of {LANE_DEVICES} on canary");
		let anonymous: Option<ArrayString<MAX_BACKEND_ID_LEN>> = fast_lane_variant(state, PEER)?;
		assert!(
			(0..LANE_DEVICES).try_fold(true, |same, _| -> Result<bool, Fail> { return Ok(same && fast_lane_variant(state, PEER)? == anonymous) })?,
			"control: one address with no identity keeps one variant"
		);
		return Ok(());
	}
}
