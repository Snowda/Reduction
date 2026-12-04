// One raw exchange with a backend: send the edited request bytes, read until a final response head.
use std::io;
use std::time::Duration;

use bytes::Buf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use super::deadline::Deadline;
use super::fields::MAX_HEADERS;
use super::response::{ParsedHead, RequestMethod, ResponseFacts, parse_response};
use crate::config::BackendConfig;
use crate::error::{ReductionError, Result};
use crate::proxy::handler::ProxyState;
use crate::proxy::pool::{LeaseOrigin, RawConn, RawLease, Shard};

// hyper's client read-buffer ceiling (8 KiB + 4 KiB per allowed header): a longer head is an error there too.
const MAX_RESPONSE_HEAD: usize = 8 * 1024 + 4 * 1024 * MAX_HEADERS;
const READ_RESERVE: usize = 16 * 1024;

async fn write_request(conn: &mut RawConn, request: &[u8]) -> io::Result<()> {
	conn.stream.write_all(request).await?;
	return conn.stream.flush().await;
}

// A reused connection the backend closed while idle fails the write; that request is resent once on a fresh
// connection, as hyper's send_h1 resends a request it could not send.
async fn send(state: &ProxyState, lease: &mut RawLease, backend: &BackendConfig, request: &[u8]) -> Result<()> {
	let Err(first) = write_request(&mut lease.conn, request).await else {
		return Ok(());
	};
	if lease.origin() != LeaseOrigin::Reused {
		return Err(ReductionError::Forward(format!("send request: {first}").into()));
	}
	state
		.conn_pool
		.redial_raw_h1(
			lease,
			backend,
			&state.tls_connector,
			state.timeouts.connect.get(),
			state.timeouts.handshake.get(),
		)
		.await?;
	return write_request(&mut lease.conn, request)
		.await
		.map_err(|e| ReductionError::Forward(format!("send request: {e}").into()));
}

async fn read_head(conn: &mut RawConn, method: RequestMethod) -> Result<ResponseFacts> {
	loop {
		if !conn.read_buf.is_empty() {
			match parse_response(&conn.read_buf, method, &mut conn.head_out)? {
				(ParsedHead::Final(facts), len) => {
					conn.read_buf.advance(len);
					return Ok(facts);
				}
				(ParsedHead::Informational, len) => {
					conn.read_buf.advance(len);
					continue;
				}
				(ParsedHead::Partial, _) => {}
			}
		}
		if conn.read_buf.len() >= MAX_RESPONSE_HEAD {
			return Err(ReductionError::Forward("parse response head: message head is too large".into()));
		}
		conn.read_buf.reserve(READ_RESERVE);
		let read: usize = conn
			.stream
			.read_buf(&mut conn.read_buf)
			.await
			.map_err(|e| ReductionError::Forward(format!("read response: {e}").into()))?;
		if read == 0 {
			return Err(ReductionError::Forward("connection closed before message completed".into()));
		}
	}
}

// What a forward borrows from its downstream connection: the worker's pool shard and the time-to-headers timer.
pub struct Lane<'d, 's> {
	pub shard: Shard,
	pub deadline: &'d mut Deadline<'s>,
}

// Acquire into `slot`, then send and read the head within `remaining`, which bounds time-to-headers like
// forward_request's timeout. Ok leaves the lease there, the response body still on it; Err closes it.
pub async fn forward_raw(
	state: &ProxyState,
	backend: &BackendConfig,
	(remaining, lane): (Duration, &mut Lane<'_, '_>),
	(request, method): (&[u8], RequestMethod),
	slot: &mut Option<RawLease>,
) -> Result<ResponseFacts> {
	let lease: &mut RawLease = slot.insert(
		state
			.conn_pool
			.acquire_raw_h1(
				(backend, lane.shard),
				&state.tls_connector,
				state.timeouts.connect.get(),
				state.timeouts.handshake.get(),
			)
			.await?,
	);
	let exchange = async {
		send(state, lease, backend, request).await?;
		return read_head(&mut lease.conn, method).await;
	};
	let facts: Result<ResponseFacts> = lane
		.deadline
		.bound(Instant::now() + remaining, exchange)
		.await
		.unwrap_or_else(|| Err(ReductionError::Forward("send request: timed out".into())));
	if facts.is_err() {
		*slot = None;
	}
	return facts;
}

#[cfg(test)]
mod tests {
	use std::result::Result;

	use http::StatusCode;
	use tokio::time::{Sleep, sleep};

	use super::super::deadline::unarmed;
	use super::super::testutil::{
		Backend, BACKEND_HOST, CASE_TIMEOUT, Greeting, RESET_DELAY, backend_config, spawn_backend, state,
	};
	use super::*;
	use crate::error::Result as ReductionResult;
	use crate::test_support::Fail;

	const CT: Duration = Duration::from_secs(5);
	// Past the reset, with slack for the RST to land on the client socket.
	const AFTER_RESET: Duration = Duration::from_millis(600);
	const SHORT_BUDGET: Duration = Duration::from_millis(200);

	// A forward's result: the slot it filled and the head it read.
	struct Upstream {
		lease: RawLease,
		facts: ResponseFacts,
	}

	fn request(path: &str) -> Vec<u8> {
		return format!("GET {path} HTTP/1.1\r\nhost: {BACKEND_HOST}\r\n\r\n").into_bytes();
	}

	async fn fill(
		state: &ProxyState,
		backend: &BackendConfig,
		path: &str,
		remaining: Duration,
		slot: &mut Option<RawLease>,
	) -> ReductionResult<ResponseFacts> {
		let timer: Sleep = unarmed();
		tokio::pin!(timer);
		let mut deadline: Deadline<'_> = Deadline::new(timer);
		let mut lane: Lane<'_, '_> = Lane {
			shard: Shard::FIRST,
			deadline: &mut deadline,
		};
		return forward_raw(state, backend, (remaining, &mut lane), (&request(path), RequestMethod::Other), slot).await;
	}

	async fn forward(state: &ProxyState, backend: &BackendConfig, path: &str, remaining: Duration) -> Result<Upstream, Fail> {
		let mut slot: Option<RawLease> = None;
		let facts: ResponseFacts = fill(state, backend, path, remaining, &mut slot).await.map_err(|err| fail!("{err}"))?;
		let lease: RawLease = slot.ok_or("a forward that returned a head left no lease")?;
		return Ok(Upstream { lease, facts });
	}

	async fn forward_err(state: &ProxyState, backend: &BackendConfig, path: &str, remaining: Duration) -> Result<Fail, Fail> {
		return match forward(state, backend, path, remaining).await {
			Ok(upstream) => Err(fail!("{path}: expected an error, got {}", upstream.facts.status)),
			Err(err) => Ok(err),
		};
	}

	async fn acquire(state: &ProxyState, backend: &BackendConfig) -> Result<RawLease, Fail> {
		return state
			.conn_pool
			.acquire_raw_h1((backend, Shard::FIRST), &state.tls_connector, CT, CT)
			.await
			.map_err(|err| fail!("acquire: {err}"));
	}

	#[tokio::test]
	async fn informational_heads_are_skipped_and_the_body_stays_buffered() -> Result<(), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let config: BackendConfig = backend_config(backend.addr)?;
		let upstream: Upstream = forward(state, &config, "/early", CASE_TIMEOUT).await?;
		assert_eq!(upstream.facts.status, StatusCode::OK, "the 103 is consumed, the 200 is final");
		assert_eq!(upstream.lease.origin(), LeaseOrigin::Dialed, "an empty pool dials");
		assert!(upstream.lease.conn.head_out.starts_with(b"HTTP/1.1 200 OK\r\n"));
		assert_eq!(&upstream.lease.conn.read_buf[..], b"ok", "the body is left for the relay");
		return Ok(());
	}

	#[tokio::test]
	async fn a_backend_that_closes_before_a_head_is_an_error() -> Result<(), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let config: BackendConfig = backend_config(backend.addr)?;
		let err: Fail = forward_err(state, &config, "/drop", CASE_TIMEOUT).await?;
		assert!(err.text().contains("connection closed before message completed"), "{err}");
		return Ok(());
	}

	// The retry that follows backs off or parks, so the failed connection closes first.
	#[tokio::test]
	async fn a_failed_forward_leaves_the_slot_empty() -> Result<(), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let config: BackendConfig = backend_config(backend.addr)?;
		let mut slot: Option<RawLease> = None;
		let closed: ReductionResult<ResponseFacts> = fill(state, &config, "/drop", CASE_TIMEOUT, &mut slot).await;
		assert!(closed.is_err(), "the backend closed before a head: {closed:?}");
		assert!(slot.is_none(), "a closed backend's lease is not kept");
		let timed_out: ReductionResult<ResponseFacts> = fill(state, &config, "/stall-head", SHORT_BUDGET, &mut slot).await;
		assert!(timed_out.is_err(), "the head never came: {timed_out:?}");
		assert!(slot.is_none(), "a timed-out lease is not kept");
		assert_eq!(state.conn_pool.pooled_raw_h1_conns(&backend.addr), 0, "neither went back to the pool");
		let served: ReductionResult<ResponseFacts> = fill(state, &config, "/", CASE_TIMEOUT, &mut slot).await;
		assert!(served.is_ok() && slot.is_some(), "only a head fills the slot: {served:?}");
		return Ok(());
	}

	#[tokio::test]
	async fn a_head_past_the_ceiling_is_an_error() -> Result<(), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let config: BackendConfig = backend_config(backend.addr)?;
		let err: Fail = forward_err(state, &config, "/huge-head", CASE_TIMEOUT).await?;
		assert!(err.text().contains("message head is too large"), "{err}");
		return Ok(());
	}

	#[tokio::test]
	async fn a_stalled_head_ends_when_the_budget_does() -> Result<(), Fail> {
		let backend: Backend = spawn_backend(Greeting::Serve).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let config: BackendConfig = backend_config(backend.addr)?;
		let start: Instant = Instant::now();
		let err: Fail = forward_err(state, &config, "/stall-head", SHORT_BUDGET).await?;
		assert!(err.text().contains("send request: timed out"), "{err}");
		assert!(start.elapsed() >= SHORT_BUDGET, "not before the budget: {:?}", start.elapsed());
		return Ok(());
	}

	#[tokio::test]
	async fn a_reused_connection_reset_while_idle_is_resent_once_on_a_fresh_one() -> Result<(), Fail> {
		let mut backend: Backend = spawn_backend(Greeting::ResetFirst).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let config: BackendConfig = backend_config(backend.addr)?;
		acquire(state, &config).await?.release();
		let mut lease: RawLease = acquire(state, &config).await?;
		assert_eq!(lease.origin(), LeaseOrigin::Reused, "precondition: checked out before the reset");
		sleep(AFTER_RESET).await;
		send(state, &mut lease, &config, &request("/")).await.map_err(|err| fail!("{err}"))?;
		assert_eq!(lease.origin(), LeaseOrigin::Dialed, "the lease now holds the fresh connection");
		let facts: ResponseFacts = read_head(&mut lease.conn, RequestMethod::Other).await.map_err(|err| fail!("{err}"))?;
		assert_eq!(facts.status, StatusCode::OK);
		assert_eq!(backend.accepted(), 2, "exactly one redial");
		assert_eq!(backend.take_requests().len(), 1, "the request reached the backend once");
		return Ok(());
	}

	#[tokio::test]
	async fn a_dialed_connection_that_fails_the_write_is_not_resent() -> Result<(), Fail> {
		let mut backend: Backend = spawn_backend(Greeting::ResetFirst).await?;
		let state: &'static ProxyState = state(backend.addr)?;
		let config: BackendConfig = backend_config(backend.addr)?;
		let mut lease: RawLease = acquire(state, &config).await?;
		sleep(RESET_DELAY + AFTER_RESET).await;
		let sent: ReductionResult<()> = send(state, &mut lease, &config, &request("/")).await;
		assert!(matches!(&sent, Err(ReductionError::Forward(msg)) if msg.starts_with("send request: ")), "{sent:?}");
		assert_eq!(backend.accepted(), 1, "a fresh connection is never redialed");
		assert!(backend.take_requests().is_empty());
		return Ok(());
	}
}
