// One timer per connection replaces a new tokio::time::timeout on each request and read. A later due time is
// only stored; the timer wheel changes only when the due time moves earlier or a stale arm fires.
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use tokio::time::{Instant, Sleep, sleep_until};

// Where a timer points before its first arm: far past any connection's life.
const UNARMED: Duration = Duration::from_secs(60 * 60 * 24 * 365);

// A timer for the connection to pin and lend to a Deadline.
pub fn unarmed() -> Sleep {
	return sleep_until(Instant::now() + UNARMED);
}

pub struct Deadline<'s> {
	sleep: Pin<&'s mut Sleep>,
	due: Instant,
}

impl<'s> Deadline<'s> {
	pub fn new(sleep: Pin<&'s mut Sleep>) -> Self {
		let due: Instant = sleep.deadline();
		return Self { sleep, due };
	}

	fn arm(&mut self, due: Instant) {
		self.due = due;
		if due < self.sleep.deadline() {
			self.sleep.as_mut().reset(due);
		}
	}

	// Resolves at `due`. A fire for an earlier, stale due re-arms once for the current one.
	async fn expired(&mut self) {
		loop {
			self.sleep.as_mut().await;
			if Instant::now() >= self.due {
				return;
			}
			let due: Instant = self.due;
			self.sleep.as_mut().reset(due);
		}
	}

	// `future`'s output, or None once `due` passes first. The future is polled first, as in timeout.
	pub async fn bound<F: Future>(&mut self, due: Instant, future: F) -> Option<F::Output> {
		self.arm(due);
		return tokio::select! {
			biased;
			output = future => Some(output),
			() = self.expired() => None,
		};
	}
}

// The connection's two clocks: time to a response head, and the gap between response body reads.
pub struct Timers<'s> {
	pub request: Deadline<'s>,
	pub idle: Deadline<'s>,
}

#[cfg(test)]
mod tests {
	use std::future::pending;

	use tokio::time::{advance, sleep};

	use super::*;

	const STEP: Duration = Duration::from_secs(10);
	const TICK: Duration = Duration::from_millis(1);

	#[tokio::test(start_paused = true)]
	async fn a_future_that_finishes_first_returns_its_output() {
		let timer: Sleep = unarmed();
		tokio::pin!(timer);
		let mut deadline: Deadline<'_> = Deadline::new(timer);
		let due: Instant = Instant::now() + STEP;
		assert_eq!(deadline.bound(due, async { 7 }).await, Some(7));
	}

	#[tokio::test(start_paused = true)]
	async fn a_stalled_future_ends_exactly_at_due() {
		let timer: Sleep = unarmed();
		tokio::pin!(timer);
		let mut deadline: Deadline<'_> = Deadline::new(timer);
		let start: Instant = Instant::now();
		assert_eq!(deadline.bound(start + STEP, pending::<()>()).await, None);
		assert_eq!(Instant::now() - start, STEP, "paused time advances only to the due instant");
	}

	#[tokio::test(start_paused = true)]
	async fn a_later_due_is_stored_and_not_cut_short_by_the_earlier_arm() {
		let timer: Sleep = unarmed();
		tokio::pin!(timer);
		let mut deadline: Deadline<'_> = Deadline::new(timer);
		let start: Instant = Instant::now();
		assert_eq!(deadline.bound(start + STEP, async {}).await, Some(()));
		assert_eq!(deadline.bound(start + STEP * 3, pending::<()>()).await, None);
		assert_eq!(Instant::now() - start, STEP * 3, "the stale fire at STEP re-arms for the later due");
	}

	#[tokio::test(start_paused = true)]
	async fn moving_due_later_leaves_the_armed_timer_alone() {
		let timer: Sleep = unarmed();
		tokio::pin!(timer);
		let mut deadline: Deadline<'_> = Deadline::new(timer);
		let first: Instant = Instant::now() + STEP;
		deadline.arm(first);
		deadline.arm(first + STEP);
		assert_eq!(deadline.sleep.deadline(), first, "a later due is only stored");
		deadline.arm(first - TICK);
		assert_eq!(deadline.sleep.deadline(), first - TICK, "an earlier due resets the timer");
	}

	#[tokio::test(start_paused = true)]
	async fn a_due_already_past_ends_at_once() {
		let timer: Sleep = unarmed();
		tokio::pin!(timer);
		let mut deadline: Deadline<'_> = Deadline::new(timer);
		let past: Instant = Instant::now();
		advance(STEP).await;
		let before: Instant = Instant::now();
		assert_eq!(deadline.bound(past, sleep(STEP)).await, None);
		assert_eq!(Instant::now(), before);
	}
}
