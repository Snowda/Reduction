// The integration-test crates share this module. Their helpers return Result, and each #[test] fails on it.

use std::fmt::Display;

/// Add the name of the failed step to an error, so that a helper can return it as `Err(String)`.
pub trait Context<T> {
	fn context(self, what: &str) -> Result<T, String>;
}

impl<T, E: Display> Context<T> for Result<T, E> {
	#[inline]
	fn context(self, what: &str) -> Result<T, String> {
		return match self {
			Ok(value) => Ok(value),
			Err(e) => Err(format!("{what}: {e}")),
		};
	}
}

impl<T> Context<T> for Option<T> {
	#[inline]
	fn context(self, what: &str) -> Result<T, String> {
		return match self {
			Some(value) => Ok(value),
			None => Err(format!("{what}: missing")),
		};
	}
}
