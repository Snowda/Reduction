// Raw bytes an ACME directory sends back, read by Reduction's ACME client; see reduction_fuzz::directory::check.
// Without `--cfg fuzzing` this is an empty main, so the workspace builds and tests on stable.
#![cfg_attr(fuzzing, no_main)]

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
	reduction_fuzz::acme_directory(data);
});

#[cfg(not(fuzzing))]
fn main() {}
