// Raw bytes a DoH client sends: a GET's query string or a POST body, read by the DoH request parser.
// Without `--cfg fuzzing` this is an empty main, so the workspace builds and tests on stable.
#![cfg_attr(fuzzing, no_main)]

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
	reduction_fuzz::doh_request(data);
});

#[cfg(not(fuzzing))]
fn main() {}
