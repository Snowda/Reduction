// Raw bytes a DoH server sends back, read by the resolver's answer parser.
// Without `--cfg fuzzing` this is an empty main, so the workspace builds and tests on stable.
#![cfg_attr(fuzzing, no_main)]

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
	reduction_fuzz::dns_answer(data);
});

#[cfg(not(fuzzing))]
fn main() {}
