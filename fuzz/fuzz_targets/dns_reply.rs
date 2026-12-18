// Raw bytes a plain DNS resolver sends back, read by the DoH backend's DNS walk.
// Without `--cfg fuzzing` this is an empty main, so the workspace builds and tests on stable.
#![cfg_attr(fuzzing, no_main)]

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
	reduction_fuzz::dns_reply(data);
});

#[cfg(not(fuzzing))]
fn main() {}
