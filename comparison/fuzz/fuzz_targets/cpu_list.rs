// libFuzzer entry for the cpu_list harness. Without `--cfg fuzzing` it is an empty main, so the workspace stays stable.
#![cfg_attr(fuzzing, no_main)]

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    bench_comparison_fuzz::cpu_list(data);
});

#[cfg(not(fuzzing))]
fn main() {}
