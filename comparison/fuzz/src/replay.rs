//! Stable replay: every seed and regression input runs through its harness on each plain test run. A unit-test
//! module, not tests/, so `--lib` coverage runs it and cargo never builds the fuzz_targets bins for it.

use std::fs::{self, DirEntry};
use std::path::{Path, PathBuf};

use bench_comparison::parse_cpu_list;

use super::{canonical, cpu_list};

// A replayable input: a regular, non-hidden file.
fn is_input(entry: &DirEntry) -> bool {
    let is_hidden: bool = entry.file_name().to_string_lossy().starts_with('.');
    return !is_hidden && entry.path().is_file();
}

// Run `harness` over every non-hidden file in seeds/<target>/ and regressions/<target>/. Returns how many ran.
fn replay(target: &str, harness: fn(&[u8])) -> Result<usize, String> {
    let root: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf();
    let mut ran: usize = 0;
    for dir in ["seeds", "regressions"] {
        let Ok(entries) = fs::read_dir(root.join(dir).join(target)) else {
            continue;
        };
        for entry in entries.flatten().filter(is_input) {
            let bytes: Vec<u8> = fs::read(entry.path()).map_err(|e| format!("read {}: {e}", entry.path().display()))?;
            harness(&bytes);
            ran += 1;
        }
    }
    return Ok(ran);
}

// The text of one seed file.
fn seed(target: &str, name: &str) -> Result<String, String> {
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds").join(target).join(name);
    return fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()));
}

#[test]
fn fuzz_replay_cpu_list() -> Result<(), String> {
    let ran: usize = replay("cpu_list", cpu_list)?;
    if ran == 0 {
        return Err("fuzz/seeds/cpu_list/ holds no seed inputs".to_owned());
    }
    return Ok(());
}

// The harness asserts only behind an Ok, so the seeds must land on both sides with the exact sets.
#[test]
fn the_cpu_list_seeds_reach_both_sides() -> Result<(), String> {
    let parsed = |name: &str| -> Result<Result<Vec<u32>, String>, String> { return Ok(parse_cpu_list(&seed("cpu_list", name)?)) };
    assert_eq!(parsed("status_line")?, Ok((0..16).collect()), "a /proc status value");
    assert_eq!(parsed("split")?, Ok(vec![0, 1, 2, 3, 8, 9, 10, 11]), "two ranges");
    assert_eq!(parsed("single")?, Ok(vec![4]), "one CPU");
    assert_eq!(parsed("duplicate")?, Ok(vec![0, 1, 2, 3]), "overlapping parts count each CPU once");
    ["empty", "reversed", "not_a_number", "past_nr_cpus", "u32_max_range"].iter().try_for_each(|name: &&str| {
        assert!(parsed(name)?.is_err(), "{name} parses");
        return Ok::<(), String>(());
    })?;
    return Ok(());
}

// The round-trip assert compares against this form, so it must match the kernel's.
#[test]
fn canonical_writes_the_kernel_form() {
    assert_eq!(canonical(&[0, 1, 2, 3, 8, 9, 10, 11]), "0-3,8-11", "two runs");
    assert_eq!(canonical(&[4]), "4", "one CPU");
    assert_eq!(canonical(&[0, 2, 3]), "0,2-3", "a lone CPU before a run");
}
