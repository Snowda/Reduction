//! Fuzz harnesses for the comparison bench's input parsers. Each takes raw bytes and asserts the parser's
//! invariant. The libFuzzer targets (fuzz_targets/) and the replay test (src/replay.rs) call them.

#[cfg(test)]
mod replay;

use bench_comparison::{MAX_CPUS, parse_cpu_list};

/// The parser returns an Err, or a bounded set of CPUs in strict order. Its canonical form parses back to the same set.
pub fn cpu_list(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(cpus) = parse_cpu_list(text) else {
        return;
    };
    let bound: usize = usize::try_from(MAX_CPUS).unwrap_or(usize::MAX);
    assert!(!cpus.is_empty() && cpus.len() <= bound, "{} CPUs from {text:?}", cpus.len());
    assert!(cpus.windows(2).all(|w| w[0] < w[1]), "not strictly increasing from {text:?}: {cpus:?}");
    assert!(cpus.iter().all(|&cpu| cpu < MAX_CPUS), "a CPU at or past {MAX_CPUS} from {text:?}");
    let canonical: String = canonical(&cpus);
    let again: Result<Vec<u32>, String> = parse_cpu_list(&canonical);
    assert!(again.as_ref() == Ok(&cpus), "{canonical:?} from {text:?} parses back to {again:?}");
}

/// The kernel form of a sorted set: each run is "lo-hi", each lone CPU is its number, and commas join them.
pub fn canonical(cpus: &[u32]) -> String {
    let mut runs: Vec<(u32, u32)> = Vec::new();
    cpus.iter().for_each(|&cpu| match runs.last_mut() {
        Some((_, hi)) if hi.checked_add(1) == Some(cpu) => *hi = cpu,
        _ => runs.push((cpu, cpu)),
    });
    let parts: Vec<String> = runs
        .iter()
        .map(|&(lo, hi)| if lo == hi { lo.to_string() } else { format!("{lo}-{hi}") })
        .collect();
    return parts.join(",");
}
