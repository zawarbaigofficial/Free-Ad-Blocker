//! Micro-benchmark for `should_block_domain` (no criterion dependency).
//!
//! Run with:
//!     cargo run --release --example bench
//! Optionally pass a lists directory to benchmark against real
//! downloaded lists instead of just the bundled starter list:
//!     cargo run --release --example bench -- /path/to/lists
//!
//! Times 100k lookups over a mix of blocked, allowed, subdomain and
//! engine-only (URL-pattern) cases, and prints total time, per-call
//! cost and how many lookups blocked (so the work cannot be optimised
//! away and the result is sanity-checkable).

use std::hint::black_box;
use std::time::Instant;

fn main() {
    let lists_dir = std::env::args().nth(1).map(std::path::PathBuf::from);
    let (dir, cleanup) = match lists_dir {
        Some(dir) => (dir, false),
        None => (
            std::env::temp_dir().join(format!("blocker-core-bench-{}", std::process::id())),
            true,
        ),
    };

    let rules = blocker_core::init_engine(&dir).expect("init_engine failed");
    println!("loaded {rules} rules from {}", dir.display());

    // Mix: exact-set hits, subdomain hits, clean misses, and a domain
    // that falls through to the full adblock engine check.
    let domains = [
        "ads.doubleclick.net",
        "doubleclick.net",
        "pagead2.googlesyndication.com",
        "connect.facebook.net",
        "example.com",
        "en.wikipedia.org",
        "api.github.com",
        "news.ycombinator.com",
        "tracker.adsrvr.org",
        "www.google.com",
    ];

    const ITERATIONS: usize = 100_000;
    // Warm up caches / regex compilation before timing.
    for i in 0..1_000 {
        black_box(blocker_core::should_block_domain(
            domains[i % domains.len()],
        ));
    }

    let start = Instant::now();
    let mut blocked = 0usize;
    for i in 0..ITERATIONS {
        if blocker_core::should_block_domain(black_box(domains[i % domains.len()])) {
            blocked += 1;
        }
    }
    let elapsed = start.elapsed();

    println!(
        "{ITERATIONS} lookups in {elapsed:.2?} ({:.0} ns/lookup), {blocked} blocked",
        elapsed.as_nanos() as f64 / ITERATIONS as f64
    );

    if cleanup {
        let _ = std::fs::remove_dir_all(&dir);
    }
}
