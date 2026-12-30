// Shared fuzz-test helpers: master seed + PRNG (splitmix64 — tiny, no
// dependency) + compact input rendering. Included by
// crates/common/src/fuzz.rs and the client's backend.rs test module via
// include! so the seed/PRNG logic lives in exactly one place (the
// git_info.rs precedent). (Plain comments, not //!: include! expands
// mid-file, where inner doc comments are invalid.)
//
// Lives under crates/ (not the workspace root) so build contexts that
// copy only crates/ + the manifests — like tests/e2e/Dockerfile — still
// work.
//
// Not every consumer uses every helper; the ones with varying use carry
// #[allow(dead_code)].

/// The master seed, initialized ONCE per test process: the env
/// override wins, else one clock read. All targets in the process
/// derive their streams from this one seed (per-target XOR), so a
/// single JUMAR_FUZZ_SEED reproduces a whole run — including across
/// the parallel test threads.
fn master_seed() -> u64 {
    static SEED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SEED.get_or_init(|| match std::env::var("JUMAR_FUZZ_SEED") {
        Ok(s) => s.parse().expect("JUMAR_FUZZ_SEED must be a u64"),
        Err(_) => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos() as u64,
    })
}

struct Rng(u64);

impl Rng {
    // the client constructs Rng(seed) directly (tuple struct)
    #[allow(dead_code)]
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

/// Compact input rendering for failure messages (full hex would flood).
fn show(buf: &[u8]) -> String {
    let head: String = buf.iter().take(64).map(|b| format!("{b:02x}")).collect();
    format!("len={} head={head}", buf.len())
}

// the client prints its own banner (crate-specific reproduce command)
#[allow(dead_code)]
fn banner(target: &str, master: u64) {
    eprintln!(
        "fuzz {target}: master_seed={master} \
         (reproduce: JUMAR_FUZZ_SEED={master} cargo test fuzz -- --nocapture)"
    );
}
