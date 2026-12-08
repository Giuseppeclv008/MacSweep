//! Shared harness for the seedable fuzz suites. Used only as a dev-dependency.

use std::env;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_FUZZ_SEED: u64 = 0x4D41_4353_5745_4550;
const DEFAULT_FUZZ_ITERS: usize = 500;

/// Deterministic SplitMix64 PRNG for reproducible fuzzing.
pub struct FuzzRng {
    state: u64,
}

impl FuzzRng {
    /// Creates a new PRNG initialized from `seed`.
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Returns the next pseudo-random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Returns a bounded integer in `0..upper`, or 0 when `upper` is 0.
    pub fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    /// Picks a random element from a non-empty slice.
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.gen_range(items.len())]
    }

    /// Generates `len` random bytes.
    pub fn random_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xFF) as u8);
        }
        out
    }

    /// Applies one basic byte mutation: 0 flips a bit, 1 replaces, 2 inserts, 3 removes.
    /// Returns `false` when `op` is another number or cannot apply to `buf`.
    pub fn edit_byte(&mut self, op: usize, buf: &mut Vec<u8>, max_len: usize) -> bool {
        match op {
            0 if !buf.is_empty() => {
                let idx = self.gen_range(buf.len());
                buf[idx] ^= 1_u8 << self.gen_range(8);
            }
            1 if !buf.is_empty() => {
                let idx = self.gen_range(buf.len());
                buf[idx] = (self.next_u64() & 0xFF) as u8;
            }
            2 if buf.len() < max_len => {
                let idx = self.gen_range(buf.len() + 1);
                let byte = (self.next_u64() & 0xFF) as u8;
                buf.insert(idx, byte);
            }
            3 if !buf.is_empty() => {
                let idx = self.gen_range(buf.len());
                buf.remove(idx);
            }
            _ => return false,
        }
        true
    }
}

/// Resolves fuzz seed and iteration count from `MACSWEEP_FUZZ_SEED` and `MACSWEEP_FUZZ_ITERS`.
pub fn fuzz_config() -> (u64, usize) {
    let seed = match env::var("MACSWEEP_FUZZ_SEED") {
        Ok(raw) if raw.eq_ignore_ascii_case("random") => {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(DEFAULT_FUZZ_SEED);
            nanos ^ u64::from(process::id()) ^ 0xA076_1D64_78BD_642F
        }
        Ok(raw) => raw.trim().parse::<u64>().unwrap_or(DEFAULT_FUZZ_SEED),
        Err(_) => DEFAULT_FUZZ_SEED,
    };

    let iters = env::var("MACSWEEP_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_FUZZ_ITERS);

    (seed, iters)
}
