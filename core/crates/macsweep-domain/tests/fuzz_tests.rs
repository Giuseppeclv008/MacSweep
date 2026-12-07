use std::env;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use macsweep_domain::models::{
    CleanRequest, Confidence, JunkCategory, JunkCategoryGroup, JunkItem, ScanOptions,
};

const DEFAULT_FUZZ_SEED: u64 = 0x4D41_4353_5745_4550;
const DEFAULT_FUZZ_ITERS: usize = 500;

/// Deterministic SplitMix64 PRNG for reproducible fuzzing.
struct FuzzRng {
    state: u64,
}

impl FuzzRng {
    /// Creates a new PRNG initialized from `seed`.
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Returns the next pseudo-random `u64`.
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Returns a bounded integer in `0..upper`.
    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    /// Picks an immutable reference from a non-empty slice.
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.gen_range(items.len())]
    }

    /// Generates `len` random bytes.
    fn random_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xFF) as u8);
        }
        out
    }

    /// Generates an arbitrary valid UTF-8 string up to `max_chars` characters.
    fn random_utf8_string(&mut self, max_chars: usize) -> String {
        let len = self.gen_range(max_chars + 1);
        let tokens = [
            "{",
            "}",
            "[",
            "]",
            "\"",
            ":",
            ",",
            "true",
            "false",
            "null",
            "0",
            "-1",
            "999999999999",
            "\\",
            "\\n",
            "\\u0000",
            "DevJunk",
            "UserCaches",
            "UserLogs",
            "AppLeftovers",
            "LargeAndOldFiles",
            "UserTrash",
            "dry_run",
            "targets",
            " ",
            "\n",
            "\t",
            "🦀",
            "àèéìòù",
        ];
        let mut out = String::new();
        for _ in 0..len {
            if self.gen_range(4) == 0 {
                let b = (self.next_u64() & 0x7F) as u8;
                out.push(b as char);
            } else {
                out.push_str(self.pick(&tokens));
            }
        }
        out
    }

    /// Mutates a seed byte slice using bit flips, splices, insertions, and truncations.
    fn mutate_bytes(&mut self, base: &[u8], max_len: usize) -> Vec<u8> {
        let mut buf = base.to_vec();
        let rounds = 1 + self.gen_range(6);
        for _ in 0..rounds {
            let op = self.gen_range(6);
            match op {
                0 if !buf.is_empty() => {
                    let idx = self.gen_range(buf.len());
                    buf[idx] ^= 1_u8 << (self.gen_range(8));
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
                4 if !buf.is_empty() => {
                    let new_len = self.gen_range(buf.len() + 1);
                    buf.truncate(new_len);
                }
                _ if buf.len() < max_len => {
                    let splice = self.random_utf8_string(6);
                    let idx = self.gen_range(buf.len() + 1);
                    let tail = buf.split_off(idx);
                    buf.extend_from_slice(splice.as_bytes());
                    buf.extend_from_slice(&tail);
                    buf.truncate(max_len);
                }
                _ => {}
            }
        }
        buf
    }
}

/// Resolves fuzz seed and iteration count from `MACSWEEP_FUZZ_SEED` and `MACSWEEP_FUZZ_ITERS`.
fn fuzz_config() -> (u64, usize) {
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

#[test]
fn fuzz_scan_options_json_parsing() {
    let (seed, iters) = fuzz_config();
    let mut rng = FuzzRng::new(seed);
    let corpus = [
        "{}",
        "   \n\t  ",
        r#"{"enable_junk":false,"enable_security":true}"#,
        r#"{"enable_junk":true,"enable_security":false,"large_file_min_bytes":18446744073709551615,"large_file_min_age_days":4294967295,"home_override":"/tmp/home","applications_override":["/Applications"],"ioc_path_override":null}"#,
        r#"{"unknown_field":{"nested":[1,2,3]}}"#,
        r#"{"large_file_min_bytes":-1}"#,
    ];

    assert_eq!(
        ScanOptions::from_json_opt(None).unwrap(),
        ScanOptions::default()
    );
    assert_eq!(
        ScanOptions::from_json_opt(Some("   ")).unwrap(),
        ScanOptions::default()
    );

    for iter in 0..iters {
        let candidate = match iter % 4 {
            0 => (*rng.pick(&corpus)).to_string(),
            1 => {
                let base = rng.pick(&corpus).as_bytes();
                let mutated = rng.mutate_bytes(base, 512);
                String::from_utf8_lossy(&mutated).into_owned()
            }
            2 => rng.random_utf8_string(64),
            _ => {
                let len = rng.gen_range(256);
                let bytes = rng.random_bytes(len);
                String::from_utf8_lossy(&bytes).into_owned()
            }
        };

        let result = ScanOptions::from_json_opt(Some(&candidate));
        if let Ok(parsed) = result {
            let encoded = serde_json::to_string(&parsed).unwrap_or_else(|e| {
                panic!("seed={seed} iter={iter} encode failed for {candidate:?}: {e}")
            });
            let reparsed = ScanOptions::from_json_opt(Some(&encoded)).unwrap_or_else(|e| {
                panic!("seed={seed} iter={iter} reparse failed for {encoded:?}: {e}")
            });
            assert_eq!(
                parsed, reparsed,
                "seed={seed} iter={iter} roundtrip mismatch for input={candidate:?}"
            );
        }
    }
}

#[test]
fn fuzz_clean_request_json_parsing() {
    let (seed, iters) = fuzz_config();
    let mut rng = FuzzRng::new(seed ^ 0x1111_2222_3333_4444);
    let corpus = [
        r#"{"dry_run":true,"confirm_permanent_trash":false,"targets":[]}"#,
        r#"{"dry_run":true,"confirm_permanent_trash":true,"targets":[{"category":"DevJunk","path":"/tmp/a"},{"category":"UserCaches","path":"/tmp/b"},{"category":"UserLogs","path":"/tmp/c"},{"category":"AppLeftovers","path":"/tmp/d"},{"category":"LargeAndOldFiles","path":"/tmp/e"},{"category":"UserTrash","path":"/tmp/f"}]}"#,
        r#"{"dry_run":false,"confirm_permanent_trash":false,"targets":[{"category":"UnknownCategory","path":"/tmp/x"}]}"#,
        r#"{"dry_run":"yes","targets":null}"#,
    ];

    for iter in 0..iters {
        let candidate = match iter % 3 {
            0 => (*rng.pick(&corpus)).to_string(),
            1 => {
                let base = rng.pick(&corpus).as_bytes();
                let mutated = rng.mutate_bytes(base, 768);
                String::from_utf8_lossy(&mutated).into_owned()
            }
            _ => rng.random_utf8_string(64),
        };

        if let Ok(req) = CleanRequest::from_json_str(&candidate) {
            let encoded = serde_json::to_string(&req).unwrap_or_else(|e| {
                panic!("seed={seed} iter={iter} serialize failed for {candidate:?}: {e}")
            });
            let reparsed = CleanRequest::from_json_str(&encoded).unwrap_or_else(|e| {
                panic!("seed={seed} iter={iter} reparse failed for {encoded:?}: {e}")
            });
            assert_eq!(
                req, reparsed,
                "seed={seed} iter={iter} roundtrip mismatch for input={candidate:?}"
            );
        }
    }
}

#[test]
fn fuzz_junk_group_total_bytes_saturation() {
    let (seed, iters) = fuzz_config();
    let mut rng = FuzzRng::new(seed ^ 0x9999_AAAA_BBBB_CCCC);
    let categories = [
        JunkCategory::DevJunk,
        JunkCategory::UserCaches,
        JunkCategory::UserLogs,
        JunkCategory::AppLeftovers,
        JunkCategory::LargeAndOldFiles,
        JunkCategory::UserTrash,
    ];
    let extreme_sizes = [0_u64, 1, 1024, u64::MAX / 2, u64::MAX - 1, u64::MAX];

    for iter in 0..iters {
        let count = rng.gen_range(24);
        let mut items = Vec::with_capacity(count);
        let mut max_item = 0_u64;
        for idx in 0..count {
            let size_bytes = if rng.gen_range(3) == 0 {
                *rng.pick(&extreme_sizes)
            } else {
                rng.next_u64()
            };
            max_item = max_item.max(size_bytes);
            items.push(JunkItem {
                id: format!("id:{iter}:{idx}"),
                path: format!("/tmp/item-{idx}"),
                display_name: format!("item-{idx}"),
                size_bytes,
                modified_epoch_s: None,
                confidence: Confidence::High,
                default_selected: false,
            });
        }

        let group = JunkCategoryGroup {
            category: *rng.pick(&categories),
            items,
        };
        let total = group.total_bytes();
        assert!(
            total >= max_item,
            "seed={seed} iter={iter} total_bytes={total} smaller than max_item={max_item}"
        );
    }
}
