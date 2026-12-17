use macsweep_domain::models::{
    CleanRequest, Confidence, JunkCategory, JunkCategoryGroup, JunkItem, ScanOptions,
};
use macsweep_testkit::{fuzz_config, FuzzRng};

/// Generators specific to this suite.
trait SuiteRng {
    /// Generates an arbitrary valid UTF-8 string up to `max_chars` characters.
    fn random_utf8_string(&mut self, max_chars: usize) -> String;

    /// Mutates a seed byte slice using bit flips, splices, insertions, and truncations.
    fn mutate_bytes(&mut self, base: &[u8], max_len: usize) -> Vec<u8>;
}

impl SuiteRng for FuzzRng {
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
            if self.edit_byte(op, &mut buf, max_len) {
                continue;
            }
            match op {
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
        JunkCategory::ProjectBuildArtifacts,
        JunkCategory::UserCaches,
        JunkCategory::UserLogs,
        JunkCategory::InstallersAndUpdaters,
        JunkCategory::AppLeftovers,
        JunkCategory::LargeAndOldFiles,
        JunkCategory::UserTrash,
        JunkCategory::DuplicateFiles,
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
