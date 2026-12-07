use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use macsweep_domain::models::{FindingKind, SecurityContext, SignatureInfo, SignatureStatus};
use macsweep_domain::ports::{CodeSignatureVerifier, IocRepository, SecurityCheck};
use macsweep_security::{
    parse_sfltool_dumpbtm, JsonIocRepository, LaunchPlistCheck, QuarantineCheck, BUNDLED_IOC_JSON,
};
use tempfile::TempDir;

const DEFAULT_FUZZ_SEED: u64 = 0x4D41_4353_5745_4550;
const DEFAULT_FUZZ_ITERS: usize = 500;

/// Deterministic SplitMix64 PRNG for reproducible security parser fuzzing.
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

    /// Returns an integer in `0..upper`.
    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    /// Picks a random element from a non-empty slice.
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

    /// Generates an arbitrary 64-char hex digest using mixed case.
    fn random_hex_64(&mut self) -> String {
        let hex_chars = b"0123456789abcdefABCDEF";
        let mut out = String::with_capacity(64);
        for _ in 0..64 {
            out.push(hex_chars[self.gen_range(hex_chars.len())] as char);
        }
        out
    }

    /// Mutates `base` using bit flips, byte replacements, insertions, and truncations.
    fn mutate_bytes(&mut self, base: &[u8], max_len: usize) -> Vec<u8> {
        let mut buf = base.to_vec();
        let rounds = 1 + self.gen_range(6);
        for _ in 0..rounds {
            match self.gen_range(5) {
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
                    buf.insert(idx, (self.next_u64() & 0xFF) as u8);
                }
                3 if !buf.is_empty() => {
                    let idx = self.gen_range(buf.len());
                    buf.remove(idx);
                }
                _ if !buf.is_empty() => {
                    let len = self.gen_range(buf.len() + 1);
                    buf.truncate(len);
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

/// Stub signature verifier that never touches Security.framework or external executables.
struct StubVerifier;

impl CodeSignatureVerifier for StubVerifier {
    fn verify(&self, _path: &Path) -> SignatureInfo {
        SignatureInfo {
            status: SignatureStatus::Unsigned,
            signing_authority: None,
            team_id: None,
        }
    }
}

#[test]
fn fuzz_parse_sfltool_dumpbtm() {
    let (seed, iters) = fuzz_config();
    let mut rng = FuzzRng::new(seed);
    let corpus = [
        "",
        "=========================\n#1: UUID: ABCD-1234\n  Name: Sample Helper\n  Developer Name: (null)\n  Team Identifier: TEAM123\n  Type: agent\n  Disposition: [enabled, allowed]\n  Identifier: com.example.helper\n  URL: file:///Applications/My%20App.app\n  Executable Path: /tmp/evil\n",
        "#0\n  URL: file:///%FF%FE%ZZ%2\n  Identifier: null\n",
        "#99999999999999999999:\n  Name: OnlyName\n=====\n#not_a_number\n  Name: Ignored\n",
    ];
    let fragments = [
        "#1: UUID: 123\n",
        "#2\t",
        "=========================\n",
        "Name: Helper\n",
        "Developer Name: (null)\n",
        "Team Identifier: null\n",
        "Type: daemon\n",
        "Disposition: enabled\n",
        "Identifier: com.foo.bar\n",
        "URL: file:///tmp/%FF%00%ZZ%\n",
        "Executable Path: ~/bin/tool\n",
        "Key: Val:Extra:Colons\n",
        "\n",
    ];

    for iter in 0..iters {
        let input = match iter % 3 {
            0 => {
                let base = rng.pick(&corpus).as_bytes();
                let mutated = rng.mutate_bytes(base, 2048);
                String::from_utf8_lossy(&mutated).into_owned()
            }
            1 => {
                let lines = 1 + rng.gen_range(20);
                let mut s = String::new();
                for _ in 0..lines {
                    s.push_str(rng.pick(&fragments));
                }
                s
            }
            _ => {
                let len = rng.gen_range(512);
                let bytes = rng.random_bytes(len);
                String::from_utf8_lossy(&bytes).into_owned()
            }
        };

        let findings = parse_sfltool_dumpbtm(&input);
        for finding in findings {
            assert_eq!(
                finding.kind,
                FindingKind::LoginItem,
                "seed={seed} iter={iter} unexpected kind for {input:?}"
            );
            assert!(
                !finding.id.is_empty()
                    && !finding.title.is_empty()
                    && !finding.reason.is_empty()
                    && !finding.item_path.is_empty(),
                "seed={seed} iter={iter} empty required field in finding={finding:?}"
            );
            assert!(
                !finding.can_disable_user_agent,
                "seed={seed} iter={iter} BTM item unexpectedly marked disableable"
            );
        }
    }
}

#[test]
fn fuzz_ioc_repository_json_parsing() {
    let (seed, iters) = fuzz_config();
    let mut rng = FuzzRng::new(seed ^ 0x3333_4444_5555_6666);
    let tmp = TempDir::new().expect("create temp dir");
    let override_path = tmp.path().join("override-ioc.json");
    let corpus = [
        BUNDLED_IOC_JSON.to_string(),
        r#"{"version":1,"entries":[]}"#.to_string(),
        r#"{"version":2,"entries":[]}"#.to_string(),
        r#"{"version":1,"entries":[{"sha256":"not-hex","family":"Bad"}]}"#.to_string(),
        "{bad json".to_string(),
    ];

    for iter in 0..iters {
        let bundled = if iter % 3 == 0 {
            let base = rng.pick(&corpus).as_bytes();
            let mutated = rng.mutate_bytes(base, 2048);
            String::from_utf8_lossy(&mutated).into_owned()
        } else {
            BUNDLED_IOC_JSON.to_string()
        };

        if iter % 5 == 0 {
            let digest = rng.random_hex_64();
            let valid_override = format!(
                r#"{{"version":1,"entries":[{{"sha256":"{digest}","family":"FuzzFam","description":"fuzz"}}]}}"#
            );
            fs::write(&override_path, valid_override).unwrap();
            let repo = JsonIocRepository::from_bundled_and_override(&bundled, Some(&override_path));
            let lookup_key = format!("  {} \n", digest.to_ascii_uppercase());
            let matched = repo.lookup_sha256(&lookup_key);
            assert!(
                matched.is_some(),
                "seed={seed} iter={iter} failed lookup for valid digest {digest}"
            );
        } else {
            let bytes = if iter % 2 == 0 {
                let base = rng.pick(&corpus).as_bytes();
                rng.mutate_bytes(base, 1024)
            } else {
                let len = rng.gen_range(512);
                rng.random_bytes(len)
            };
            fs::write(&override_path, &bytes).unwrap();
            let repo = JsonIocRepository::from_bundled_and_override(&bundled, Some(&override_path));
            let _ = repo.lookup_sha256("0".repeat(64).as_str());
            let _ = repo.warnings();
        }
    }
}

#[test]
fn fuzz_launch_plist_audit() {
    let (seed, iters) = fuzz_config();
    let mut rng = FuzzRng::new(seed ^ 0x7777_8888_9999_AAAA);
    let tmp = TempDir::new().expect("create temp dir");
    let home = tmp.path().join("home");
    let agents_dir = home.join("Library/LaunchAgents");
    fs::create_dir_all(&agents_dir).unwrap();

    let verifier: Arc<dyn CodeSignatureVerifier> = Arc::new(StubVerifier);
    let ioc_repo: Arc<dyn IocRepository> = Arc::new(JsonIocRepository::from_bundled_and_override(
        r#"{"version":1,"entries":[]}"#,
        None,
    ));
    let check = LaunchPlistCheck::new(verifier, ioc_repo);

    let ctx = SecurityContext {
        home_dir: home.clone(),
        application_dirs: Vec::new(),
        user_launch_agents_dir: Some(agents_dir.clone()),
        system_launch_agents_dirs: Vec::new(),
        system_launch_daemons_dirs: Vec::new(),
        ..SecurityContext::default()
    };

    let sample_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.example.fuzz</string>
<key>ProgramArguments</key><array><string>~/helper</string><string>--flag</string></array>
</dict></plist>"#;

    let plist_corpus: [&[u8]; 6] = [
        sample_xml,
        br#"<plist version="1.0"><dict><key>Program</key><string>~</string></dict></plist>"#,
        br#"<plist version="1.0"><array><string>not-a-dict</string></array></plist>"#,
        b"bplist00\x00\x01\x02\xff",
        b"",
        b"<plist><dict><key>Label</key><string></string></dict></plist>",
    ];

    let plist_iters = iters.min(250);
    let plist_file = agents_dir.join("fuzz.plist");
    for iter in 0..plist_iters {
        let content = match iter % 3 {
            0 => (*rng.pick(&plist_corpus)).to_vec(),
            1 => {
                let base = *rng.pick(&plist_corpus);
                rng.mutate_bytes(base, 1024)
            }
            _ => {
                let len = rng.gen_range(512);
                rng.random_bytes(len)
            }
        };
        fs::write(&plist_file, &content).unwrap();

        let findings = check.audit(&ctx).unwrap_or_else(|e| {
            panic!("seed={seed} iter={iter} LaunchPlistCheck::audit failed: {e}")
        });
        for finding in findings {
            assert!(
                !finding.id.is_empty() && !finding.title.is_empty() && !finding.reason.is_empty(),
                "seed={seed} iter={iter} malformed plist finding: {finding:?}"
            );
        }
    }
}

#[test]
fn fuzz_quarantine_check_xattr_and_macho() {
    let (seed, iters) = fuzz_config();
    let mut rng = FuzzRng::new(seed ^ 0xBBBB_CCCC_DDDD_EEEE);
    let tmp = TempDir::new().expect("create temp dir");
    let home = tmp.path().join("home");
    let downloads = home.join("Downloads");
    fs::create_dir_all(&downloads).unwrap();

    let ioc_repo: Arc<dyn IocRepository> = Arc::new(JsonIocRepository::from_bundled_and_override(
        r#"{"version":1,"entries":[]}"#,
        None,
    ));
    let check = QuarantineCheck::new(ioc_repo);
    let ctx = SecurityContext {
        home_dir: home,
        application_dirs: Vec::new(),
        quarantine_cap: 16,
        ..SecurityContext::default()
    };

    let magics: [&[u8]; 7] = [
        &[0xcf, 0xfa, 0xed, 0xfe, 0x01, 0x00, 0x00, 0x0c],
        &[0xfe, 0xed, 0xfa, 0xcf, 0x00, 0x00, 0x00, 0x00],
        &[0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x02],
        &[0xca, 0xfe, 0xba, 0xbf, 0x00, 0x00, 0x00, 0x20],
        &[0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x21],
        &[0xbe, 0xba, 0xfe, 0xca, 0x01, 0x00, 0x00, 0x00],
        b"not-macho",
    ];
    let xattr_corpus: [&[u8]; 5] = [
        b"0081;65a1b2c3;Safari;1234",
        b"0081;",
        b"0081;ts;",
        b"\xff\xfe;ts;agent\x00",
        b"",
    ];

    let q_iters = iters.min(200);
    let sample = downloads.join("candidate.bin");
    for iter in 0..q_iters {
        let mut content = (*rng.pick(&magics)).to_vec();
        let extra_len = rng.gen_range(64);
        content.extend(rng.random_bytes(extra_len));
        if iter % 10 == 0 {
            content.clear();
        }
        fs::write(&sample, &content).unwrap();

        let q_bytes = if iter % 2 == 0 {
            let base = *rng.pick(&xattr_corpus);
            rng.mutate_bytes(base, 128)
        } else {
            let len = rng.gen_range(64);
            rng.random_bytes(len)
        };
        if let Err(err) = xattr::set(&sample, "com.apple.quarantine", &q_bytes) {
            if err.kind() == ErrorKind::Unsupported {
                return;
            }
            panic!("seed={seed} iter={iter} failed to set quarantine xattr: {err}");
        }

        let findings = check.audit(&ctx).unwrap_or_else(|e| {
            panic!("seed={seed} iter={iter} QuarantineCheck::audit failed: {e}")
        });
        assert!(
            findings.len() <= ctx.quarantine_cap,
            "seed={seed} iter={iter} exceeded quarantine_cap={}",
            ctx.quarantine_cap
        );
        let ids: HashSet<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(
            ids.len(),
            findings.len(),
            "seed={seed} iter={iter} duplicate IDs"
        );
    }
}
