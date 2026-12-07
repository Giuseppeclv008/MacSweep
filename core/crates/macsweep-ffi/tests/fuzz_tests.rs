use std::env;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use macsweep_core::{
    macsweep_clean_execute, macsweep_disable_user_agent, macsweep_free_string, macsweep_init,
    macsweep_smart_scan_cancel, macsweep_smart_scan_drop, macsweep_smart_scan_poll,
    macsweep_smart_scan_start,
};
use serde_json::Value;

const DEFAULT_FUZZ_SEED: u64 = 0x4D41_4353_5745_4550;
const DEFAULT_FUZZ_ITERS: usize = 500;

/// Deterministic SplitMix64 PRNG for reproducible C-ABI fuzzing.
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

    /// Generates `len` non-NUL bytes suitable for constructing C strings (including invalid UTF-8).
    fn random_c_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 1);
        for _ in 0..len {
            let b = ((self.next_u64() % 255) + 1) as u8;
            out.push(b);
        }
        out.push(0);
        out
    }

    /// Mutates a base slice while keeping it NUL-free until the trailing terminator.
    fn mutate_c_bytes(&mut self, base: &[u8], max_len: usize) -> Vec<u8> {
        let mut buf: Vec<u8> = base.iter().copied().filter(|&b| b != 0).collect();
        let rounds = 1 + self.gen_range(6);
        for _ in 0..rounds {
            match self.gen_range(4) {
                0 if !buf.is_empty() => {
                    let idx = self.gen_range(buf.len());
                    let b = ((self.next_u64() % 255) + 1) as u8;
                    buf[idx] = b;
                }
                1 if buf.len() < max_len => {
                    let idx = self.gen_range(buf.len() + 1);
                    let b = ((self.next_u64() % 255) + 1) as u8;
                    buf.insert(idx, b);
                }
                2 if !buf.is_empty() => {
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
        buf.push(0);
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

/// Decodes a raw JSON C-string pointer returned by `macsweep_*` and always frees it.
unsafe fn decode_and_free(ptr: *mut c_char, context: &str) -> Value {
    assert!(!ptr.is_null(), "{context}: FFI returned NULL pointer");
    let text = CStr::from_ptr(ptr)
        .to_str()
        .unwrap_or_else(|e| panic!("{context}: invalid UTF-8 from FFI: {e}"))
        .to_string();
    macsweep_free_string(ptr);
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{context}: invalid JSON from FFI ({text:?}): {e}"))
}

#[test]
fn fuzz_ffi_c_abi_boundaries() {
    let (seed, iters) = fuzz_config();
    let mut rng = FuzzRng::new(seed);

    let invalid_c_inputs: [&[u8]; 5] = [
        b"",
        b"{not valid json",
        b"\xff\xfe\xfd",
        b"   \x80  ",
        b"{\"unknown_only\":123,",
    ];
    let adversarial_paths = [
        "/System/Library",
        "/Library/LaunchDaemons/com.apple.sshd.plist",
        "/usr/bin/true",
        "relative/target",
        "/nonexistent/../../etc/passwd",
        "/tmp/not-a-plist.txt",
        "",
        "   ",
    ];
    let categories = [
        "DevJunk",
        "UserCaches",
        "UserLogs",
        "AppLeftovers",
        "LargeAndOldFiles",
        "UserTrash",
    ];

    for iter in 0..iters {
        // 1. Freeing NULL must always be a safe no-op.
        unsafe { macsweep_free_string(std::ptr::null_mut()) };

        // 2. macsweep_init with invalid UTF-8 / malformed JSON must fail cleanly before OnceLock::set.
        let init_bytes = if iter % 2 == 0 {
            let base = *rng.pick(&invalid_c_inputs);
            rng.mutate_c_bytes(base, 256)
        } else {
            let len = rng.gen_range(128);
            rng.random_c_bytes(len)
        };
        let init_rc = unsafe { macsweep_init(init_bytes.as_ptr().cast::<c_char>()) };
        assert!(
            init_rc == 0 || init_rc == -1,
            "seed={seed} iter={iter} unexpected macsweep_init rc={init_rc}"
        );

        // 3. macsweep_smart_scan_start with invalid UTF-8 or malformed JSON must return 0 (no background scan spawned).
        let scan_bytes = if iter % 2 == 0 {
            let base = *rng.pick(&invalid_c_inputs);
            rng.mutate_c_bytes(base, 256)
        } else {
            let len = rng.gen_range(128);
            rng.random_c_bytes(len)
        };
        if std::str::from_utf8(&scan_bytes[..scan_bytes.len() - 1])
            .ok()
            .is_none_or(|s| !s.trim().is_empty() && serde_json::from_str::<Value>(s).is_err())
        {
            let scan_id =
                unsafe { macsweep_smart_scan_start(scan_bytes.as_ptr().cast::<c_char>()) };
            assert_eq!(
                scan_id, 0,
                "seed={seed} iter={iter} malformed scan options unexpectedly returned scan_id={scan_id}"
            );
        }

        // 4. Unknown scan_id handling for poll / cancel / drop.
        let unknown_id = match iter % 4 {
            0 => 0,
            1 => u64::MAX,
            _ => rng.next_u64() | 0x8000_0000_0000_0000,
        };
        let poll_val = unsafe {
            decode_and_free(
                macsweep_smart_scan_poll(unknown_id),
                &format!("seed={seed} iter={iter} macsweep_smart_scan_poll"),
            )
        };
        assert_eq!(
            poll_val.get("ok").and_then(Value::as_bool),
            Some(false),
            "seed={seed} iter={iter} expected error envelope for unknown scan_id={unknown_id}"
        );
        assert_eq!(
            macsweep_smart_scan_cancel(unknown_id),
            -1,
            "seed={seed} iter={iter} expected -1 cancelling unknown scan_id={unknown_id}"
        );
        macsweep_smart_scan_drop(unknown_id);

        // 5. macsweep_clean_execute strictly dry_run=true or invalid inputs (never mutates disk).
        let clean_cstr = match iter % 3 {
            0 => {
                let category = rng.pick(&categories);
                let path = rng.pick(&adversarial_paths);
                let json = serde_json::json!({
                    "dry_run": true,
                    "confirm_permanent_trash": iter % 2 == 0,
                    "targets": [{ "category": category, "path": path }]
                })
                .to_string();
                CString::new(json).unwrap().into_bytes_with_nul()
            }
            1 => {
                let base = *rng.pick(&invalid_c_inputs);
                let bytes = rng.mutate_c_bytes(base, 256);
                // Ensure random mutations never accidentally turn into `dry_run: false`.
                if bytes.starts_with(b"{") {
                    b"{malformed".to_vec()
                } else {
                    bytes
                }
            }
            _ => {
                let len = rng.gen_range(128);
                let bytes = rng.random_c_bytes(len);
                if let Ok(s) = std::str::from_utf8(&bytes[..bytes.len() - 1]) {
                    if serde_json::from_str::<Value>(s).is_ok() {
                        b"{invalid".to_vec()
                    } else {
                        bytes
                    }
                } else {
                    bytes
                }
            }
        };
        let clean_ptr = if iter % 17 == 0 {
            unsafe { macsweep_clean_execute(std::ptr::null()) }
        } else {
            unsafe { macsweep_clean_execute(clean_cstr.as_ptr().cast::<c_char>()) }
        };
        let clean_val = unsafe {
            decode_and_free(
                clean_ptr,
                &format!("seed={seed} iter={iter} macsweep_clean_execute"),
            )
        };
        assert!(
            clean_val.get("ok").and_then(Value::as_bool).is_some(),
            "seed={seed} iter={iter} missing boolean `ok` in clean response: {clean_val:?}"
        );

        // 6. macsweep_disable_user_agent strictly with NULL / invalid / rejected paths.
        let agent_ptr = if iter % 11 == 0 {
            unsafe { macsweep_disable_user_agent(std::ptr::null()) }
        } else if iter % 3 == 0 {
            let path = rng.pick(&adversarial_paths);
            let cstr = CString::new(*path).unwrap();
            unsafe { macsweep_disable_user_agent(cstr.as_ptr()) }
        } else {
            let len = rng.gen_range(96);
            let mut raw = rng.random_c_bytes(len);
            // Keep generated random paths non-empty and never pointing into an actual ~/Library/LaunchAgents/*.plist
            if !raw.starts_with(b"/System/") && !raw.starts_with(b"bad:") {
                raw.splice(0..0, b"/System/NonExistent/".iter().copied());
            }
            unsafe { macsweep_disable_user_agent(raw.as_ptr().cast::<c_char>()) }
        };
        let agent_val = unsafe {
            decode_and_free(
                agent_ptr,
                &format!("seed={seed} iter={iter} macsweep_disable_user_agent"),
            )
        };
        assert_eq!(
            agent_val.get("ok").and_then(Value::as_bool),
            Some(false),
            "seed={seed} iter={iter} adversarial disable_user_agent unexpectedly succeeded: {agent_val:?}"
        );
    }
}
