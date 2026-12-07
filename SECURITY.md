# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.2.x` | Yes |
| `0.1.x` | Security fixes via upgrade to `0.2.x` |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, submit vulnerability reports privately through [GitHub Security Advisories](https://github.com/Giuseppeclv008/MacSweep/security/advisories/new). Published advisories are listed at [MacSweep Security Advisories](https://github.com/Giuseppeclv008/MacSweep/security/advisories).

Please include:
- Affected component or crate (`macsweep-safety`, `macsweep-cleaner`, `macsweep-ffi`, `MacSweepKit`, etc.)
- Reproduction steps or proof-of-concept
- Potential impact on path containment, privilege boundaries, or user data

## Response & Coordinated Disclosure Policy

- **Acknowledgement SLA:** Reports submitted through private [GitHub Security Advisories](https://github.com/Giuseppeclv008/MacSweep/security/advisories/new) are acknowledged within **72 hours**.
- **Triage & Remediation:** Confirmed vulnerabilities are triaged promptly, patched on a private advisory fork, and released with updated build artifacts and release checksums.
- **Coordinated Public Disclosure:** Advisory details are published at [MacSweep Security Advisories](https://github.com/Giuseppeclv008/MacSweep/security/advisories) only after a fixed version is released so users have time to update safely.

## Security & Safety Design Summary

- **No privilege escalation:** MacSweep never elevates to root or installs privileged helper daemons.
- **Trash-first deletion:** Cleanup moves files to the macOS Trash (`NSFileManager.trashItem`) by default; permanent deletion is strictly scoped to `UserTrash` with explicit confirmation.
- **Path & symlink containment:** `macsweep-safety` resolves path components step-by-step and rejects symlink escapes, root directories, and protected system/home paths before deletion or agent disablement.
- **Authentication gate on mutations:** Touch ID / password authentication (`LAContext`) is enforced before any non-dry-run deletion or user LaunchAgent disable (`~/Library/LaunchAgents/*.plist` only).
- **Zero unprompted Smart Scan & opt-in Wi-Fi SSID:** Smart Scan performs zero password prompts; `sfltool dumpbtm` and `CoreLocation` Wi-Fi SSID lookup trigger only on explicit user click.
- **Hybrid post-quantum release signing:** Releases support detached `Ed25519 + ML-DSA-65` (NIST FIPS 204) signatures (`SHA256SUMS.txt.pqc.sig.json`) over `SHA256SUMS.txt` using non-short-circuiting dual verification against the pinned public key in `resources/release-signing-pub.json`. Both signatures and SHA-256 checksums are verified in-app before downloading update archives whenever a release signing key is configured.
