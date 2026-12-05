# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` in this repository). Include:
- Affected component or crate (`macsweep-safety`, `macsweep-cleaner`, `macsweep-ffi`, `MacSweepKit`, etc.)
- Reproduction steps or proof-of-concept
- Potential impact on path containment, privilege boundaries, or user data

## Security & Safety Design Summary

- **No privilege escalation:** MacSweep never elevates to root or installs privileged helper daemons.
- **Trash-first deletion:** Cleanup moves files to the macOS Trash (`NSFileManager.trashItem`) by default; permanent deletion is strictly scoped to `UserTrash` with explicit confirmation.
- **Path & symlink containment:** `macsweep-safety` resolves path components step-by-step and rejects symlink escapes, root directories, and protected system/home paths before deletion or agent disablement.
- **Authentication gate on mutations:** Touch ID / password authentication (`LAContext`) is enforced before any non-dry-run deletion or user LaunchAgent disable (`~/Library/LaunchAgents/*.plist` only).
- **Zero unprompted Smart Scan & opt-in Wi-Fi SSID:** Smart Scan performs zero password prompts; `sfltool dumpbtm` and `CoreLocation` Wi-Fi SSID lookup trigger only on explicit user click.
