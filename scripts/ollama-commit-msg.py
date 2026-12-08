#!/usr/bin/env python3
"""Fail-open Git prepare-commit-msg generator powered by local Ollama.

Only the subject wording comes from the model. The commit type is given by the caller or derived
from the changed files, and every subject must pass `validate_subject`; otherwise a plain subject
built from the file names is used. The output is meant to be used without manual review.

  ollama-commit-msg.py --stdout [--type feat|fix|...] [--scope name]
  ollama-commit-msg.py --self-test
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request

DEFAULT_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "qwen2.5-coder:3b"
DEFAULT_TIMEOUT_SECS = 15
MAX_DIFF_CHARS = 12_000
SKIP_SOURCES = {"message", "template", "merge", "squash", "commit"}
TYPES = ("feat", "fix", "chore", "docs", "refactor", "test", "ci", "perf", "build", "style")
MAX_SUBJECT_CHARS = 72
ATTEMPTS = 2
VENDOR_WORDS = re.compile(r"claude|anthropic|co-authored|openai|chatgpt|copilot|qwen|ollama", re.I)
# Words a subject may use even when the diff does not contain them.
GENERIC_WORDS = set(
    "add adds update updates fix fixes remove removes rename renames move moves improve improves keep keeps "
    "make makes allow allows support supports use uses show shows handle handles prevent prevents replace "
    "replaces record records guard guards when with without from into after before while that this the and "
    "for are not can over past each every also more only new old them their its all any".split()
)


def http_json(url: str, payload: dict | None, timeout: float) -> dict:
    """Perform a local HTTP GET/POST JSON request to Ollama."""
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if payload else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def resolve_model(base_url: str, preferred_model: str, timeout: float) -> tuple[str | None, str | None]:
    """Return an installed Ollama model name or a human-readable fallback reason."""
    tags_url = f"{base_url.rstrip('/')}/api/tags"
    try:
        data = http_json(tags_url, None, timeout)
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return None, f"Ollama unreachable at {base_url} ({exc})"

    installed = [
        entry["name"]
        for entry in data.get("models", [])
        if isinstance(entry, dict) and isinstance(entry.get("name"), str) and entry["name"].strip()
    ]
    if not installed:
        return None, f"no local Ollama models installed; run: ollama pull {DEFAULT_MODEL}"

    if preferred_model in installed:
        return preferred_model, None
    if f"{preferred_model}:latest" in installed:
        return f"{preferred_model}:latest", None
    preferred_base = preferred_model.split(":", 1)[0]
    for candidate in installed:
        if candidate.split(":", 1)[0] == preferred_base:
            return candidate, None

    return installed[0], None


def clean_commit_output(raw: str) -> str:
    """Strip markdown fences or outer quotes from generated commit text."""
    text = raw.strip()
    fence_match = re.match(r"^```[a-zA-Z0-9_-]*\n(.*?)\n```$", text, flags=re.DOTALL)
    if fence_match:
        text = fence_match.group(1).strip()
    if len(text) >= 2 and ((text[0] == '"' and text[-1] == '"') or (text[0] == "'" and text[-1] == "'")):
        text = text[1:-1].strip()
    lines = [line.rstrip() for line in text.splitlines()]
    while lines and not lines[0]:
        lines.pop(0)
    return "\n".join(lines).strip()


def staged_files() -> list[str]:
    """Return the paths of the staged changes."""
    result = subprocess.run(["git", "diff", "--cached", "--name-only"], capture_output=True, text=True, check=False)
    return [line for line in result.stdout.splitlines() if line]


def infer_type(files: list[str]) -> str | None:
    """Return the commit type when the changed files alone decide it."""
    if not files:
        return None
    if all(f.endswith((".md", ".mdx", ".rst")) or f.startswith("docs/") for f in files):
        return "docs"
    if all("/Tests/" in f or "/tests/" in f for f in files):
        return "test"
    if all(f.startswith(".github/") for f in files):
        return "ci"
    return None


def validate_subject(subject: str, evidence: str) -> bool:
    """Accept a short, single-line subject whose meaningful words all occur in the changes."""
    if not subject or "\n" in subject or VENDOR_WORDS.search(subject):
        return False
    if len(subject.split()) < 3 or subject.endswith("."):
        return False
    haystack = evidence.lower()
    words = re.findall(r"[A-Za-z]{3,}", subject)
    return all(w.lower() in GENERIC_WORDS or w.lower().rstrip("s")[:6] in haystack for w in words)


def normalize_subject(line: str, limit: int = 60) -> str:
    """Strip prefixes and quoting, use the imperative, and cut a long line at a clause boundary."""
    subject = re.sub(r"^\w+(\([^)]*\))?!?:\s*", "", line.replace("`", "")).strip().rstrip(".")
    subject = subject[:1].lower() + subject[1:]
    verbs = {"add": "add(?:ed|s)", "update": "update[ds]", "fix": "fix(?:ed|es)", "refactor": "refactor(?:ed|s)",
             "remove": "remove[ds]"}
    for imperative, form in verbs.items():
        subject = re.sub(rf"^{form}\b", imperative, subject)
    while len(subject) > limit:
        cut = max(subject.rfind(mark) for mark in (", ", " and ", " to ", " for ", " in ", " with ", " using "))
        if cut <= 0:
            break
        subject = subject[:cut]
    return subject


def fallback_subject(files: list[str]) -> str:
    """Build a plain, always accurate subject from the changed file names."""
    names = list(dict.fromkeys(os.path.splitext(os.path.basename(f))[0] for f in files))
    extra = f" and {len(names) - 2} more" if len(names) > 2 else ""
    return f"update {', '.join(names[:2])}{extra}"


def compose(commit_type: str, scope: str, subject: str) -> str:
    """Assemble the Conventional Commit line within the length limit."""
    head = f"{commit_type}({scope}): " if scope else f"{commit_type}: "
    return (head + subject)[:MAX_SUBJECT_CHARS].rstrip(" ,")


def self_test() -> None:
    """Check type inference, validation and fallback without contacting the model."""
    assert infer_type(["docs/a.md", "README.md"]) == "docs"
    assert infer_type(["app/Tests/X.swift"]) == "test"
    assert infer_type([".github/workflows/ci.yml"]) == "ci"
    assert infer_type(["app/Sources/X.swift", "README.md"]) is None
    evidence = "app/Sources/SettingsSheetView.swift +footer scroll height"
    assert validate_subject("keep settings footer visible when scroll", "settings footer visible scroll")
    assert not validate_subject("add adaptive polling to settings", evidence), "invented words"
    assert not validate_subject("update footer by claude", evidence + " claude"), "vendor"
    assert not validate_subject("footer", evidence), "too short"
    assert not validate_subject("keep footer.", evidence), "trailing period"
    assert normalize_subject("Added `L10n` strings.") == "add L10n strings"
    long = "update localization strings for docker messages and add many other new localized strings here"
    assert normalize_subject(long) == "update localization strings for docker messages"
    assert fallback_subject(["a/X.swift", "b/Y.swift", "c/Z.md"]) == "update X, Y and 1 more"
    assert compose("fix", "ui", "x" * 100).startswith("fix(ui): x") and len(compose("fix", "ui", "x" * 100)) == 72
    print("self-test passed")


def read_staged_diff() -> str:
    """Return the staged git diff for the current repository."""
    result = subprocess.run(
        ["git", "diff", "--cached", "--no-color"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return ""
    diff = result.stdout.strip()
    if len(diff) > MAX_DIFF_CHARS:
        diff = f"{diff[:MAX_DIFF_CHARS]}\n\n[diff truncated to {MAX_DIFF_CHARS} chars]"
    return diff


def model_subject(diff: str, evidence: str, base_url: str, preferred_model: str, timeout: float) -> str | None:
    """Ask the local model for a subject and return it only if it validates."""
    model, err = resolve_model(base_url, preferred_model, timeout)
    if not model:
        if err:
            print(f"[ollama-commit-msg] {err}", file=sys.stderr)
        return None

    prompt = (
        "Write a git commit subject for this diff: at most 8 words, imperative mood, lowercase, no period, "
        "no type prefix, naming the main change only. Use words that appear in the diff or file names.\n"
        "Examples of good subjects:\n"
        "keep settings footer reachable on short screens\n"
        "quit past open sheets so updates install\n"
        "localize the main window\n"
        "Output only the subject line.\n\n"
        f"Diff:\n{diff}"
    )
    for attempt in range(ATTEMPTS):
        payload = {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.1 + 0.3 * attempt, "num_predict": 60},
        }
        try:
            resp = http_json(f"{base_url.rstrip('/')}/api/generate", payload, timeout)
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            print(f"[ollama-commit-msg] generation failed ({exc})", file=sys.stderr)
            return None
        text = clean_commit_output(str(resp.get("response", "")))
        first = text.splitlines()[0] if text else ""
        subject = normalize_subject(first)
        if len(subject) <= 60 and validate_subject(subject, evidence):
            return subject
    return None


def generate_commit_message(
    commit_type: str | None, scope: str, base_url: str, preferred_model: str, timeout: float
) -> str | None:
    """Return a reviewed-by-rules commit line, or None when the type cannot be decided."""
    diff = read_staged_diff()
    files = staged_files()
    if not diff or not files:
        print("[ollama-commit-msg] no staged changes", file=sys.stderr)
        return None
    commit_type = commit_type or infer_type(files)
    if commit_type not in TYPES:
        print("[ollama-commit-msg] code change: pass --type (or set COMMIT_TYPE)", file=sys.stderr)
        return None
    full = subprocess.run(["git", "diff", "--cached", "--no-color"], capture_output=True, text=True, check=False)
    evidence = "\n".join(files) + "\n" + full.stdout
    subject = model_subject(diff, evidence, base_url, preferred_model, timeout)
    if not subject:
        print("[ollama-commit-msg] model subject rejected, using file names", file=sys.stderr)
        subject = fallback_subject(files)
    return compose(commit_type, scope, subject)


def main() -> int:
    """Entry point reading staged git diff and writing an Ollama commit message when allowed."""
    skip_val = os.environ.get("OLLAMA_SKIP_HOOK", "").strip().lower()
    if skip_val in {"1", "true", "yes"}:
        return 0

    base_url = os.environ.get("OLLAMA_BASE_URL", DEFAULT_BASE_URL)
    preferred_model = os.environ.get("OLLAMA_MODEL", DEFAULT_MODEL)
    try:
        timeout = float(os.environ.get("OLLAMA_TIMEOUT_SECS", str(DEFAULT_TIMEOUT_SECS)))
    except ValueError:
        timeout = float(DEFAULT_TIMEOUT_SECS)

    args = sys.argv[1:]
    if args == ["--self-test"]:
        self_test()
        return 0

    options = {"--type": os.environ.get("COMMIT_TYPE", ""), "--scope": os.environ.get("COMMIT_SCOPE", "")}
    if args and args[0] == "--stdout":
        rest = args[1:]
        for flag, value in zip(rest[::2], rest[1::2]):
            options[flag] = value
        msg = generate_commit_message(options["--type"] or None, options["--scope"], base_url, preferred_model, timeout)
        if not msg:
            return 1
        print(msg)
        return 0

    if not args:
        print("usage: ollama-commit-msg.py <commit_msg_file> [source] [sha] | --stdout | --self-test", file=sys.stderr)
        return 0

    msg_file = args[0]
    source = args[1] if len(args) > 1 else ""
    if source in SKIP_SOURCES:
        return 0

    msg = generate_commit_message(options["--type"] or None, options["--scope"], base_url, preferred_model, timeout)
    if not msg:
        return 0

    try:
        with open(msg_file, "r", encoding="utf-8") as handle:
            existing = handle.read()
        updated = f"{msg}\n\n{existing}" if existing else f"{msg}\n"
        with open(msg_file, "w", encoding="utf-8") as handle:
            handle.write(updated)
    except OSError as exc:
        print(f"[ollama-commit-msg] failed updating {msg_file}: {exc}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
