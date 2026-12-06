#!/usr/bin/env python3
"""Fail-open Git prepare-commit-msg generator powered by local Ollama."""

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


def generate_commit_message(diff: str, base_url: str, preferred_model: str, timeout: float) -> str | None:
    """Generate a Conventional Commit message via local Ollama."""
    model, err = resolve_model(base_url, preferred_model, timeout)
    if not model:
        if err:
            print(f"[ollama-commit-msg] {err}", file=sys.stderr)
        return None

    prompt = (
        "Write a concise Conventional Commit message for this staged git diff.\n"
        "Rules:\n"
        "- Format: <type>(<optional scope>): <subject>\n"
        "- Allowed types: feat, fix, chore, docs, refactor, test, ci, perf\n"
        "- Subject <= 50 characters, imperative mood, lowercase description, no trailing period\n"
        "- Add a short bullet body only if the diff needs non-obvious explanation\n"
        "- Output ONLY the commit message text with no markdown fences or commentary.\n\n"
        f"Diff:\n{diff}"
    )
    payload = {
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.1, "num_predict": 120},
    }
    try:
        resp = http_json(f"{base_url.rstrip('/')}/api/generate", payload, timeout)
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        print(f"[ollama-commit-msg] generation failed ({exc})", file=sys.stderr)
        return None

    cleaned = clean_commit_output(str(resp.get("response", "")))
    return cleaned or None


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
    if args == ["--stdout"]:
        diff = read_staged_diff()
        if not diff:
            print("[ollama-commit-msg] no staged changes", file=sys.stderr)
            return 0
        msg = generate_commit_message(diff, base_url, preferred_model, timeout)
        if msg:
            print(msg)
        return 0

    if not args:
        print("usage: ollama-commit-msg.py <commit_msg_file> [source] [sha] | --stdout", file=sys.stderr)
        return 0

    msg_file = args[0]
    source = args[1] if len(args) > 1 else ""
    if source in SKIP_SOURCES:
        return 0

    diff = read_staged_diff()
    if not diff:
        return 0

    msg = generate_commit_message(diff, base_url, preferred_model, timeout)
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
