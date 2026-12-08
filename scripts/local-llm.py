#!/usr/bin/env python3
"""Delegate bounded drafting work to the local Ollama model and validate what comes back.

Subcommands:
  translate --source it.lproj/Localizable.strings --target en.lproj/Localizable.strings
  ask --task doc|summary   (reads the material from stdin, prints a draft)
  --self-test

Every output is a draft: the calling developer or agent must read it before using it.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request

# `python3 -I` leaves the script folder off the import path.
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from repo_paths import REPO_ROOT, inside_repo  # noqa: E402

DEFAULT_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "qwen2.5-coder:3b"
BATCH_SIZE = 10
ATTEMPTS = 2
MAX_INPUT_CHARS = 12_000


# Written so that no two quantifiers can match the same text, which keeps matching linear.
ENTRY = re.compile(
    r"(?:/\*(?P<context>[^*]*(?:\*(?!/)[^*]*)*)\*/\s*)?"
    r'"(?P<key>[^"\\]*(?:\\.[^"\\]*)*)"\s*=\s*'
    r'"(?P<value>[^"\\]*(?:\\.[^"\\]*)*)"\s*;',
    re.S,
)
SPECIFIER = re.compile(r"%(?:\d+\$)?(?:\.\d+)?(?:ll|l)?[@dfus%]")
ASK_PROMPTS = {
    "doc": "Write a one or two line Swift/Rust `///` doc comment for this code. Output only the comment.\n\n",
    "summary": "Summarize this in at most 4 short bullet points. State only what is present. No preamble.\n\n",
}


def unescape(value: str) -> str:
    """Decode the escapes used in `.strings` values."""
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), value)


def escape(value: str) -> str:
    """Encode a value for a `.strings` file."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\t", "\\t")


def parse_strings(text: str) -> list[tuple[str, str, str]]:
    """Return `(key, value, context)` for every entry, in file order."""
    return [
        (unescape(m.group("key")), unescape(m.group("value")), (m.group("context") or "").strip())
        for m in ENTRY.finditer(text)
    ]


def render_strings(entries: list[tuple[str, str, str]]) -> str:
    """Serialize entries, keeping each context comment."""
    blocks = []
    for key, value, context in entries:
        comment = f"/* {context} */\n" if context else ""
        blocks.append(f'{comment}"{escape(key)}" = "{escape(value)}";\n')
    return "\n".join(blocks)


def validate(source: dict, output: dict) -> list[str]:
    """Return keys whose translation is missing, extra, empty or structurally changed."""
    rejected = [key for key in output if key not in source]
    for key, original in source.items():
        value = output.get(key)
        if (
            not isinstance(value, str)
            or not value.strip()
            or sorted(SPECIFIER.findall(value)) != sorted(SPECIFIER.findall(original))
            or value.count("\n") != original.count("\n")
        ):
            rejected.append(key)
    return rejected


def generate(prompt: str, as_json: bool) -> str:
    """Send one prompt to the local Ollama server and return its text."""
    base_url = os.environ.get("OLLAMA_BASE_URL", DEFAULT_BASE_URL).rstrip("/")
    payload = {
        "model": os.environ.get("OLLAMA_MODEL", DEFAULT_MODEL),
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.1},
    }
    if as_json:
        payload["format"] = "json"
    request = urllib.request.Request(
        f"{base_url}/api/generate", json.dumps(payload).encode("utf-8"), {"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=180) as response:
        return str(json.loads(response.read().decode("utf-8")).get("response", ""))


def translate_batch(batch: list[tuple[str, str, str]]) -> dict:
    """Ask the model for English values of one batch; unparseable output yields nothing."""
    items = {key: {"italian": value, "context": context} for key, value, context in batch}
    prompt = (
        "Translate the 'italian' text of each item to natural English. They are UI strings of a macOS "
        "cleanup and system monitor app; use 'context' to pick the right meaning and Apple's macOS terms. "
        "Keep %@ %d %.1f %% placeholders and line breaks. Reply with one JSON object mapping each key to "
        "its English string only.\n" + json.dumps(items, ensure_ascii=False)
    )
    try:
        result = json.loads(generate(prompt, as_json=True))
    except json.JSONDecodeError:
        return {}
    return result if isinstance(result, dict) else {}


def run_translate(source_path: str, target_path: str) -> int:
    """Translate keys missing from the target table, writing only entries that validate."""
    source_path, target_path = inside_repo(source_path), inside_repo(target_path)
    with open(source_path, encoding="utf-8") as handle:
        source = parse_strings(handle.read())
    translated = {}
    if os.path.exists(target_path):
        with open(target_path, encoding="utf-8") as handle:
            translated = {key: value for key, value, _ in parse_strings(handle.read())}
    pending = [entry for entry in source if entry[0] not in translated]
    total = len(pending)
    for _ in range(ATTEMPTS):
        remaining = []
        for start in range(0, len(pending), BATCH_SIZE):
            batch = pending[start : start + BATCH_SIZE]
            output = translate_batch(batch)
            bad = set(validate({key: value for key, value, _ in batch}, output))
            for entry in batch:
                if entry[0] in bad:
                    remaining.append(entry)
                else:
                    translated[entry[0]] = output[entry[0]]
        pending = remaining
    entries = [(key, translated[key], context) for key, _, context in source if key in translated]
    with open(target_path, "w", encoding="utf-8") as handle:
        handle.write(render_strings(entries))
    print(f"[local-llm] translated {total - len(pending)}/{total}; review every new line", file=sys.stderr)
    for key, value, _ in pending:
        print(f"[local-llm] rejected, translate by hand: {key} = {value!r}", file=sys.stderr)
    for key, value, _ in source:
        if translated.get(key) == value and " " in value:
            print(f"[local-llm] unchanged from Italian, check: {key} = {value!r}", file=sys.stderr)
    return 1 if pending else 0


def self_test() -> None:
    """Check parsing, escaping and validation without contacting the model."""
    text = '/* Quit button */\n"a.quit" = "Esci";\n\n/* Two\\nlines */\n"a.two" = "Riga \\"1\\"\\n%@";\n'
    entries = parse_strings(text)
    assert entries == [("a.quit", "Esci", "Quit button"), ("a.two", 'Riga "1"\n%@', "Two\\nlines")], entries
    assert parse_strings(render_strings(entries)) == entries
    source = {"k": "Pulisci %@ (%d)"}
    assert validate(source, {"k": "Clean %@ (%d)"}) == []
    assert validate(source, {"k": "Clean (%d)"}) == ["k"], "dropped specifier"
    assert validate(source, {"k": "  "}) == ["k"], "empty value"
    assert validate(source, {}) == ["k"], "missing key"
    assert validate(source, {"k": "Clean %@ (%d)", "x": "y"}) == ["x"], "extra key"
    assert validate({"k": "a\nb"}, {"k": "a b"}) == ["k"], "lost line break"
    for outside in ("/etc/passwd", os.path.join(REPO_ROOT, "..", "x.strings")):
        try:
            inside_repo(outside)
        except ValueError:
            continue
        raise AssertionError(f"accepted a path outside the repository: {outside}")
    assert inside_repo(__file__).name == "local-llm.py"
    print("self-test passed")


def main() -> int:
    """Parse the command line and run the chosen subcommand."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    commands = parser.add_subparsers(dest="command")
    translate = commands.add_parser("translate")
    translate.add_argument("--source", required=True)
    translate.add_argument("--target", required=True)
    ask = commands.add_parser("ask")
    ask.add_argument("--task", choices=sorted(ASK_PROMPTS), required=True)
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0
    try:
        if args.command == "translate":
            return run_translate(args.source, args.target)
        if args.command == "ask":
            print(generate(ASK_PROMPTS[args.task] + sys.stdin.read()[:MAX_INPUT_CHARS], as_json=False).strip())
            return 0
    except (OSError, ValueError) as exc:
        print(f"[local-llm] failed: {exc}", file=sys.stderr)
        return 1
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
