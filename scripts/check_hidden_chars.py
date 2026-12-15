#!/usr/bin/env python3
"""Fail when a tracked text file contains a hidden or bidi control character (Trojan Source, CVE-2021-42574): the embeddings and
overrides U+202A-202E, the isolates U+2066-2069, and zero-width U+200B/200C/200D/2060/FEFF (a BOM at offset 0 is allowed).
RLM/LRM (U+200F/U+200E) are allowed: the Arabic docs and reports use them legitimately. Stdlib only.
Usage: check_hidden_chars.py [REPO]   exit 0 clean, 1 found, 2 error."""
import subprocess
import sys

BAD = {c: f"U+{c:04X}" for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF)}
# Reviewed exceptions: path -> characters it may contain. The Arabic report test asserts the renderer's own isolates literally.
# ponytail: per-file allowlist; switch that test to \u escapes and drop the entry.
ALLOW = {"tests/test_report_formats.py": {0x2066, 0x2069}}


def main(argv):
    root = argv[1] if len(argv) > 1 else "."
    try:
        names = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, check=True).stdout.split(b"\0")
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"cannot list tracked files: {e}", file=sys.stderr)
        return 2
    hits = 0
    for n in filter(None, names):
        try:
            with open(f"{root}/{n.decode('utf-8', 'surrogateescape')}", "rb") as fh:
                data = fh.read()
            text = data.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue                                   # deleted in the work tree, or not UTF-8 text
        if "\0" in text:
            continue                                   # binary
        ok = ALLOW.get(n.decode("utf-8", "replace"), set())
        for ln, line in enumerate(text.split("\n"), 1):
            for col, ch in enumerate(line, 1):
                if ord(ch) in BAD and ord(ch) not in ok and not (ln == col == 1 and ch == "\ufeff"):
                    print(f"{n.decode('utf-8', 'replace')}:{ln}:{col}: {BAD[ord(ch)]}")
                    hits += 1
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
