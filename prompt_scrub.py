#!/usr/bin/env python3
"""Prompt Scrub CLI: local, best-effort redaction for AI prompts.

Usage: python prompt_scrub.py [FILE|-] [--check] [--stats]
       python prompt_scrub.py --self-test

Reads UTF-8 from a file or stdin. Writes redacted text to stdout.
--check reports counts only and exits 1 if matches are found.
--stats prints counts to stderr, never the original matches.
No network access or third-party dependencies. Review output manually:
regexes are imperfect and cannot guarantee privacy.
"""
import argparse
import json
import re
import sys
import unittest
from collections import Counter
from pathlib import Path

VERSION = "0.1.0"
RULES = [
    ("PRIVATE_KEY", re.compile(
        r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?"
        r"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("TOKEN", re.compile(
        r"\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{16,}|"
        r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("BEARER", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*")),
    ("CREDENTIAL", re.compile(
        r"(?i)\b(?:api[_-]?key|password|secret|access[_-]?token)"
        r"\s*[:=]\s*(?:\"[^\"\r\n]+\"|'[^'\r\n]+'|[^\s,;]+)")),
    ("EMAIL", re.compile(
        r"(?i)\b[A-Z0-9.!#$%&'*+/=?^_{}|~-]+@"
        r"[A-Z0-9.-]+\.[A-Z]{2,}\b")),
    ("IPV4", re.compile(
        r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
        r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\d.])")),
]


def scrub(text):
    """Return redacted text and per-rule counts; never retain original values."""
    counts = Counter()
    # Work against the original text, resolving overlapping matches by
    # position and length so a credential containing a token is one match.
    spans = []
    for kind, pattern in RULES:
        for match in pattern.finditer(text):
            spans.append((match.start(), match.end(), kind))
    spans.sort(key=lambda item: (item[0], -item[1]))
    merged = []
    for start, end, kind in spans:
        if merged and start < merged[-1][1]:
            old_start, old_end, old_kind = merged[-1]
            merged[-1] = (old_start, max(old_end, end), old_kind)
        else:
            merged.append((start, end, kind))
    parts = []
    cursor = 0
    for start, end, kind in merged:
        parts.extend((text[cursor:start], "[REDACTED_" + kind + "]"))
        counts[kind] += 1
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts), dict(counts)


class ScrubTests(unittest.TestCase):
    def test_email(self):
        self.assertEqual(scrub("Contact a@example.test!"),
                         ("Contact [REDACTED_EMAIL]!", {"EMAIL": 1}))

    def test_token(self):
        token = "sk-" + "x" * 24
        self.assertNotIn(token, scrub("Use " + token)[0])

    def test_overlapping(self):
        token = "sk-" + "x" * 24
        result, counts = scrub("api_key=" + token)
        self.assertEqual(result, "[REDACTED_CREDENTIAL]")
        self.assertEqual(counts, {"CREDENTIAL": 1})

    def test_private_key(self):
        text = "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----"
        self.assertEqual(scrub(text)[0], "[REDACTED_PRIVATE_KEY]")

    def test_ip_and_repeat(self):
        text = "192.0.2.1 and 192.0.2.1"
        self.assertEqual(scrub(text)[1], {"IPV4": 2})

    def test_clean_and_idempotent(self):
        self.assertEqual(scrub("Write a sorting function."), ("Write a sorting function.", {}))
        result, _ = scrub("a@example.test")
        self.assertEqual(scrub(result), (result, {}))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("file", nargs="?", default="-", help="UTF-8 input file or stdin")
    parser.add_argument("--check", action="store_true", help="counts only; exit 1 on match")
    parser.add_argument("--stats", action="store_true", help="print JSON counts to stderr")
    parser.add_argument("--self-test", action="store_true", help="run built-in unit tests")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(ScrubTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    try:
        text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        print("Could not read UTF-8 input.", file=sys.stderr)
        return 2
    result, counts = scrub(text)
    if args.stats or args.check:
        print(json.dumps({"total": sum(counts.values()), "matches": counts}, sort_keys=True),
              file=sys.stderr)
    if args.check:
        return 1 if counts else 0
    sys.stdout.write(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
