# Prompt Scrub CLI

An offline, dependency-free Python utility for cleaning AI prompts and logs before sharing them with an AI assistant. It detects common credential patterns, email addresses, IPv4 addresses, bearer tokens and private-key blocks, replacing them with labeled placeholders.

## Quick start

Requires Python 3.8 or later. No packages, API keys or internet connection are required.

```sh
git clone https://github.com/abhistudio02/prompt-scrub-cli.git
cd prompt-scrub-cli
python3 prompt_scrub.py --help
python3 prompt_scrub.py prompt.txt > cleaned.txt
```

Review `cleaned.txt` before sharing it.

```sh
printf 'Contact demo@example.test\n' | python3 prompt_scrub.py --stats
```

Output: `Contact [REDACTED_EMAIL]`

## Commands

- `python3 prompt_scrub.py FILE`: output cleaned text; pass `-` or omit FILE to read stdin.
- `python3 prompt_scrub.py FILE --stats`: also report redaction counts (JSON on stderr).
- `python3 prompt_scrub.py FILE --check`: print counts only; exit 1 if matches exist, 0 otherwise.
- `python3 prompt_scrub.py --self-test`: run the six built-in unit tests.
- `python3 prompt_scrub.py --version`: print the version.

## Privacy and limitations

All processing stays in the local Python process. This is a **best-effort regex-based helper**, not an AI model or a comprehensive DLP scanner. It can miss secrets, names, phone numbers, encoded values or novel token formats and can redact harmless text. Never treat a clean result as proof that a document is safe to share. Do not submit sensitive data to GitHub issues; use fabricated examples.

## Contributing

Bug reports and pull requests are welcome. Provide synthetic inputs and expected outputs, add a regression test in `ScrubTests`, then run `python3 prompt_scrub.py --self-test`.

## License

MIT. See [LICENSE](LICENSE).
