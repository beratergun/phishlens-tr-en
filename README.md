# PhishLens TR/EN

PhishLens TR/EN is an explainable, local phishing-risk analyzer for Turkish and English
messages and URLs. It produces an advisory `LOW`, `MEDIUM`, or `HIGH` result and lists
the bounded rules that contributed to that result.

## Problem

Suspicious messages often combine urgent language, credential requests, and misleading
URLs. Reviewing those signals manually is slow, while an opaque classification does not
help a reviewer understand what needs attention.

## Why this project exists

This project demonstrates a transparent, deterministic first-pass analysis that works
without sending the submitted text or URL to a remote service. It is intended to support
human review, not replace it.

## Features

- Turkish and English social-engineering language checks
- Lexical URL checks without visiting or resolving the URL
- Explainable, deduplicated finding codes and a bounded `0–100` score
- Human-readable or JSON command-line output
- Maximum input lengths and at most eight URLs extracted from message text
- No DNS lookup, remote fetch, attachment execution, or transcript storage

## Project structure

- `src/phishlens/analyzer.py`: normalization, bounded rules, URL checks, and scoring
- `src/phishlens/cli.py`: command-line interface
- `tests/test_analyzer.py`: deterministic benign, phishing, malformed, and boundary tests
- `docs/threat-model.md`: scope, trust boundaries, and non-goals
- `.github/workflows/tests.yml`: clean-checkout Python test job

## Setup

Python 3.12 is used in CI. The runtime code has no third-party dependencies.

PowerShell:

```powershell
$env:PYTHONPATH = "src"
```

Bash:

```bash
export PYTHONPATH=src
```

## Usage

```bash
python -m phishlens.cli --text "Hesabınız askıya alındı. Hemen giriş yapın: http://paypa1-login.example/login"
python -m phishlens.cli --url "http://127.0.0.1/login" --json
```

The result is advisory; it is not a guarantee that content is safe or malicious.

## Tests

```bash
python -m unittest discover -s tests -v
```

Tests cover Turkish and English phishing indicators, benign boundaries, explainable
findings, malformed URLs, bounded input, and invalid input types.

## Engineering decisions

- Rules and weights are constants so the result is deterministic and auditable.
- URL analysis is lexical only; avoiding remote access prevents analysis from contacting a
  potentially malicious host.
- Finding codes are deduplicated before scoring so repeated copies of one signal do not
  inflate the result.
- Input and extracted-URL counts are bounded to keep work predictable.

## Limitations

- Rule-based checks cannot detect every phishing technique and can produce false positives
  or false negatives.
- The analyzer does not inspect redirects, DNS, certificates, page content, attachments, or
  sender reputation.
- Language coverage is intentionally limited to the included Turkish and English phrases.

## Possible improvements

- Add versioned, reviewed rule packs with regression fixtures.
- Add more benign-boundary examples for each language.
- Add optional offline parsing for additional message-export formats.

## Security and privacy

Analysis is local and stateless. The library does not make network requests or persist
submitted text, URLs, or results. The CLI prints results to the caller's terminal, so the
caller remains responsible for terminal history and redirected output. Do not treat a low
score as permission to open an untrusted link.

## License

Licensed under the MIT License. See `LICENSE`.
