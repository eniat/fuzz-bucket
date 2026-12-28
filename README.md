# FuzzBucket

[![tests](https://github.com/eniat/fuzz-bucket/actions/workflows/tests.yml/badge.svg)](https://github.com/eniat/fuzz-bucket/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](pyproject.toml)
[![Licence](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

A web vulnerability fuzzer for authorised testing.

- **Whole app or one request.** It crawls the endpoints and forms and fuzzes them, or takes a single URL, a form body or a captured request and tests exactly that, like `sqlmap -r`.
- **Findings with proof.** The noisy classes confirm themselves before reporting: a command runs real arithmetic, a template actually evaluates, a redirect really points off-site. Each finding has a confidence tier and a replayable `curl`.
- **Next to Burp and sqlmap.** It complements them; it does not replace them.

> **Authorised use only.** Run FuzzBucket only against systems you own or have written permission to test, and stay in scope. It sends real attack traffic and can trigger alerts, lockouts or errors. By default it skips URLs and forms whose names look destructive (logout, delete, reset, password and similar) and caps its request rate. That is a word list, not a guarantee: a state-changing endpoint with an ordinary name is still tested, POST forms included unless you pass `--safe`. Confirming scope and authorisation before every engagement is on you.

![The FuzzBucket banner and a sample run with the findings table](docs/images/run.png)

## Install

Python 3.10 or later. With pipx (recommended, keeps it isolated):

```bash
pipx install git+https://github.com/eniat/fuzz-bucket
```

Or from a clone:

```bash
git clone https://github.com/eniat/fuzz-bucket
cd fuzz-bucket
python -m venv .venv && source .venv/bin/activate
pip install -U pip
pip install .          # ".[dev]" adds pytest, coverage, ruff and mypy
```

DOM XSS and the dynamic crawler also need Chrome and the `browser` extra. See [The browser](docs/browser.md).

## Quick start

See what a command would do, without sending anything:

```bash
fuzzbucket "https://target.tld/item?id=1&cat=2" --checks sqli,xss --dry-run
```

One endpoint, narrowed to `id`:

```bash
fuzzbucket "https://target.tld/item?id=1&cat=2" --checks sqli -p id
```

A captured Burp request, writing a report folder:

```bash
fuzzbucket -r request.txt -p id --checks sqli --out ./reports
```

Crawl a whole app and run every check, logged in:

```bash
fuzzbucket https://target.tld --use-crawler --checks all \
  --auth --username user --password pass --login-path /login --out ./reports
```

An API, from its OpenAPI or Swagger spec:

```bash
fuzzbucket --openapi https://api.target.tld/openapi.json --checks sqli,xss,cmdi,ssti
```

Exit codes, for CI: `0` nothing confirmed or firm, `1` findings, `2` the scan did not run as asked (it wins over `1`), `130` interrupted. [What leads to a `2`](docs/output.md#exit-codes).

## What it checks

`--checks` takes a comma-separated list (repeatable); `all` runs the lot.

| Token | What it does |
|---|---|
| `sqli` | SQL injection, error/content based, on URL params and form fields, with per-parameter attribution. A changed page only counts once a true and a false condition made of the same characters give different answers |
| `sqli-blind` | Blind SQLi: boolean difference (the pair must repeat, also when written another way) and timing, confirmed one request at a time with no delay, the delay and three times the delay |
| `xss` | Reflected XSS in query params and forms (tokenised payloads, one reflection probe per field). A payload that lands inside a JavaScript string, comment or template literal does not count |
| `xss-stored` | Stored XSS (submit, then open the form's page and the page the submit redirected to) |
| `xss-dom` | XSS in a real headless browser, confirmed when the script runs (needs the `browser` extra) |
| `traversal` | Path traversal in the URL path, tried in the target's directory and each parent |
| `traversal-params` | Traversal through a query-value (`?file=...`) |
| `cmdi` | Command injection, proven by an arithmetic echo marker (blind timing with `--config`) |
| `ssti` | Server-side template injection across Jinja2/Twig, Mako/Freemarker, ERB, Smarty, Razor |
| `redirect` | Open redirect, confirmed by an off-site `Location` (or a meta/JS redirect) |
| `crlf` | CRLF / response header injection, confirmed by a reflected marker header |

## Before you point it at something real

- **Set the scope.** `--scope REGEX` is an allowlist for the crawler, the checks and the browser. `--exclude` adds to the built-in denylist and `--allow` re-permits something it blocks.
- **SQL payloads can change data.** `' OR 1=1` behind a form that updates or deletes can hit the whole table. Test such forms on a copy, or use `--safe` to leave crawled POST forms out.
- **`--checks all` leaves stored-XSS payloads behind** in the target's content.
- **Slow it down** with `--max-rps`, and cap it with `--max-requests` or `--max-time`.
- **Read a report before you share it.** Secrets are redacted by name, which is not a guarantee.

[Scope and safety](docs/safety.md) has the exact rules.

## Documentation

| Page | What is in it |
|---|---|
| [Aiming a run](docs/targeting.md) | Crawling, single requests, JSON, headers and cookies, OpenAPI, parameter mining, payload mutation, out-of-band |
| [Scope and safety](docs/safety.md) | Scope rules, what is sent to forms, authorisation prompt, limits, logins, resume |
| [Output and exit codes](docs/output.md) | Report files, confidence tiers, redaction, every reason for exit `2` |
| [The browser](docs/browser.md) | Setting up Chrome, what it may load, limits over HTTPS |
| [Options and settings](docs/configuration.md) | The flags by group, `--config`, defaults |
| [Benchmarks](docs/benchmarks.md) | Full results by class and tier, and against sqlmap, dalfox and ffuf |

## Benchmarks

Two bundled, deliberately-vulnerable targets with a documented answer key, run entirely on 127.0.0.1:

| Set | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Set 1 | 51 | 4 | 1 | 0.93 | 0.98 | 0.95 |
| Set 2 | 47 | 6 | 3 | 0.89 | 0.94 | 0.91 |

Both targets were written for this project, and issues found on set 2 fed fixes in the engine, so these numbers show where the confirmation logic holds, not real-world recall. [Full results](docs/benchmarks.md).

## Authorisation and safe use

FuzzBucket is an active scanner for authorised web application security testing: penetration tests, in-scope bug-bounty work, and your own staging or lab environments. Only run it against targets you own or are explicitly authorised in writing to test, and stay within the agreed scope. It generates real traffic and can trigger alerts, rate limits, lockouts or application errors; review scan output, logs and saved requests before sharing them, as they can contain sensitive data. The authors accept no liability for misuse. Ensuring testing complies with applicable law, contracts and authorisation boundaries is the operator's responsibility.

## Licence

MIT. See [LICENSE](LICENSE).
