# FuzzBucket

[![tests](https://github.com/eniat/fuzz-bucket/actions/workflows/tests.yml/badge.svg)](https://github.com/eniat/fuzz-bucket/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](pyproject.toml)
[![Licence](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

A web vulnerability fuzzer for authorised testing. Point it at a whole app and it crawls the endpoints and forms first, then fuzzes them; or aim it at a single URL, a form body or a captured request and it targets exactly that, like `sqlmap -r`. It checks for SQL injection, XSS (reflected, stored and DOM), path traversal, command injection, SSTI, open redirect and CRLF injection. The noisy classes confirm themselves before reporting (a command runs real arithmetic, a template actually evaluates, a redirect really points off-site), so findings come with a confidence tier and replayable evidence, not a guess. It complements Burp and sqlmap; it does not replace them.

> **Authorised use only.** Run FuzzBucket only against systems you own or have written permission to test, and stay in scope. It sends real attack traffic and can trigger alerts, lockouts or errors. By default it avoids logout and state-changing endpoints, caps its request rate, and never submits destructive forms, but confirming scope and authorisation before every engagement is on you.

![The FuzzBucket banner and a sample run with the findings table](docs/images/run.png)

## Install

The base install is light (`requests`, `beautifulsoup4`, `PyYAML`). The browser is only pulled in when you ask for it, so a params/forms/SQLi/targeted run needs no Chrome.

With pipx (recommended, keeps it isolated):

```bash
pipx install git+https://github.com/eniat/fuzz-bucket
```

Or from a clone:

```bash
git clone https://github.com/eniat/fuzz-bucket
cd fuzz-bucket
python -m venv .venv && source .venv/bin/activate
pip install -U pip
pip install .
```

```bash
fuzzbucket --help
```

Extras, when you need them:

```bash
pipx install "git+https://github.com/eniat/fuzz-bucket#egg=fuzz-bucket[browser]"   # DOM XSS + dynamic crawler (Selenium + Chrome)
pip install ".[dev]"                                                               # test suite (pytest), from a clone
```

- Python 3.10 or later.
- DOM XSS and the dynamic crawler need Google Chrome, a ChromeDriver that matches its version, and the `browser` extra. Put the matching `chromedriver` on your `PATH`: FuzzBucket then uses it directly and Selenium makes no online lookups (its usage stats are always turned off). If Chrome cannot start, the tool says why and the run exits `2` instead of skipping the check silently.

## Quick start

Aim it at one endpoint's query params (SQLi), narrowing to `id`:

```bash
fuzzbucket "https://target.tld/item?id=1&cat=2" --checks sqli -p id
```

Active checks on a parameter (command injection, SSTI, open redirect, CRLF):

```bash
fuzzbucket "https://target.tld/ping?host=127.0.0.1" --checks cmdi,ssti,redirect,crlf
```

A captured Burp request, `sqlmap -r` style, writing a report folder:

```bash
# save the request from Burp with "Copy to file", then:
fuzzbucket -r request.txt -p id --checks sqli --out ./reports
```

Crawl a whole app and run every check, authenticated:

```bash
fuzzbucket https://target.tld --use-crawler --checks all \
  --auth --username user --password pass --login-path /login --out ./reports
```

Exit codes, for CI:

- `0`: the scan ran as asked and found nothing confirmed or firm.
- `1`: confirmed or firm findings.
- `2`: the scan did not run as asked. Examples: target unreachable or no response at all, bad `-r` file, bad `--scope`/`--exclude`/`--allow` regex, missing wordlist, dead `--proxy`, target out of scope, Chrome would not start, a lost authenticated session. The reason is printed as `[!] Scan incomplete: ...` and recorded in the report.
- `130`: interrupted with Ctrl-C. Findings so far are still printed and written to the report, marked as partial.

## What it checks

`--checks` takes a comma-separated list (repeatable); `all` runs the lot.

| Token | What it does |
|---|---|
| `sqli` | SQL injection, error/content based, on URL params and form fields, with per-parameter attribution |
| `sqli-blind` | Blind SQLi: boolean difference and timing, confirmed with medians and a serial re-check |
| `xss` | Reflected XSS in query params and forms (tokenised payloads, reflexivity probes) |
| `xss-stored` | Stored XSS (submit, then revisit after a settle window) |
| `xss-dom` | DOM XSS in a real headless browser (needs the `browser` extra) |
| `traversal` | Path traversal, recursing into live 200s with file/extension guards |
| `traversal-params` | Traversal through a query-value (`?file=...`) |
| `cmdi` | Command injection, proven by an arithmetic echo marker (optional blind timing) |
| `ssti` | Server-side template injection across Jinja2/Twig, Mako/Freemarker, ERB, Smarty, Razor |
| `redirect` | Open redirect, confirmed by an off-site `Location` (or a meta/JS redirect) |
| `crlf` | CRLF / response header injection, confirmed by a reflected marker header |

The active checks (`cmdi`, `ssti`, `redirect`, `crlf`) run in targeted mode on the query and body parameters, and during a crawl (`--use-crawler`) over every in-scope discovered endpoint.

## How to aim it

**Crawl, then fuzz.** `--use-crawler` discovers endpoints and forms first (static, dynamic, or both), then fuzzes what it found:

```bash
fuzzbucket https://target.tld --use-crawler --checks xss,sqli
```

**Targeted, no crawl.** Without `--use-crawler` it targets exactly what you give it, taking injection points from the URL query, a `--data` body, or a raw request file. `-p/--param` narrows to named params (and JSON leaves):

```bash
fuzzbucket https://target.tld/login --data "username=a&password=b" --checks xss
```

**JSON API bodies.** A request with `Content-Type: application/json` (or an inline `--data '{...}'`) is parsed and every scalar leaf, nested objects and array items included (`user.name`, `items.0.id`), becomes an injection point, fuzzed with the rest of the body intact:

```bash
fuzzbucket https://api.target.tld/login --data '{"user":"admin","remember":true}' --checks sqli
```

**Headers and cookies.** Fuzz a named header or cookie as the injection point, the rest of the request sent intact:

```bash
fuzzbucket https://target.tld/api --inject-header X-Api-Version --inject-cookie sid --checks sqli
```

Every captured parameter keeps its real value and only the injection point is swapped, so a request that needs a valid id, token or session field still works. `-p` chooses what to fuzz without dropping the rest.

> To match sqlmap, `-r` is `--request` and `-p` is `--param`.

## Payload mutation (filter / WAF evasion)

```bash
fuzzbucket "https://target.tld/item?id=1" --checks sqli --tamper space2comment,randomcase
```

- `--tamper name1,name2` runs every payload through that chain of transforms, in order (sqlmap style).
- `--mutate` instead keeps the originals and adds encoded/recased variants of each.
- `--mutate-cap N` bounds the result (default 5000). `--list-tampers` prints the full set.

Mutation is applied centrally, so it feeds every check. Transforms include URL / double-URL / HTML / byte encoding, random and fixed case, inline and versioned SQL comments, space swaps, `=`→`LIKE`, NUL append and apostrophe mask.

## Discovery (parameter mining)

`--mine` (with `--use-crawler`) widens the attack surface before fuzzing. It
reads each crawled page and its same-origin JavaScript and pulls out:

- parameter names (query keys, input names, `searchParams`/`getParameter`/
  `FormData` calls) that nothing links to directly, and attaches them to the
  discovered endpoints so the fuzzers test them;
- endpoints referenced only from JS (`fetch`, `axios`, XHR, path literals);
- DOM-XSS source-to-sink flows (e.g. `location.hash` -> `innerHTML`,
  `location.search` -> `eval`), reported as tentative `dom_taint` leads with the
  code snippet.

```bash
fuzzbucket https://target.tld --use-crawler --mine --checks xss,sqli --out ./reports
```

Context-aware XSS is always on, for reflected query parameters, forms and stored
XSS: after a reflection is confirmed, FuzzBucket works out where the value landed
(HTML text, a quoted/unquoted attribute, a `<script>` string, an `href`, ...) and
tries break-out payloads tailored to that context first.

## Out-of-band detection

Some injection is blind: the response never changes, but the server can be made
to call home. Point `--oob-host` at a collaborator you control (interactsh, Burp
Collaborator, or any DNS/HTTP sink) and FuzzBucket fires DNS/HTTP callback
payloads (command injection, SSRF, OOB SQLi) at each injection point, minting a
unique `<token>.HOST` per point.

```bash
fuzzbucket "https://target.tld/ping?host=127.0.0.1" --oob-host xyz.oast.pro --oob-poll https://xyz.oast.pro/seen
```

- With `--oob-poll URL` (a collaborator that returns the tokens it has seen),
  hits are confirmed automatically and reported.
- Without it, the token-to-injection-point map is written to
  `oob_correlation.jsonl` in the report folder so you can match a hit on your
  collaborator back to the exact parameter and payload by hand.
- `--oob-classes cmdi,ssrf,sqli` narrows which payload classes are sent.

## Output

By default the console shows a findings table (confirmed and firm; tentative leads go in the report, or add `--report-all`). `--out DIR` writes a timestamped per-target folder:

- `findings.json` — every finding with confidence and evidence
- `report.md` / `report.html` — readable reports, HTML coloured
- `requests.jsonl`: an audit log of every request sent, browser traffic included, with millisecond timestamps. Failed requests are logged as `error` or `timeout`, and requests the scope or denylist refused as `blocked`.

Each finding carries a confidence tier (confirmed / firm / tentative), the parameter it was found in, and the full request, response and a replayable `curl`. For stored XSS the curl replays the submit and then the page that shows the payload. Findings for the same class, page, method and parameter are merged into one, keeping every context in its indicator.

## Scope and safety

- By default FuzzBucket never touches logout/sign-out, delete, reset, password or setup URLs and forms, so it will not log itself out or submit a change-password form. No flag needed.
- `--scope REGEX` allowlist: only touch URLs whose `scheme://host/path` matches (repeatable). The query string is not considered, so `--scope /about` does not let in `/go?next=/about`. Scope applies to everything: the crawler (links, scripts, images), every check including path traversal, the active checks, OOB and header/cookie injection, and the browser.
- `--exclude REGEX` extra denylist on top of the built-in one (repeatable).
- `--allow REGEX` re-permit something the denylist blocks (e.g. a delete endpoint you are authorised to test).
- An invalid regex in any of these stops the run before any request is sent (exit `2`).
- The crawler submits same-site POST forms to find pages behind them, but never a form with a password field or a denylisted name. `--safe` stops crawler POSTs entirely.
- `--checks all` includes stored-XSS testing, which leaves payloads in the target's stored content. A notice says so at the start; leave `xss-stored` out for a read-only scan.
- The browser (dynamic crawl, DOM XSS) is forced through a local filtering proxy, so its traffic gets the same scope, denylist, rate limit, audit log and `--proxy` as the rest of the tool.
- On an authenticated run it detects a dropped session (a 401, a login redirect, or the login form reappearing). It never analyses the logged-out response, re-logs in and resends the request, or stops loudly with exit `2` if it cannot log back in.
- Reports redact `Authorization`, `Cookie`, `Set-Cookie` and similar credential headers. Pass `--no-redact` to keep them for replay.

Pace it against fragile targets with `--max-rps` or `--rate-limit`; the throttle is shared across every thread and session, so the cap is a true per-host rate. Retries and adaptive back-off honour a server's `Retry-After` on `429`/`503` instead of pushing harder.

## CLI reference

Run `fuzzbucket --help` for the full list. Most-used flags:

- Discovery: `--use-crawler`, `--mine` (param/endpoint mining + DOM-XSS leads), `--mine-cap N` (mined params per endpoint, default 10), `-m/--crawler-mode {static,dynamic,both}`, `-n/--max-pages N`, `--no-headless`
- Targeting: `-r/--request FILE`, `--data "a=b&c=d"` or `'{"k":"v"}'`, `-X/--method`, `-p/--param NAME`, `--inject-header NAME`, `--inject-cookie NAME`, `--ssl`
- Checks: `--checks LIST` (see the table above)
- Mutation: `--tamper LIST`, `--mutate`, `--mutate-cap N`, `--list-tampers`
- Wordlists (optional; default to the bundled starter lists): `-w/--wordlist`, `--pwordlist` (traversal, default `lfi`), `--xwordlist` (XSS, default `xss`), `--swordlist` (SQLi, default `sqli`)
- Pacing/resilience: `--rate-limit`, `--max-rps`, `--max-workers`, `--retries`, `--retry-backoff`, `--timeout`
- Proxy: `--proxy URL` (Burp/ZAP), `--insecure` (TLS off, for HTTPS through Burp)
- Request shaping: `-H/--header "K: V"`, `--cookie "k=v"`, `--user-agent`
- Auth: `--auth --username --password --login-path`; `--login-field`, `--password-field`, `--submit-name` override auto-detection
- Scope/safety: `--scope`, `--exclude`, `--allow`, `--safe`, `--fuzz-all-fields`
- Output: `--out DIR`, `--no-redact`, `-v/--verbose`, `--report-all`, `--bail-on-hit`, `--no-color`, `--no-progress`, `--no-banner`
- Logging: `--log`, `--log-level`, `--log-file`, `--log-console`, `--log-json`

Extra wordlists dropped into `src/fuzzbucket/resources/wordlists/` can be used by their name (without `.txt`) with any of the wordlist flags.

## Configuration

Runtime defaults live in [`src/fuzzbucket/config/defaults.yaml`](src/fuzzbucket/config/defaults.yaml) and cover HTTP timeouts and redirect policy, concurrency pools, the per-host rate limiter, crawler limits, the XSS match regexes, SQLi timing thresholds, and the active-check timing. CLI flags override the relevant keys per run, so for most work you never edit the file. Network jitter can nudge timing-based SQLi; the code already uses medians and confirmation probes to keep that in check.

## Benchmarks

### Current engine (reproducible self-benchmark)

A benchmark of the current engine against a bundled, deliberately-vulnerable
target with a documented ground truth: 8 vulnerabilities across 6 classes, plus
4 non-vulnerable **trap** parameters (safe encoded reflection, a parameterised
query, a fixed-file download, a WAF 403) that a tool must not flag. Everything is
local and reproducible, so you get numbers for the code in front of you; see
[`benchmarks/selfbench/`](benchmarks/selfbench/) to re-run it. In this run
FuzzBucket confirmed every vulnerability with no false positives:

| Class | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| XSS | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SQLi | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| Path traversal | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| Command injection | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| SSTI | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| Open redirect | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| **Overall** | **8** | **0** | **0** | **1.00** | **1.00** | **1.00** |

Run against the same target, the specialist baselines match FuzzBucket on the
class they cover: **sqlmap** 2/2 on SQLi, **dalfox** 2/2 on XSS, **ffuf** 1/1 on
traversal. This is not a claim to beat them, it is an honest check that the
current engine confirms real bugs, keeps its hands off the traps, and covers
more classes out of a single run than any one specialist tool. The classes with
no CLI baseline here (command injection, SSTI, open redirect) are FuzzBucket-only.

> A controlled target is a floor, not a ceiling: perfect scores here mean the
> confirmation logic works and does not false-positive on the traps, not that
> real-world recall is 100%. The honest caveat below still applies.

### Historical comparison (v0.1, DVWA and bWAPP)

> These figures are from **v0.1**, against DVWA and bWAPP, and have not been
> re-run on the current engine; treat them as historical. Raw per-run output is
> under [`benchmarks/`](benchmarks/).

An earlier version was evaluated against OWASP ZAP, SQLMap, Dalfox, XSSer and wfuzz across DVWA and bWAPP under one automated harness. The framing was unattended, scope-aligned automation across whole apps, not hand-tuned single-target runs, which is why the baselines, several of which are not built for that, scored low. Read it as "an integrated crawl-fuzz-confirm pipeline with session handling beats off-the-shelf scanners under unattended automation", not as a claim to beat SQLMap or ZAP on a single target with manual setup.

| Class | Target | FuzzBucket (F1) | Best baseline |
|---|---|---|---|
| XSS | DVWA | 0.67 | 0.00 |
| XSS | bWAPP | 0.53 | 0.15 (Dalfox) |
| SQLi | DVWA | 0.80 | 0.00 |
| SQLi | bWAPP | 0.55 | 0.00 |
| Path traversal | DVWA | 1.00 | 0.00 |
| Path traversal | bWAPP | 0.67 | 0.00 |

## Authorisation and safe use

FuzzBucket is an active scanner for authorised web application security testing: penetration tests, in-scope bug-bounty work, and your own staging or lab environments. Only run it against targets you own or are explicitly authorised in writing to test, and stay within the agreed scope. It generates real traffic and can trigger alerts, rate limits, lockouts or application errors; review scan output, logs and saved requests before sharing them, as they can contain sensitive data. The authors accept no liability for misuse. Ensuring testing complies with applicable law, contracts and authorisation boundaries is the operator's responsibility.

## Licence

MIT. See [LICENSE](LICENSE).
