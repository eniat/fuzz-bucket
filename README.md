# FuzzBucket
 ![tests](https://github.com/eniat/fuzz-bucket/actions/workflows/tests.yml/badge.svg)

FuzzBucket is a web vulnerability fuzzer with **crawlers** (dynamic and static) and focused fuzzers for **Path Traversal**, **XSS** (params, forms, stored and DOM), and **SQL Injection** (error/content-based and blind timing/boolean). It can crawl a whole app or be aimed at a single endpoint, form or captured request like `sqlmap -r`.

The command is `fuzzbucket` (the shorter `fuzz` also works).

---

## Table of Contents

- [Features](#features)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
- [CLI Usage](#cli-usage)
- [What Gets Reported](#what-gets-reported)
- [Benchmark Results](#benchmark-results)
- [Screenshots](#screenshots)
- [Performance Tips](#performance-tips)
- [Security and Usage Notes](#security-and-usage-notes)
- [License](#license)

---
## Features

- **Crawler-first workflow** (optional): discover endpoints and forms automatically.
- **Path** suite:
  - fuzzer with recursion into live 200s and file/extension guards.
  - param based fuzzer.
- **XSS** suite:
  - Param & form reflected XSS (tokenized payloads, reflexivity probes)
  - Stored XSS (submit-then-revisit with settle window)
  - DOM XSS (Selenium headless, cookie handoff, DOM probes)
- **SQLi** suite:
  - Error/content-based detection
  - Blind (boolean diff + timing with median & serial confirmation)
- **Highly configurable**: concurrency pools, timeouts, headers, redirection policy, sample caps.
- **Request rate limiting** across every phase (crawl, baseline, probe and fuzz), via a shared per-host throttle: fixed spacing (`--rate-limit`) or a request-per-second cap (`--max-rps`).
- **Resilient by default**: automatic retries for dropped connections, and adaptive back off that honours `Retry-After` on `429`/`503` so the scan slows down instead of hammering a struggling target.
- **Run summary**: total requests, effective req/s, retries, throttled responses and network errors printed at the end of every run.
- **LLM-aided wordlist filtering** (optional prompt-based filter).
- **Clean output**: terminal + optional JSON. Smart **duplicate collapsing** across findings.
- **Auth-friendly**: basic HTTP auth + Selenium login path supported, with login-form field **auto-detection** (no per-target selector editing).
- **General-purpose by default**: field discovery and skip rules are generic, not tuned to any one app; `--fuzz-all-fields` removes the skip list entirely.
- **Targeted mode**: aim it at a single endpoint, a `--data` body, or a captured Burp request (`-r`), and narrow to named params with `-p`, no crawl required (sqlmap-style).
- **JSON API bodies**: fuzzes each JSON leaf (nested objects and arrays included) with the rest of the body intact, findings attributed to the JSON path.
- **Payload mutation**: composable sqlmap-style tamper transforms (`--tamper`) and a `--mutate` mode that expands each seed into encoded/recased variants, feeding every check for filter/WAF evasion.
- **Active checks that confirm, not guess**: command injection (arithmetic echo proof), SSTI (template-eval proof across Jinja2/Twig/Mako/ERB/Smarty/Razor), open redirect (off-site `Location`) and CRLF/header injection, each reported only on real proof.
- **SQLi on URL params and forms**, with per-parameter attribution (which param is injectable), not forms only.
- **Scope-aware and safe**: include/exclude regex, a `--safe` mode that skips state-changing forms, and it never follows logout links.
- **Works on a fresh clone**: ships small starter wordlists (`--swordlist sqli --xwordlist xss --pwordlist lfi`).
- **Report output**: `--out DIR` writes a timestamped per-target folder (JSON, Markdown, coloured HTML, and a JSONL request audit log); findings carry a confidence tier and full request/response/curl evidence; exit codes reflect results for CI.
- **Readable terminal UI**: FuzzBucket ASCII logo banner, colour-coded findings and a live per-phase progress bar that log messages print cleanly above. All auto-disable when piped, so JSON/file output stays clean.
- **Session aware**: on an authenticated run it detects a dropped session (401, login redirect, login form) and re-logs in, or stops loudly instead of reporting a dead session as clean.

---

## Quick Start

### Requirements
- Python **3.10+**
- Google Chrome + the `browser` extra (for DOM XSS and the dynamic crawler). Selenium ≥ **4.6** auto-manages ChromeDriver.

## Installation
Clone the repo and install in editable (dev) mode:

```bash
git clone https://github.com/eniat/fuzz-bucket
cd fuzz-bucket
python -m venv .venv && source .venv/bin/activate 
pip install -U pip
pip install .
# the CLI entrypoint is now available as:
fuzzbucket -h
```

The base install is deliberately light (just `requests`, `beautifulsoup4`,
`PyYAML`). The browser is only pulled in when you ask for it, so a
params/forms/SQLi run needs no Chrome:

```bash
pip install ".[browser]"      # DOM XSS + dynamic crawler (Selenium)
pip install ".[dev]"          # test suite (pytest)
pip install ".[browser,dev]"  # everything
```

If a feature is used without its extra, the tool says so and skips that step
rather than crashing the run.
## Running & Examples

### Full auto run

The login form is auto-detected, so most targets need no selector configuration.
If a form is unusual, override the field names per run (no config editing):

```bash
fuzzbucket https://target.tld --auth --username user --password pass --login-path /login \
  --login-field email --password-field passwd --submit-name signin
```

Those defaults still live in `config/defaults.yaml` as a fallback, but they are
only used when a field cannot be detected and no override is given.

Crawler + all fuzzers in sequence, with auth and full reporting:

```bash
fuzzbucket https://target.tld --auth --username user --password password --login-path /login.php --swordlist sqli --xwordlist xss --pwordlist lfi --checks all --use-crawler --out ./reports
```

What happens:

1. Crawl endpoints & forms (headless by default).
2. Run **SQLi blind**, **SQLi content/error**, **XSS params**, **XSS forms**, **XSS DOM**, **XSS stored**, **path traversal**, then **param traversal**—in that order.
3. Deduplicate and print findings; optional JSON/file outputs if flags provided.

### Focused runs
>Extra wordlists can be uploaded into src/fuzzer/resources/wordlists and then used with any of the wordlist CLI commands and the shortened name without the .txt

**Path traversal only (with crawler)**

```bash
fuzzbucket https://target.tld --use-crawler --pwordlist lfi --checks traversal --report-all
```

**XSS – reflected in query params (with crawler)**

```bash
fuzzbucket https://target.tld --use-crawler --xwordlist xss --checks xss
```

**XSS – forms only**

```bash
fuzzbucket https://target.tld --use-crawler --xwordlist xss --checks xss
```

**XSS – stored**

```bash
fuzzbucket https://target.tld --use-crawler --xwordlist xss --checks xss-stored
```

**XSS – DOM (requires Chrome)**

```bash
fuzzbucket https://target.tld --use-crawler --xwordlist xss --checks xss-dom
```

**SQLi – error/content-based**

```bash
fuzzbucket https://target.tld --use-crawler --swordlist sqli --checks sqli
```

**SQLi – blind (boolean + timing with confirmation)**

```bash
fuzzbucket https://target.tld --use-crawler --swordlist sqli --checks sqli-blind
```

**Through Burp (watch and replay every request)**

```bash
fuzzbucket https://target.tld --use-crawler --checks all --swordlist sqli --xwordlist xss --pwordlist lfi --proxy http://127.0.0.1:8080 --insecure
```

### Targeted mode (no crawler, aim it like sqlmap)

Without `--use-crawler` the tool targets exactly what you point it at, no crawl.
It takes the injection points from the URL's query string, a `--data` body, or a
raw request file, and `-p/--param` narrows them to specific names.

**A single endpoint's query params (SQLi)**

```bash
fuzzbucket "https://target.tld/item?id=1&cat=2" --checks sqli --swordlist sqli -p id
```

**A POST body (XSS in forms)**

```bash
fuzzbucket https://target.tld/login --data "username=a&password=b" --checks xss --xwordlist xss
```

**A captured Burp request (`sqlmap -r` style)**

```bash
# save the request from Burp with "Copy to file", then:
fuzzbucket -r request.txt -p id --checks sqli --swordlist sqli
# add --ssl if the saved request has no absolute URL and the target is https
```

**A JSON API body**

```bash
# a raw request with Content-Type: application/json, or inline:
fuzzbucket https://api.target.tld/login --data '{"user":"admin","remember":true}' --checks sqli
```

Every scalar leaf in the JSON (including nested objects and array items, e.g.
`user.name`, `items.0.id`) is an injection point; each is fuzzed with the rest
of the body intact, and findings are attributed to the JSON path. Works with any
method (PUT/PATCH too), and `-p user.name` narrows it.

**A header or cookie as the injection point**

```bash
fuzzbucket https://target.tld/api --inject-header X-Api-Version --inject-cookie sid --checks sqli
```

The rest of the request is sent intact; only the named header/cookie carries the
payload, and findings are labelled `header:NAME` / `cookie:NAME`.

**Mutating payloads to get past a filter or WAF**

```bash
fuzzbucket "https://target.tld/item?id=1" --checks sqli --swordlist sqli --tamper space2comment,randomcase
```

`--tamper name1,name2` runs every payload through that chain of transforms, in
order (sqlmap style). `--mutate` instead keeps the originals and adds encoded /
recased variants of each, widening coverage without hand-writing them; the two
can be combined, and `--mutate-cap N` bounds the result (default 5000). Mutation
feeds every check, so it works the same for SQLi, XSS, traversal and the
JSON/header/cookie injection points above. Run `fuzzbucket --list-tampers` for
the full list (URL/double-URL/HTML/byte encoding, inline and versioned SQL
comments, space swaps, `=`→`LIKE`, NUL append, apostrophe mask, and more).

**Active checks: command injection, SSTI, open redirect, CRLF**

```bash
fuzzbucket "https://target.tld/ping?host=127.0.0.1" --checks cmdi,ssti,redirect,crlf
```

These aim at the target's query and body parameters in targeted mode and only
report on proof the payload actually ran:

- `cmdi`: injects `;echo <marker>$((a*b))<marker>` style payloads and confirms
  the computed product comes back between the markers (plain reflection is not
  flagged). Blind timing is available but off by default (it adds slow sleep
  probes); enable it via `active.cmdi_timing_enabled` in the config.
- `ssti`: sends an arithmetic marker in Jinja2/Twig, Mako/Freemarker, ERB,
  Smarty and Razor syntaxes, confirms the engine evaluated it, and names it.
- `redirect`: injects a unique off-site sentinel and confirms a 3xx `Location`
  to it (or a meta/JS redirect, reported as firm).
- `crlf`: confirms a real header split by finding its marker header in the
  response.

All four are included in `--checks all`. They run in targeted mode (a URL with
a query string, `--data`, or `-r`), not during a crawl yet.

You can still use an explicit `FUZZ` marker for a single injection point:

```bash
fuzzbucket "https://target.tld/download?file=FUZZ" --pwordlist lfi --checks traversal-params
```

FuzzBucket keeps every captured parameter at its original value and only swaps
the injection point; `-p` chooses which params to fuzz without dropping the rest,
so a request that needs a valid id, token or session field still works.

> Flag note: to match sqlmap, `-r` is `--request` and `-p` is `--param`.

---

## Configuration

All runtime knobs come from `get_cfg()` which merges defaults and local overrides. Key areas used across the codebase:

```yaml
http:
  user_agent: "fuzzer/0.1 (+https://example.local)"
  add_referer: true
  timeout_get_seconds: 5
  timeout_post_seconds: 5
  crawl_get: 5
  crawl_post: 5
  redirects:
    baseline_get: true
    baseline_post: true
    fuzz_get: false
    fuzz_post: false
    stored_xss: True
    submit: true
    
concurrency:
  max_workers: 10
  path_workers_recursive: 5
  threads_per_session: 2
  max_sessions_cap: 12

rate:
  min_interval_seconds: 0.0   # fixed gap between requests per host (--rate-limit)
  max_rps: 0.0                # cap requests per second per host (--max-rps); 0 = off
  retries: 2                  # retries for dropped connections and 429/503
  retry_backoff_seconds: 0.3  # base backoff, doubled each attempt
  honor_retry_after: true     # obey a server Retry-After header on 429/503
  penalty_cap_seconds: 30.0   # ceiling for the adaptive 429/503 slow down

crawler:
  mode_default: "both"
  max_pages_default: 20
  rate_limit_default: 0.2
  headless_default: true
  output_to_file_default: false
  option_capacity: 80

xss: 
  dom_delay_seconds: 0.25
  stored_settle_seconds: 3
  regex:
    script: "<script[^>]*>(?:(?!</script>).)*({token})(?:(?!</script>).)*</script>"
    attr: "\\bon\\w+\\s*=\\s*(['\\\"]).*?({token}).*?\\1"
    jsurl: "(?:href|src)\\s*=\\s*(['\\\"])\\s*javascript:.*?({token}).*?\\1"
    html_comment: "<!--(?:(?!-->).)*{token}(?:(?!-->).)*-->"
    raw_html: "(?:^|>)[^<]*{token}[^<]*(?:<|$)"
  max_samples_per_group: 3
  
fuzz:
  max_depth_default: 3
  similarity_skip_threshold: 0.90
  baseline_404_path: "/thisshouldnotexist143903458903527903452"
  excluded_extensions: [".php", ".js", ".css", ".png", ".jpg", ".json"]

sqli:
  max_samples_per_group: 3
  timing_threshold_ms: 700
  blind_timing_factor: 2.0
  blind_time: 1
  timeout_blind: 120
  timing_baseline_probes: 3
  timing_payload_trials: 2
  timing_confirm_probes: 2
  plain_preprobe_min_delta: 1
  confirm_min_size_delta: 30

logging:
  format: "%(asctime)s | %(levelname)-7s | %(name)s | %(message)s"
  json_format: '{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s","file":"%(filename)s","line":%(lineno)d}'
  date_format: "%Y-%m-%d %H:%M:%S"
```

> Tweak concurrency for stability. Network jitter can increase false positives in timing-based SQLi, the code already uses medians + confirmation probes to mitigate it.

---

## CLI Usage

Below are the most commonly used flags:

- Target & discovery
  - `--use-crawler`
  - `--crawler-mode (static, dynamic)`
  - `--max-pages N`
  - `--no-headless` (for Selenium runs)
- Targeting (no crawl)
  - `-r/--request FILE` (raw HTTP request to target, Burp "Copy to file")
  - `--data "a=b&c=d"` or `--data '{"k":"v"}'` (form or JSON body; implies POST)
  - `-X/--method METHOD`
  - `-p/--param NAME` (only fuzz these params/fields/JSON leaves; repeatable or comma-separated)
  - `--inject-header NAME` / `--inject-cookie NAME` (fuzz a header or cookie as an injection point; repeatable)
  - `--ssl` (use https for a request file without an absolute URL)
- Rate limiting & resilience
  - `--rate-limit FLOAT` (minimum seconds between requests per host, crawl and fuzz)
  - `--max-rps FLOAT` (cap requests per second per host; wins over `--rate-limit` if stricter)
  - `--max-workers N` (override the concurrency pool size)
  - `--retries N` (retries for dropped connections and `429`/`503`)
  - `--retry-backoff FLOAT` (base backoff seconds, doubled each attempt)
  - `--timeout FLOAT` (override GET/POST request timeout)
- Proxy
  - `--proxy URL` (route every request through an intercepting proxy, e.g. `http://127.0.0.1:8080` for Burp/ZAP)
  - `--insecure` (disable TLS verification, required for HTTPS through Burp)
- Request shaping
  - `--header "Key: Value"` (extra header on every request, repeatable)
  - `--cookie "name=value"` (extra cookie on every request, repeatable)
  - `--user-agent STRING` (override the User-Agent)
  - `--version`
- Wordlists (optional; default to the bundled starter lists)
  - `--wordlist FILE` (fallback for all)
  - `--pwordlist FILE` (traversal; default `lfi`)
  - `--xwordlist FILE` (XSS; default `xss`)
  - `--swordlist FILE` (SQLi; default `sqli`)
- Checks: `--checks LIST` (comma-separated, repeatable)
  - `sqli` (error/content, forms and URL params), `sqli-blind` (boolean + timing)
  - `xss` (reflected params and forms), `xss-stored`, `xss-dom`
  - `traversal` (path), `traversal-params` (query-value traversal)
  - `cmdi` (command injection), `ssti`, `redirect` (open redirect), `crlf` (targeted mode)
  - `all` (run everything in a safe sequence)
- Payload mutation (filter / WAF evasion)
  - `--tamper LIST` (run every payload through this ordered chain of transforms; comma-separated or repeatable)
  - `--mutate` (expand each payload into encoded/recased variants: urlencode, randomcase, space2comment, htmlencode)
  - `--mutate-cap N` (cap payloads per wordlist after mutation; default 5000)
  - `--list-tampers` (print the available transforms and exit)
- Output & behavior
  - `--out DIR` (write a timestamped per-target folder with `findings.json`, `report.md`, a coloured `report.html`, and a `requests.jsonl` audit log of every request)
  - `-v/--verbose` (show per-thread progress and the full crawl dump; the default view is a findings table)
  - `--report-all` (also show tentative leads in the console; they are always in the report)
  - `--no-color`, `--no-progress`, `--no-banner` (plain output; colour and the live progress bar auto-disable when output is not a terminal)
  - `--bail-on-hit` (stop a given thread early on the first confirmed vulnerability)
  - Findings carry a confidence (confirmed, firm, tentative); the console shows confirmed and firm by default. Each finding stores the full request, response and a replayable curl command.
  - Exit codes: `0` clean, `1` findings, `2` error.
- Auth
  - `--auth --username USER --password PASS --login-path /login`
  - `--login-field`, `--password-field`, `--submit-name` (override auto-detected login fields)
- Field selection
  - `--fuzz-all-fields` (ignore the skip list and fuzz every field)
- Scope & safety
  - By default FuzzBucket never touches logout/sign-out, delete, reset, password or setup URLs/forms, so it will not log itself out or submit a change-password form. No flag needed.
  - `--scope REGEX` (allowlist: only touch matching URLs; repeatable)
  - `--exclude REGEX` (extra denylist on top of the built-in one; repeatable)
  - `--allow REGEX` (re-permit something the denylist blocks, e.g. a delete endpoint you are authorised to test)
  - `--safe` (never submit crawler-found POST forms at all unless `--allow`-ed)
- Logging
  - `--log` enable logging; plus `--log-level`, `--log-file`, `--log-console`, `--log-json`

---

## What Gets Reported

Findings are normalized and deduplicated by `collapseDuplicates`. Each finding follows a consistent shape:

```json
{
  "type": "xss_form | xss_param | xss_stored | xss_dom | sqli_inj | sqli_blind | sqli_potential | path | param | interesting | interesting_200",
  "url": "https://target.tld/some/path",
  "method": "GET | POST",
  "param": "q | id | ... (nullable)",
  "payload": "' OR 1=1 --",
  "indicator": "detected_sql_content | blind_sql_timing | dom_element_ctx | ...",
  "status_code": 200,
  "count": 1,
  "payload_samples": ["..."],
  "response_snippet": "<html>...</html>"
}
```

### Duplicate collapsing rules (high level)
- **Stored XSS** collapses by `(type, host, path, indicator)` and caps `payload_samples`.
- **Path/Param traversal** collapses by normalized path.
- The **highest** observed `status_code` within a group is preserved. Counts & unique samples are aggregated.

---

## Benchmark Results

> **Note:** these figures are from **v0.1, before the generalisation work.** They
> describe the earlier DVWA/bWAPP-tuned code and have not yet been re-run against
> the current, de-overfitted engine. Treat them as historical until refreshed.

This tool was evaluated against five established scanners (OWASP ZAP, SQLMap,
Dalfox, XSSer and wfuzz) across two deliberately vulnerable applications, DVWA
and bWAPP. Every tool ran under an identical, fully automated harness: the same
crawl-derived input set, containerised targets reset between runs, three runs per
tool per target, and manual replay to confirm each finding against a documented
ground-truth set.

The evaluation deliberately tested **unattended, scope-aligned automation** rather
than hand-tuned single-target runs. That framing matters for reading the numbers
below, and is discussed under "Why the baselines returned zero".

Raw output from this tool's runs is published under [`benchmarks/`](benchmarks/): discovered endpoints, findings and the exact command per run, across three runs on each target. The comparative figures were scored against a documented ground-truth set; raw output from the baseline tools (ZAP, SQLMap, Dalfox, XSSer, wfuzz) is available on request.

### Effectiveness (F1, higher is better)

| Class | Target | This tool | Best baseline | Baseline result |
|---|---|---|---|---|
| XSS | DVWA | **0.67** | 0.00 | ZAP / Dalfox / XSSer all 0 |
| XSS | bWAPP | **0.53** | 0.15 | Dalfox (precision 1.00, recall 0.08) |
| SQLi | DVWA | **0.80** | 0.00 | SQLMap / ZAP both 0 |
| SQLi | bWAPP | **0.55** | 0.00 | SQLMap / ZAP both 0 |
| Path traversal | DVWA | **1.00** | 0.00 | wfuzz / ZAP both 0 |
| Path traversal | bWAPP | **0.67** | 0.00 | wfuzz / ZAP both 0 |

This tool produced confirmed true positives across every class and both targets.
The baselines produced confirmed findings in only one cell of the table.

Recall is reported against the full documented ground truth, including
vulnerability instances outside this project's scope (DOM-based execution,
multi-step workflows). Against the in-scope subset the tool is built to detect,
recall is higher, so these figures are a conservative floor rather than a ceiling.
Because detection is wordlist-driven, recall is also bounded by payload coverage;
mutation-based generation (future work) would relax that.

### Where the baselines did better

Honesty matters more than a clean sweep here. On bWAPP XSS, **Dalfox achieved
perfect precision (1.00) against this tool's 0.90** it never raised a false
positive. It did so by reporting almost nothing: 2 findings against a ground truth
of 24, for a recall of 0.08. This tool detected 9, trading a single false positive
for far higher recall and a better F1 (0.53 vs 0.15). Which you prefer depends on
whether you are optimising for a quiet report or for coverage.

### Efficiency (time per confirmed vulnerability)

Raw runtime is misleading, because the fastest tools were fast partly by finding
nothing. ZAP finished a DVWA SQLi run in 38 seconds with zero true positives.
Time-per-true-positive is the fairer measure:

| Class | Target | This tool | Fastest baseline with TP > 0 |
|---|---|---|---|
| XSS | bWAPP | 0:15 | Dalfox, 5:00 |
| SQLi | bWAPP | 0:33 | none |
| XSS | DVWA | 0:41 | none |

This tool was rarely the fastest in wall-clock terms, but it was the only tool
returning confirmed findings quickly enough for the runtime to mean anything.

### Why the baselines returned zero

This is the most important caveat, and reading this section on it will
tell you more than the tables. The baselines were not run in their strongest
single-target configuration; they were run unattended across whole applications
under automation. Under those conditions:

- **Session and authentication handling dominated.** Cookies and sessions expired
  during longer runs even with repeated logins, cutting the baselines off from the
  vulnerable pages. This tool's integrated session management was built specifically
  to survive this, which is a large part of why it scored where the baselines did not.
- **Several tools are not designed for fully automated whole-app scanning** at this
  scale, and needed per-page invocation that limited concurrency.
- **Strict default confirmation** suppressed borderline findings in some baselines.

So these results should be read as **"an integrated pipeline with session handling
outperforms off-the-shelf scanners under unattended, scope-aligned automation"**,
not as a claim that this tool is a better vulnerability detector than SQLMap or ZAP
in absolute terms. Given a single target and manual configuration, a specialist tool
may well match or beat it.

### What this demonstrates

Integration. One pipeline spanning crawl, fuzz, confirm and report, with shared
session state meaningfully improves *practical* automated coverage across
multiple vulnerability classes, at a moderate runtime cost and with false positives
that are traceable to specific, documented causes.

---

## Screenshots

Crawler discovery. The tool authenticates, launches a headless browser and maps the target's attack surface (110 endpoints, 99 forms on a local bWAPP instance).

![Crawler discovery](docs/crawler-discovery.png)

Live findings. Confirmed vulnerabilities printed to the console as the fuzzers run, here blind SQL injection detected by both boolean and timing indicators.

![CLI findings output](docs/cli-findings.png)

Crawler output. Discovered endpoints and forms normalised into the scan input set the fuzzers consume.

![Crawler output](docs/crawler-output.png)

Reflected XSS finding. Payload, match indicator, status and response evidence, all replayable.

![XSS finding](docs/xss-finding.png)

Blind SQL injection finding. Detected by response timing (OR SLEEP) rather than error output, with the payloads tried recorded.

![Blind SQLi finding](docs/sqli-blind-finding.png)

Path traversal finding. A confirmed out-of-directory file read, recorded with the payload and detection indicator.

![Path traversal finding](docs/path-traversal-finding.png)

---

## Performance Tips

- Keep `max_workers` and `threads_per_session` balanced, watch file descriptors and server rate limits.
- For SQLi blind timing, increase `timing_payload_trials` to improve confidence.
- Use `--bail-on-hit` for faster triage when breadth is more important than depth.
- Against fragile or monitored targets, pace the scan with `--max-rps` (or `--rate-limit`); the throttle is shared across all threads and sessions, so the cap is a true per-host rate, not per worker.
- Leave `retries` on (default) for flaky networks; the adaptive back off will also obey a server's `Retry-After` on `429`/`503` instead of pushing harder.
- DOM XSS runs a real browser; try `--no-headless` locally to debug.

---

## Authorisation and Safe Use

FuzzBucket is an active scanner for authorised web application security testing: penetration tests, bug-bounty programs within scope, and your own staging or lab environments.

Only run it against targets you own or are explicitly authorised in writing to test, and stay within the agreed scope. By default FuzzBucket avoids logout and other state-changing endpoints, caps its request rate, and never submits destructive forms, but you are responsible for confirming scope and authorisation before every engagement.

It generates real traffic and can trigger alerts, rate limits, lockouts or application errors. On client systems, pace it (`--rate-limit` / `--max-rps`), scope it (`--scope` / `--exclude`), and prefer `--safe` on anything fragile or production-adjacent. Review scan output, logs and any saved requests before sharing them, as they can contain sensitive data.

The authors accept no liability for misuse. Ensuring testing complies with applicable law, contracts and authorisation boundaries is the operator's responsibility.

---

## License

This project is licensed under the MIT Licence. See the `LICENSE` file for details.
