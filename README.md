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
pip install ".[dev]"                                                               # pytest, coverage and ruff, from a clone
```

- Python 3.10 or later. CI runs the suite on 3.10, 3.11, 3.12 and 3.13.
- DOM XSS and the dynamic crawler need Google Chrome, a ChromeDriver that matches its version, and the `browser` extra. Put the matching `chromedriver` on your `PATH`: FuzzBucket then uses it directly and Selenium makes no online lookups (its usage stats are always turned off). If Chrome cannot start, the tool says why and the run exits `2` instead of skipping the check silently.
- **HTTPS dynamic-crawl scope limitation:** the local proxy can check the hostname in an HTTPS `CONNECT` tunnel, but cannot inspect encrypted URL paths. Custom path-based `--scope` and `--exclude` rules are therefore not guaranteed for browser-originated HTTPS requests. Use static crawling or targeted requests when strict path-level enforcement is required.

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

The active checks (`cmdi`, `ssti`, `redirect`, `crlf`) run in targeted mode on the query and body parameters, and during a crawl (`--use-crawler`) over every in-scope discovered endpoint's query parameters and every in-scope POST form's body fields.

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

**From an OpenAPI / Swagger spec.** No HTML links to an API, so a crawler cannot find it. `--openapi` reads a spec (OpenAPI 3 or Swagger 2, JSON or YAML, a file or a URL) and fuzzes every operation: query, header, cookie and path parameters, plus a JSON body built from the schema. Path parameters such as the `{id}` in `/users/{id}` become injection points too.

```bash
fuzzbucket --openapi https://api.target.tld/openapi.json --checks sqli,xss,cmdi,ssti
```

Path values, header/cookie values and request bodies are filled from the spec's examples, defaults, enums and declared types, so each request is well-formed enough to reach the code behind it. Use `--base-url` if the spec has no server block. Only **GET and HEAD** are imported by default; add the rest explicitly when you are authorised to send them, since APIs have destructive operations:

```bash
fuzzbucket --openapi spec.yaml --base-url https://api.target.tld --openapi-methods GET,POST,PUT --checks sqli
```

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
- `findings.sarif` — SARIF 2.1.0, so results load into GitHub code scanning, DefectDojo, the VS Code SARIF viewer and other tools. One rule per finding type (with its CWE), and confidence maps to severity: confirmed = error, firm = warning, tentative = note. A web scanner has no source line, so each result's location is the URL that was tested.
- `report.md` / `report.html` — readable reports, HTML coloured
- `requests.jsonl`: an audit log of every request sent, browser traffic included, with millisecond timestamps. Failed requests are logged as `error` or `timeout`, and requests the scope or denylist refused as `blocked`.

Each finding carries a confidence tier (confirmed / firm / tentative), the parameter it was found in, and the full request, response and a replayable `curl`. For stored XSS the curl replays the submit and then the page that shows the payload. Findings for the same class, page, method and parameter are merged into one, keeping every context in its indicator.

## Scope and safety

- By default FuzzBucket never touches logout/sign-out, delete, reset, password or setup URLs and forms, so it will not log itself out or submit a change-password form. No flag needed.
- `--scope REGEX` allowlist: only touch URLs whose `scheme://host/path` matches (repeatable). The query string is not considered, so `--scope /about` does not let in `/go?next=/about`. Scope applies to everything: the crawler (links, scripts, images), every check including path traversal, the active checks, OOB and header/cookie injection, and the browser.
- `--exclude REGEX` extra denylist on top of the built-in one (repeatable).
- `--allow REGEX` re-permit something the denylist blocks (e.g. a delete endpoint you are authorised to test). It only re-permits denylist blocks; it cannot widen `--scope`, so a URL outside the allowlist stays out even if `--allow` matches it.
- An invalid regex in any of these stops the run before any request is sent (exit `2`).
- Redirects are held to the same rules: any request follows a redirect only while it stays on the same host and inside `--scope`/`--exclude`/the denylist, otherwise it stops at the 3xx.
- The crawler submits same-site POST forms to find pages behind them, but never a form with a password field or a denylisted name. The active checks (cmdi/SSTI/open redirect/CRLF) and OOB run over crawled POST form bodies as well as GET query parameters, under the same gate. `--safe` stops crawler POSTs entirely, active checks included.
- `--checks all` includes stored-XSS testing, which leaves payloads in the target's stored content. A notice says so at the start; leave `xss-stored` out for a read-only scan.
- The browser (dynamic crawl, DOM XSS) is forced through a local filtering proxy, so its traffic gets the same scope, denylist, rate limit, audit log and `--proxy` as the rest of the tool.
- On an authenticated run it detects a dropped session (a 401, a login redirect, or the login form reappearing). It never analyses the logged-out response, re-logs in and resends the request, or stops loudly with exit `2` if it cannot log back in.
- Reports redact `Authorization`, `Cookie`, `Set-Cookie` and similar credential headers. Pass `--no-redact` to keep them for replay.

Pace it against fragile targets with `--max-rps` or `--rate-limit`; the throttle is shared across every thread and session, so the cap is a true per-host rate. Retries and adaptive back-off honour a server's `Retry-After` on `429`/`503` instead of pushing harder.

## CLI reference

Run `fuzzbucket --help` for the full list. Most-used flags:

- Discovery: `--use-crawler`, `--mine` (param/endpoint mining + DOM-XSS leads), `--mine-cap N` (mined params per endpoint, default 10), `-m/--crawler-mode {static,dynamic,both}`, `-n/--max-pages N`, `--no-headless`
- Targeting: `-r/--request FILE`, `--data "a=b&c=d"` or `'{"k":"v"}'`, `-X/--method`, `-p/--param NAME`, `--inject-header NAME`, `--inject-cookie NAME`, `--ssl`
- API import: `--openapi SPEC` (file or URL), `--base-url URL`, `--openapi-methods GET,HEAD,...` (default `GET,HEAD`)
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

Runtime defaults live in [`src/fuzzbucket/config/defaults.yaml`](src/fuzzbucket/config/defaults.yaml) and cover HTTP timeouts and redirect policy, concurrency pools, the per-host rate limiter, crawler limits, the XSS match regexes, SQLi timing thresholds, and the active-check timing. CLI flags override the relevant keys per run, so for most work you never edit the file. The config is reset to these defaults at the start of every run, so a second run in the same process (a harness, a test, an embedding) never inherits the previous run's flags. Run one scan per process at a time: concurrent scans in one process would share run state. Network jitter can nudge timing-based SQLi; the code already uses medians and confirmation probes to keep that in check.

## Benchmarks

### Current engine (graded benchmarks)

Two bundled, deliberately-vulnerable targets with a documented answer key,
each at four escalating difficulty tiers, run entirely on 127.0.0.1 (see
[`benchmarks/`](benchmarks/) to re-run them):

- **Tier 1** a plain lab: 200 responses, raw reflection.
- **Tier 2** behaves like a real app: 5xx DB errors, a per-request nonce, latency jitter.
- **Tier 3** filters or encodes input (WAF-style strip and transform).
- **Tier 4** moves the bug off the query string: JSON leaves, form bodies,
  headers, cookies, path segments, auth-gated and `--mine`-only parameters,
  double-encoded values.

[Set 1](benchmarks/gradedbench/) repeats the same bug classes per tier (52
vulnerabilities, 28 traps). [Set 2](benchmarks/gradedbench2/) is shaped
differently on purpose, with new SQL query positions, SSTI engines,
reflection contexts, traversal styles and transports, and is weighted toward
tiers 3 and 4 (50 vulnerabilities, 16 traps). A trap is a parameter that
looks interesting but is not vulnerable (a benign 500, a WAF 403, an encoded
reflection, a page that always contains `root:x:0:0`). Only confirmed and firm
findings count; tentative leads are excluded.

**Overall**

| Set | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Set 1 | 51 | 0 | 1 | 1.00 | 0.98 | 0.99 |
| Set 2 | 47 | 5 | 3 | 0.90 | 0.94 | 0.92 |

**By class**

| Class | Set 1 TP/FP/FN | Set 1 F1 | Set 2 TP/FP/FN | Set 2 F1 |
|---|---|---|---|---|
| SQLi | 9 / 0 / 0 | 1.00 | 10 / 1 / 1 | 0.91 |
| XSS | 21 / 0 / 1 | 0.98 | 12 / 3 / 1 | 0.86 |
| Path traversal | 5 / 0 / 0 | 1.00 | 7 / 1 / 0 | 0.93 |
| Command injection | 4 / 0 / 0 | 1.00 | 5 / 0 / 1 | 0.91 |
| SSTI | 4 / 0 / 0 | 1.00 | 6 / 0 / 0 | 1.00 |
| Open redirect | 4 / 0 / 0 | 1.00 | 4 / 0 / 0 | 1.00 |
| CRLF injection | 4 / 0 / 0 | 1.00 | 3 / 0 / 0 | 1.00 |

> CRLF caveat: this 100% is simulator-flattered. The benchmark target builds the
> response header from the raw reflected value, which is friendlier than most
> modern stacks. Over real `requests` transports a pre-encoded `%0d%0a` is sent
> double-encoded (the `%` becomes `%25`) and a raw `\r\n` in a header value is
> rejected by urllib3/`http.client` before it leaves, so the overlong-UTF-8
> fold is the variant with a real chance and `--inject-header` CRLF is blocked
> client-side. Expect CRLF detection to be weaker against a typical target.

**By tier**

| Tier | Set 1 TP/FP/FN | Set 1 F1 | Set 2 TP/FP/FN | Set 2 F1 |
|---|---|---|---|---|
| 1 | 12 / 0 / 0 | 1.00 | 6 / 0 / 0 | 1.00 |
| 2 | 12 / 0 / 0 | 1.00 | 10 / 3 / 0 | 0.87 |
| 3 | 12 / 0 / 0 | 1.00 | 14 / 2 / 2 | 0.88 |
| 4 | 15 / 0 / 1 | 0.97 | 17 / 0 / 1 | 0.97 |

Where it still tails off:

- **`--mine`-only parameters** are the one miss in each set (XSS in set 1,
  command injection in set 2): the parameter is referenced only in a tier-4
  `app.js`, so it is found by mining but the class is not confirmed on it in
  the same crawl.
- **Set 2 tier 3** keeps two misses: a reflected XSS that strips the double
  quote (no break-out from the attribute, so FuzzBucket does not confirm it;
  dalfox reports it on the raw reflection), and a double-URL-encoded SQLi that
  needs a single-encode to survive the WAF-then-decode (the engine does not
  yet escalate encodings on its own).
- **False positives** (set 2 only, all five pre-existing precision stressors):
  a JS-string-escaped reflection and two unencoded reflections reported as XSS
  (`/t2/link` and `/t3/shell` are open-redirect and command-injection
  endpoints that also reflect their input raw, so these are likely real XSS the
  answer key does not list), a page that always contains `root:x:0:0` read as
  traversal, and a page whose content changes every request read as SQLi.

**Against the specialist tools**

sqlmap (`--level 3 --risk 2`), dalfox and ffuf (with the bundled `lfi.txt`
and a `root:x:0:0` match) were run on the same targets and scored on their
own class. The harness only points them at query-string endpoints, so the
first table counts every JSON, form, header, cookie, path-segment, stored and
mined vulnerability as a baseline miss:

| Tool | Class | Set 1 TP/FP/FN | Set 1 F1 | Set 2 TP/FP/FN | Set 2 F1 |
|---|---|---|---|---|---|
| sqlmap | SQLi | 8 / 0 / 1 | 0.94 | 5 / 0 / 6 | 0.62 |
| FuzzBucket | SQLi | 9 / 0 / 0 | 1.00 | 10 / 1 / 1 | 0.91 |
| dalfox | XSS | 17 / 0 / 5 | 0.87 | 6 / 0 / 7 | 0.63 |
| FuzzBucket | XSS | 21 / 0 / 1 | 0.98 | 12 / 3 / 1 | 0.86 |
| ffuf | Traversal | 4 / 0 / 1 | 0.89 | 4 / 0 / 3 | 0.73 |
| FuzzBucket | Traversal | 5 / 0 / 0 | 1.00 | 7 / 1 / 0 | 0.93 |

Scored only on the endpoints each baseline was actually given, which is the
fairer comparison:

| Tool | Class | Set 1 TP/FP/FN | Set 1 F1 | Set 2 TP/FP/FN | Set 2 F1 |
|---|---|---|---|---|---|
| sqlmap | SQLi | 8 / 0 / 0 | 1.00 | 5 / 0 / 2 | 0.83 |
| FuzzBucket | SQLi | 8 / 0 / 0 | 1.00 | 6 / 1 / 1 | 0.86 |
| dalfox | XSS | 17 / 0 / 0 | 1.00 | 6 / 0 / 0 | 1.00 |
| FuzzBucket | XSS | 17 / 0 / 0 | 1.00 | 5 / 1 / 1 | 0.83 |
| ffuf | Traversal | 4 / 0 / 0 | 1.00 | 4 / 0 / 1 | 0.89 |
| FuzzBucket | Traversal | 4 / 0 / 0 | 1.00 | 5 / 0 / 0 | 1.00 |

On like-for-like endpoints the tools are close: dalfox is cleaner on XSS in
set 2 (it caught the filtered reflector FuzzBucket skips and did not flag the
escaped JS-string trap), sqlmap edges FuzzBucket on one set-2 SQLi endpoint
while FuzzBucket also flags a noisy-content trap there, and FuzzBucket now
matches or leads on traversal. FuzzBucket's lead in the first table is from
covering transports and classes the baselines were not pointed at, not from
beating them at their own class. Two caveats on the baselines: sqlmap hit the
180-second cap on every trap and on two true endpoints, so a trap it never
finished is scored as not-reported rather than cleared; and in set 2 ffuf is
only pointed at true endpoints, so its zero false positives there are untested
(its `root:x:0:0` match would trip the `/t2/banner` trap).

> Both targets are controlled and documented, so these numbers show where the
> confirmation logic holds and where it tails off, not real-world recall.
> Neither set is a pure holdout: issues found on set 2 fed the current SQLi and
> coverage fixes. Raw results are in each set's `results/` folder.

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
