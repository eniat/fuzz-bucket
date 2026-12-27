# FuzzBucket

[![tests](https://github.com/eniat/fuzz-bucket/actions/workflows/tests.yml/badge.svg)](https://github.com/eniat/fuzz-bucket/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](pyproject.toml)
[![Licence](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

A web vulnerability fuzzer for authorised testing. Point it at a whole app and it crawls the endpoints and forms first, then fuzzes them; or aim it at a single URL, a form body or a captured request and it targets exactly that, like `sqlmap -r`. It checks for SQL injection, XSS (reflected, stored and DOM), path traversal, command injection, SSTI, open redirect and CRLF injection. The noisy classes confirm themselves before reporting (a command runs real arithmetic, a template actually evaluates, a redirect really points off-site), so findings come with a confidence tier and replayable evidence, not a guess. It complements Burp and sqlmap; it does not replace them.

> **Authorised use only.** Run FuzzBucket only against systems you own or have written permission to test, and stay in scope. It sends real attack traffic and can trigger alerts, lockouts or errors. By default it skips URLs and forms whose names look destructive (logout, delete, reset, password and similar) and caps its request rate. That is a word list, not a guarantee: a state-changing endpoint with an ordinary name is still tested, POST forms included unless you pass `--safe`. Confirming scope and authorisation before every engagement is on you.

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
pipx install "fuzz-bucket[browser] @ git+https://github.com/eniat/fuzz-bucket"      # DOM XSS + dynamic crawler (Selenium + Chrome)
pip install ".[dev]"                                                               # pytest, coverage, ruff and mypy, from a clone
```

- Python 3.10 or later. CI runs the suite on 3.10, 3.11, 3.12 and 3.13.
- DOM XSS and the dynamic crawler need Google Chrome, a ChromeDriver that matches its version, and the `browser` extra. Put the matching `chromedriver` on your `PATH`: FuzzBucket then uses it directly and Selenium makes no online lookups (its usage stats are always turned off). If Chrome cannot start, the tool says why and the run exits `2` instead of skipping the check silently.
- **HTTPS dynamic-crawl scope limitation:** the local proxy can check the hostname in an HTTPS `CONNECT` tunnel, but cannot inspect encrypted URL paths. A `--scope` that names a path therefore blocks the HTTPS host in the browser altogether (the run says so and exits `2`), and a path-based `--exclude` is not guaranteed there. The built-in denylist is enforced inside Chrome instead, apart from its short whole words (remove, drop, cancel, pay and so on), which Chrome's patterns cannot match. Inside a tunnel the rate limit and `requests.jsonl` see one entry per connection, not one per request. Use static crawling or targeted requests when strict path-level enforcement is required.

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
- `2`: the scan did not run as asked. Examples: target unreachable or no response at all, bad `-r` file, a `--resume` file or `--out` folder that cannot be used, a report that could not be written, bad `--scope`/`--exclude`/`--allow` regex, a misspelled `--checks`, `--tamper` or `-p` name, neither `--checks` nor `--use-crawler`, a limit or pool size that means nothing (`--max-requests 0`, `--timeout 0`), a check that cannot test what it was pointed at, a `--login-path` or `-r` file for another host than the target, a `-r` body that is not form-urlencoded or JSON, a response too large to read whole, a target without `http(s)://`, missing wordlist, dead `--proxy`, target out of scope or on the denylist, nothing to test so no request was sent, a hard `--max-requests`/`--max-time` limit reached, authorisation for a public target not confirmed, most requests failed, a request was still refused with `429`/`503` after the retries, a check that crashed, Chrome would not start, a failed login or a lost authenticated session. The reason is printed as `[!] Scan incomplete: ...` and recorded in the report. (`--dry-run` is not a failure: it lists the plan and exits `0`, or `2` when the scan would not start.)
- `130`: interrupted with Ctrl-C. Findings so far are still printed and written to the report, marked as partial.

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
| `cmdi` | Command injection, proven by an arithmetic echo marker (optional blind timing) |
| `ssti` | Server-side template injection across Jinja2/Twig, Mako/Freemarker, ERB, Smarty, Razor |
| `redirect` | Open redirect, confirmed by an off-site `Location` (or a meta/JS redirect) |
| `crlf` | CRLF / response header injection, confirmed by a reflected marker header |

The active checks (`cmdi`, `ssti`, `redirect`, `crlf`) run in targeted mode on the query and body parameters, and during a crawl (`--use-crawler`) over every in-scope discovered endpoint's query parameters and every in-scope POST form's body fields.

## How to aim it

**Crawl, then fuzz.** `--use-crawler` discovers endpoints and forms first (`-m static`, `dynamic` or `both`), then fuzzes what it found. The default is `both`, or `static` when Selenium is not installed. `-p` is refused here, since it only narrows a targeted run:

```bash
fuzzbucket https://target.tld --use-crawler --checks xss,sqli
```

**Targeted, no crawl.** Without `--use-crawler` it targets exactly what you give it, taking injection points from the URL query, a `--data` body, or a raw request file. It needs `--checks` (or `--use-crawler`, to only crawl): a run with neither is refused and sends nothing. The query of a request with a body is fuzzed in that same request; `sqli-blind` cannot do that yet and says so. `-p/--param` narrows to named params (and JSON leaves):

```bash
fuzzbucket https://target.tld/search --data "q=a&category=2" --checks xss
```

A target the denylist covers (a `password` field, `/reset`) is skipped with a warning and exit `2`; add `--allow` when you are authorised to test it.

**A `FUZZ` marker.** Put `FUZZ` in the URL to test exactly that spot: `xss` and `traversal-params` in the query, `traversal` in the path. Other checks do not support the marker and exit `2`.

**JSON API bodies.** A request with `Content-Type: application/json` (or an inline `--data '{...}'`) is parsed and every scalar leaf, nested objects and array items included (`user.name`, `items.0.id`), becomes an injection point, fuzzed with the rest of the body intact:

```bash
fuzzbucket https://api.target.tld/login --data '{"user":"admin","remember":true}' --checks sqli
```

**Headers and cookies.** Fuzz a named header or cookie as the injection point, the rest of the request sent intact:

```bash
fuzzbucket https://target.tld/api --inject-header X-Api-Version --inject-cookie sid --checks sqli
```

Every captured parameter keeps its real value and only the injection point is swapped, so a request that needs a valid id, token or session field still works. `-p` chooses what to fuzz without dropping the rest.

> To match sqlmap, `-r` is `--request` and `-p` is `--param`. A saved request does not say whether it was HTTPS. FuzzBucket takes it for HTTPS when it is HTTP/2, names port 443, or has an `Origin` or `Referer` on `https://` of the same host. Add `--ssl` for the rest.

**From an OpenAPI / Swagger spec.** No HTML links to an API, so a crawler cannot find it. `--openapi` reads a spec (OpenAPI 3 or Swagger 2, JSON or YAML, a file or a URL) and fuzzes every operation: query, header, cookie and path parameters, plus a JSON or form-urlencoded body built from the schema. A body of any other type (`multipart/form-data`, XML) is not built, and the run says so and exits `2`. Path parameters such as the `{id}` in `/users/{id}` become injection points too.

```bash
fuzzbucket --openapi https://api.target.tld/openapi.json --checks sqli,xss,cmdi,ssti
```

Path values, header/cookie values and request bodies are filled from the spec's examples, defaults, enums and declared types, so each request is well-formed enough to reach the code behind it. Use `--base-url` if the spec has no server block, or a relative one in a local file. A spec cannot choose who gets attacked: operations on a host you did not name (the spec's own URL, `--base-url` or `--scope`) are skipped and the run exits `2`. Only **GET and HEAD** are imported by default; add the rest explicitly when you are authorised to send them, since APIs have destructive operations:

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
  hits are confirmed automatically and reported. The poll does not carry the
  target's `-H`/`--cookie` credentials.
- Without it, the token-to-injection-point map is written to
  `oob_correlation.jsonl` in the report folder so you can match a hit on your
  collaborator back to the exact parameter and payload by hand.
- `--oob-classes cmdi,ssrf,sqli` narrows which payload classes are sent.

## Output

By default the console shows a findings table (confirmed and firm; tentative leads go in the report, or add `--report-all`). `--out DIR` writes a timestamped per-target folder:

- `findings.json`: every finding with confidence and evidence
- `findings.sarif`: SARIF 2.1.0, so results load into GitHub code scanning, DefectDojo, the VS Code SARIF viewer and other tools. One rule per finding type (with its CWE), and confidence maps to severity: confirmed = error, firm = warning, tentative = note. Tentative leads have rules of their own (`sqli_inj/lead`) with a low severity. A web scanner has no source line, so each result's location is the URL that was tested.
- `report.md` / `report.html`: readable reports, HTML coloured
- `crawl.json`: the endpoints and forms (field names, no values) of a run that only crawled
- `requests.jsonl`: an audit log of every request sent, browser traffic included, with millisecond timestamps. Failed requests are logged as `error` or `timeout`, and requests the scope or denylist refused as `blocked`.

XSS found by `xss`, `xss-forms` and `xss-stored` is firm, not confirmed: those checks read the response, and a Content-Security-Policy can still stop the script. Add `xss-dom` to have Chrome run it on URL parameters.

Each finding carries a confidence tier (confirmed / firm / tentative), the parameter it was found in, and the full request, response and a replayable `curl`. For stored XSS the curl replays the submit and then the page that shows the payload. Findings for the same class, page, method and parameter are merged into one, keeping every context in its indicator.

## Scope and safety

- By default FuzzBucket never touches URLs or forms named logout/sign-out, delete, destroy, remove, drop, reset, password, setup, install, deactivate or unsubscribe, so it will not log itself out or submit a change-password form. In the URL path it also skips purge, wipe, erase, truncate, cancel, revoke, terminate, shutdown, reboot, transfer and pay. The host name is not matched. No flag needed.
- `--scope REGEX` allowlist: only touch URLs whose `scheme://host/path` matches (repeatable). The query string is not considered, so `--scope /about` does not let in `/go?next=/about`. A pattern for a path only counts on the target host. For any other host the pattern has to match the whole name, so `target\.tld` lets in neither `target.tld.evil.example` nor `api.target.tld` (use `.*\.target\.tld` for subdomains). Scope applies to everything: the crawler, every check including path traversal, the active checks, OOB and header/cookie injection, and the browser. The one exception is what traversal payloads are for: the directory they start from must be in scope, but `../../etc/passwd` climbs out of a `--scope` path on that same host.
- `--exclude REGEX` extra denylist on top of the built-in one (repeatable).
- `--allow REGEX` re-permit something the denylist blocks (e.g. a delete endpoint you are authorised to test). It only re-permits denylist blocks; it cannot widen `--scope`, so a URL outside the allowlist stays out even if `--allow` matches it.
- An invalid regex in any of these stops the run before any request is sent (exit `2`).
- Redirects are held to the same rules: any request follows a redirect only while it stays on the same host and port (plain `http` to `https` on the default ports is fine, never the reverse) and inside `--scope`/`--exclude`/the denylist, otherwise it stops at the 3xx.
- The crawler submits same-site POST forms to find pages behind them, but never a form with a password field or a denylisted name. The denylist also reads what the form would send (hidden values, chosen options) and what its buttons say, and only one harmless button is sent, as a browser would. The active checks (cmdi/SSTI/open redirect/CRLF) and OOB run over crawled POST form bodies as well as GET query parameters, under the same gate. `--safe` stops crawler POSTs entirely, active checks included, and any targeted request that is not `GET`, `HEAD` or `OPTIONS`; `--allow` re-permits one.
- **SQL payloads can change data.** A payload such as `' OR 1=1` makes a condition true for every row. In a search that lists more rows, but behind a form that updates or deletes it can hit the whole table, whatever the form is called. Test such forms on a copy, name the fields with `-p`, or use `--safe` to leave crawled POST forms out.
- `--checks all` includes stored-XSS testing, which leaves payloads in the target's stored content. A notice says so at the start; leave `xss-stored` out for a read-only scan.
- The browser (dynamic crawl, DOM XSS) is forced through a local filtering proxy, so its traffic gets the same scope, denylist, rate limit, audit log and `--proxy` as the rest of the tool. HTTPS is limited to what a tunnel shows; see [Install](#install).
- On an authenticated run it detects a dropped session (a 401, a login redirect, or the login form in place of the page). It never analyses the logged-out response, re-logs in and resends the request, or stops loudly with exit `2` if it cannot log back in. A password the target turns down is not tried again by later sessions and checks, so a typo does not lock the account (the browser's own login counts separately). The login itself only posts credentials to the target's own host and port, and never from HTTPS to HTTP. The browser login checks the page, the form's action and its button the same way before it types anything. A login page without a form (a JavaScript login) cannot be checked over HTTP: pass the session with `--cookie` or `-H` instead.
- Reports redact `Authorization`, `Cookie`, `Set-Cookie` and similar credential headers, any header you pass with `-H` (ordinary ones like `Accept` aside), and the value of URL, form, JSON, multipart, XML and HTML input fields named like a secret (`password`, `token`, `api_key`...). `requests.jsonl` leaves out the same URL values. It goes by name, so still read a report before you share it. A `user:pass@` in the target URL is moved into an `Authorization` header, so it is covered too. Pass `--no-redact` to keep them for replay.

Pace it against fragile targets with `--max-rps` or `--rate-limit`; the throttle is shared across every thread and session, so the cap is a true per-host rate. Retries and adaptive back-off honour a server's `Retry-After` on `429`/`503` instead of pushing harder. One longer than `rate.penalty_cap_seconds` is not waited out: that request is given up and the run exits `2`. Only GET, HEAD and OPTIONS are retried on `429`/`503`; a POST is only resent when it never reached the server.

## Limits, dry run, authorisation and resume

- **Credentials stay on the target.** The login is only sent to the target's host. A `--login-path` on another host has to be named with `--scope`, and is part of the authorisation prompt. `-H`/`--cookie` go to an OpenAPI spec's own host only when `--base-url` or `--scope` names it. A `-r` file for one host is refused next to a target on another.
- **Response size.** A response is read up to 10 MB (`http.max_response_mb` in the config). A longer one is cut off and reported, and the run exits `2`. The same goes for one that still trickles in after 60 seconds (`http.max_body_seconds`).
- **Files.** Reports, `requests.jsonl`, the resume file and the log are readable by you only, also when the file was there before (not on Windows, which has no such mode).

- **Hard ceilings.** `--max-requests N` and `--max-time 15m` (seconds, or `s`/`m`/`h`) stop the scan once hit: no further request leaves, a page that is still loading is dropped, and the run exits `2`. The limit covers the crawler, every fuzzer and the browser, because it is enforced at the one point every request passes through. Retries count too, and an HTTPS tunnel from the browser counts as one request.

```bash
fuzzbucket https://target.tld --use-crawler --checks all --max-requests 5000 --max-time 20m
```

- **Dry run.** `--dry-run` prints the plan (mode, injection points, checks, scope, budget) and sends nothing, so you can see what a command would do before committing to live traffic.

```bash
fuzzbucket "https://target.tld/item?id=1" --data "q=a" --checks sqli,xss --dry-run
```

- **Authorisation.** The first time a run targets a public host it asks you to confirm the host is in scope. Loopback, private and `.local`/`.test`/`.internal` lab hosts are taken as authorised and never prompt. With `-r`, the host in the file is the one confirmed and tested, even if you give another URL next to it. A public server that an OpenAPI spec names is confirmed the same way once the spec is read. Pass `-y`/`--yes` to confirm up front (CI, scripted engagements); with no terminal and no `--yes` the run refuses rather than hang.

- **Anti-CSRF tokens.** A form carrying a `csrf`/`xsrf`/`_token`/`nonce` field is refetched before each submit, from the page the crawler found it on, and the token replaced with the current one, so single-use tokens do not reject every payload after the first. On by default for such forms; `--no-csrf-refresh` turns it off.

- **Resume.** `--resume state.jsonl` records each completed request, and each active check that got all its answers, and skips the ones already done on a later run with the same file, so an interrupted scan does not resend everything. The login name and the names of the cookies and headers you pass are part of the record: a run as another user is tested in full, a new value of the same session cookie is not. Use another file for a second account with the same cookie name. Stored-XSS submits, true/false SQLi pairs, out-of-band payloads and the browser checks are always sent again, since they only mean something within one run. Findings from the earlier run are in that run's report; the resumed run reports the rest.

```bash
fuzzbucket https://target.tld --use-crawler --checks all --resume run1.jsonl   # Ctrl-C, then re-run the same line
```

## CLI reference

Run `fuzzbucket --help` for the full list. Most-used flags:

- Discovery: `--use-crawler`, `--mine` (param/endpoint mining + DOM-XSS leads), `--mine-cap N` (mined params per endpoint, default 10), `-m/--crawler-mode {static,dynamic,both}`, `-n/--max-pages N`, `--no-headless`
- Targeting: `-r/--request FILE`, `--data "a=b&c=d"` or `'{"k":"v"}'`, `-X/--method`, `-p/--param NAME`, `--inject-header NAME`, `--inject-cookie NAME`, `--ssl`
- API import: `--openapi SPEC` (file or URL), `--base-url URL`, `--openapi-methods GET,HEAD,...` (default `GET,HEAD`)
- Checks: `--checks LIST` (see the table above)
- Mutation: `--tamper LIST`, `--mutate`, `--mutate-cap N`, `--list-tampers`
- Wordlists (optional; default to the bundled starter lists): `-w/--wordlist`, `--pwordlist` (traversal, default `lfi`), `--xwordlist` (XSS, default `xss`), `--swordlist` (SQLi, default `sqli`)
- Pacing/resilience: `--rate-limit`, `--max-rps`, `--max-workers`, `--retries`, `--retry-backoff`, `--timeout`
- Limits/safety: `--max-requests N`, `--max-time 15m`, `--dry-run`, `-y/--yes` (skip the authorisation prompt), `--resume FILE`, `--no-csrf-refresh`
- Proxy: `--proxy URL` (Burp/ZAP), `--insecure` (TLS off, for HTTPS through Burp)
- Request shaping: `-H/--header "K: V"`, `--cookie "k=v; k2=v2"`, `--user-agent`
- Auth: `--auth --username --password --login-path`; `--login-field`, `--password-field`, `--submit-name` override auto-detection
- Scope/safety: `--scope`, `--exclude`, `--allow`, `--safe`, `--fuzz-all-fields`
- Output: `--out DIR`, `--no-redact`, `-v/--verbose`, `--report-all`, `--bail-on-hit`, `--no-color`, `--no-progress`, `--no-banner`
- Logging: `--log`, `--log-level`, `--log-file`, `--log-console`, `--log-json`

Extra wordlists dropped into `src/fuzzbucket/resources/wordlists/` can be used by their name (without `.txt`) with any of the wordlist flags.

## Configuration

Runtime defaults live in [`src/fuzzbucket/config/defaults.yaml`](src/fuzzbucket/config/defaults.yaml) and cover HTTP timeouts and redirect policy, concurrency pools, the per-host rate limiter, crawler limits, SQLi timing thresholds, and the active-check timing. CLI flags override the relevant keys per run, so for most work you never edit the file. The config is reset to these defaults at the start of every run, so a second run in the same process (a harness, a test, an embedding) never inherits the previous run's flags. Run one scan per process at a time: concurrent scans in one process would share run state. Network jitter can nudge timing-based SQLi; the code already uses medians and confirmation probes to keep that in check.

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
| Set 1 | 51 | 4 | 1 | 0.93 | 0.98 | 0.95 |
| Set 2 | 47 | 6 | 3 | 0.89 | 0.94 | 0.91 |

The FuzzBucket scores are from 0.2.6. Its ten false positives are all XSS
on endpoints that print the input back unescaped (nine command-injection, one
redirect page): real XSS, but the answer key does not list it, so it counts
against FuzzBucket.

**By class**

| Class | Set 1 TP/FP/FN | Set 1 F1 | Set 2 TP/FP/FN | Set 2 F1 |
|---|---|---|---|---|
| SQLi | 9 / 0 / 0 | 1.00 | 10 / 0 / 1 | 0.95 |
| XSS | 21 / 4 / 1 | 0.89 | 12 / 6 / 1 | 0.77 |
| Path traversal | 5 / 0 / 0 | 1.00 | 7 / 0 / 0 | 1.00 |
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
| 1 | 12 / 1 / 0 | 0.96 | 6 / 1 / 0 | 0.92 |
| 2 | 12 / 1 / 0 | 0.96 | 10 / 2 / 0 | 0.91 |
| 3 | 12 / 1 / 0 | 0.96 | 14 / 2 / 2 | 0.88 |
| 4 | 15 / 1 / 1 | 0.94 | 17 / 1 / 1 | 0.94 |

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
- **False positives** are all XSS, on the unescaped pages above. The page that
  always contains `root:x:0:0`, the one that changes on every request and
  `/t2/mirror` in set 2, a reflection escaped for a JavaScript string, used to
  be reported and no longer are.

**Against the specialist tools**

sqlmap (`--level 3 --risk 2`), dalfox and ffuf (with the bundled `lfi.txt`
and a `root:x:0:0` match) were run on the same targets and scored on their
own class. That was an earlier run, on the same vulnerabilities and traps. The harness only points them at query-string endpoints, so the
first table counts every JSON, form, header, cookie, path-segment, stored and
mined vulnerability as a baseline miss:

| Tool | Class | Set 1 TP/FP/FN | Set 1 F1 | Set 2 TP/FP/FN | Set 2 F1 |
|---|---|---|---|---|---|
| sqlmap | SQLi | 8 / 0 / 1 | 0.94 | 5 / 0 / 6 | 0.62 |
| FuzzBucket | SQLi | 9 / 0 / 0 | 1.00 | 10 / 0 / 1 | 0.95 |
| dalfox | XSS | 17 / 0 / 5 | 0.87 | 6 / 0 / 7 | 0.63 |
| FuzzBucket | XSS | 21 / 4 / 1 | 0.89 | 12 / 6 / 1 | 0.77 |
| ffuf | Traversal | 4 / 0 / 1 | 0.89 | 4 / 0 / 3 | 0.73 |
| FuzzBucket | Traversal | 5 / 0 / 0 | 1.00 | 7 / 0 / 0 | 1.00 |

Scored only on the endpoints each baseline was actually given, which is the
fairer comparison:

| Tool | Class | Set 1 TP/FP/FN | Set 1 F1 | Set 2 TP/FP/FN | Set 2 F1 |
|---|---|---|---|---|---|
| sqlmap | SQLi | 8 / 0 / 0 | 1.00 | 5 / 0 / 2 | 0.83 |
| FuzzBucket | SQLi | 8 / 0 / 0 | 1.00 | 6 / 0 / 1 | 0.92 |
| dalfox | XSS | 17 / 0 / 0 | 1.00 | 6 / 0 / 0 | 1.00 |
| FuzzBucket | XSS | 17 / 0 / 0 | 1.00 | 5 / 0 / 1 | 0.91 |
| ffuf | Traversal | 4 / 0 / 0 | 1.00 | 4 / 0 / 1 | 0.89 |
| FuzzBucket | Traversal | 4 / 0 / 0 | 1.00 | 5 / 0 / 0 | 1.00 |

On like-for-like endpoints the tools are close: dalfox is ahead on XSS in
set 2 (it caught the filtered reflector FuzzBucket skips), FuzzBucket finds one more of the set-2 SQLi endpoints
than sqlmap, and it matches or leads on traversal. FuzzBucket's lead in the first table is from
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
