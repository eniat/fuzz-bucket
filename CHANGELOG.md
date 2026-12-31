# Changelog

All notable changes to this project are documented here. The format loosely
follows [Keep a Changelog](https://keepachangelog.com/) and the project aims to
use [semantic versioning](https://semver.org/).

## [Unreleased]

## [0.2.8] - 2026-12-29

Fixes from a full review: an `--allow` that opened more than it should, a login
password in the debug log, false SQLi and redirect hits, and API operations
that were left out without a word.

### Fixed
- `--allow` was matched against the whole URL, host name and query included, so
  `--allow shop` on `shop.example.com` switched off the safety denylist and
  `--safe` for the whole site, and `--allow /reset-demo` let in
  `/delete?next=/reset-demo`. It is matched against the path now, or the query
  when the query is what is blocked.
- An app that redirects every value with a quote or a keyword in it was reported
  as firm SQLi, since the letters-only control value got through. A status
  change now also has to go away when the SQL in the payload is made false or
  broken, or it is a tentative lead.
- `--log --log-level DEBUG` wrote the password typed into a login form to the
  log file, since Selenium logs every command it sends. Selenium and urllib3
  only log warnings now.
- A YAML spec with a bare date in an example (`example: 2024-01-01`) stopped the
  whole run with a `TypeError`. Dates are kept as text.
- A redirect to `https:/host` from an HTTPS page was a confirmed open redirect,
  but a browser stays on the same site there. It still counts from an HTTP page.
- `--openapi-methods DELETE` never tested anything, since the JSON body of a
  `DELETE` operation was not read from the spec. The help and the docs now say
  which operations are skipped.
- A Swagger 2 `body` parameter declared on the path, not on the operation, was
  left out without a word, so its fields were never tested.
- A regex right after a condition (`if (a) /'/.test(b)`) was read as a division,
  so a quote in it made the rest of the script count as broken and an XSS in it
  was missed.
- The SQLi check sent only about four payloads, without saying so, to a page that
  changes by itself or when one of its first probes got no answer. Those get the
  full list now. Only a page that showed no reaction gets the short one.
- A SQL error caused by a payload was missed on a page that always shows another
  one, such as a deprecation warning. Only the errors that were there before are
  passed over now.
- With more than one public host (a target and a login page or an API server
  elsewhere), typing the first one confirmed them all. Each is asked for now.
- `--max-time` counted the time the authorisation prompt waited for an answer.
- The blind SQLi check submitted each POST form once more with nothing filled in,
  only to look for its buttons. It reads them from the answer it already has. Its
  normal response time is now measured without following redirects, like the
  payloads it is compared with.
- A second run in the same process logged to the file of the first one, whatever
  its own `--log-file` said.
- `--mine` reads at most 25 scripts and now says so when it skips the rest.
- On an HTTPS target, the crawlers and `--mine` followed links to the same host
  over plain HTTP, and the static crawler and the browser redirects too, so the
  `-H` headers and cookies went out in the clear. Links are opened over HTTPS
  now, and a redirect to HTTP is not followed: the run says so and exits `2`.
- The static crawler and the login ignored a page's `<base href>`, so they asked
  for the wrong links and sent forms to the wrong address.
- A static crawl from `/item?id=1` never tested `id` unless a page linked to it,
  and exited `0`. The start URL and the pages that redirects lead to are tested
  now.
- `--mine` read a relative address in a page or script (`fetch('api/items')`) as
  if it was on the front page, so on any other page it tested the wrong one. One
  broken address (`http://[x`) stopped the whole run.
- `--openapi` tested the path parameters of an operation with a form body without
  that body, so an API that needs it refused every request and the run exited
  `0`.
- A spec file that is not UTF-8 stopped the run with "unexpected error". The run
  says what is wrong with it now.
- SQLi and XSS in an OpenAPI path parameter was listed once per payload. It is
  one finding on the route (`/items/{id}`) now, with the payloads as samples.

## [0.2.7] - 2026-12-28

More fixes from the review: checks that exited `0` without testing what was
asked, timing that missed a slow query, and a settings file for options that
had no flag.

### Added
- `--config FILE` reads a YAML file laid out like `config/defaults.yaml` for the
  settings that have no flag of their own, blind command-injection timing
  (`active.cmdi_timing_enabled`) among them. It could not be switched on before
  without editing the installed defaults. A flag still wins over the file, and
  an unknown key, a wrong type or a fraction where a count belongs stops the run
  before any request.

### Changed
- The README says that exit `2` wins over `1`, and where to see the findings of
  such a run.
- Three settings that nothing read are gone from the defaults:
  `http.redirects.stored_xss`, `crawler.mode_default` and
  `auth.selenium_wait_seconds.long`.
- Without a `--scope`, Chrome loaded scripts, images and frames from any host a
  page named, which the README said it does not. It stays on the target now and
  names what it left out. A page that misses a script for it makes the run exit
  `2`: the new `--browser-host HOST` loads it, `--exclude` says that the page
  works without. The same goes for a script of the target that the denylist or
  `--scope` keeps out, such as `/js/setup.js`, which used to exit `0`.
- An option that the run would ignore stops it, with exit `2` and the reason:
  `--mine` or `-m` without `--use-crawler`, `--data` or `-X` next to `-r`,
  `--openapi` or a `FUZZ` marker, `--oob-poll` without `--oob-host`,
  `--username` without `--auth`, `--swordlist` without a SQLi check, `--log-file`
  without `--log` and more. Such a scan used to look clean, and may need its
  command corrected.
- The options of a run are one typed object with its defaults
  (`core/run_options.py`), so a misspelled option in the code is an error and no
  longer a quiet `None`. mypy checks the inside of every function now, which it
  skipped where there were no annotations.
- The README is a quick start now. The rest moved to `docs/`, a page per
  subject, and a test checks every command, link and flag in there.
- `AppContext` is typed, so mypy checks what the phases and fuzzers call through
  it, and the 39 functions with a complexity over 10 are split up. Ruff keeps
  the limit at 10 from here on.
- `runtime/throttle.py` went from 838 lines to about 300. The pacing, the
  `--max-requests` and `--max-time` budget, the request log, the body size cap,
  the redirect guard and the sessions each have a module of their own next to it.
- Every function in `src` has type hints for its parameters and its return
  value, and mypy refuses one without them.

### Fixed
- `--data`, `-X`, `--inject-header` and `--inject-cookie` were ignored with
  `--use-crawler`, and the run exited `0`. They are refused now, as `-p` already
  was.
- `--inject-header` and `--inject-cookie` with a check that cannot test them
  (`cmdi`, `redirect`, `sqli-blind`...) printed one line and exited `0`. The run
  now names those checks and exits `2`.
- `xss-dom` put its payload in every parameter at once, so a page that routes on
  `?page=x` never opened, and it ignored `-p` for a GET form. It now tests one
  parameter at a time, the others at their captured value, and leaves tokens
  alone. A page with several parameters takes more page loads for it.
- A payload whose request timed out or was dropped went unreported unless most
  requests failed, so a scan could exit `0` with payloads untested. The run now
  names the pages that lost requests and exits `2`. A GET that times out is sent
  a second time first, a POST never is.
- The time of a response stopped when its headers arrived. A page that sends
  them before a slow query runs looked fast, so `sqli-blind` and command
  injection timing missed it. The body counts now.
- SQLi verification built its checks on `1` whatever the parameter held, so
  behind a hidden error `id=7` ended as a tentative lead and exit `0` where no
  item 1 exists. The captured value is used now, for query, body, JSON, header,
  cookie and path parameters.
- `--checks sqli` and `--checks all` sent every SQLi probe twice to a targeted
  GET URL, once for the URL and once for the form built from it. Each is sent
  once now.
- In a crawl, the active checks and OOB tested a page such as `?page=a&q=1` once
  and dropped `?page=b&q=1`. Every page the crawler kept is tested now.
- A JSON body that is only a value (`5`) crashed the scan with an IndexError. It
  has no key to inject at, so it is reported as not tested, with exit `2`.
- An OOB callback was missed when a resolver changed the case of the name, as
  resolvers with 0x20 encoding do. The token matches in any case now.
- A form on an `https` page that posts to `http://` on the same host was
  submitted, with its fields in the clear. It is left alone now and the run says
  so, with exit `2`.
- The README, the plan and the progress bar named an `xss-forms` check that
  `--checks` refuses. It is part of `xss`, and is called that now.
- A finding merged from several hits showed the highest status code of them all,
  such as `500` next to a proof that answered `200`. The status is the one of
  the proof now.
- `sqli` submitted every POST form twice to decide how many payloads it
  deserved, then used the full list whatever came back. The two submits are
  gone.
- On Linux, the local proxy that Chrome goes through refuses connections from
  other users of the machine. It adds the run's `-H` headers to what passes, and
  took requests from anyone who found its port.
- `traversal-params` or `xss-dom` on a form body, and `sqli-blind`,
  `xss-stored`, `xss-dom` or `traversal-params` on an OpenAPI path parameter,
  tested nothing without a word when another check ran as well. So did a login
  that failed for `--mine`. Each exits `2` now.
- Inside HTTPS, Chrome only blocked the denylisted words in lower case, so a
  page could make it load `/Logout` or `/DELETE`. The usual spellings are
  blocked now.
- With `--openapi` and no `--base-url`, the browser and the login used the
  address of the spec where the operation is on another host or the spec is a
  file. They use the operation's own now.
- A session that was logged in again could be skipped when a new one got the
  `id()` of one that was closed. Sessions are told apart by themselves now.
- A page that hangs with the payload in its path (`traversal`, OpenAPI path
  parameters) counts as one page, so its payloads stop getting a second try
  after three timeouts.
- A `-r` file whose URL has a `FUZZ` marker was sent as a GET without its body,
  whatever its method. Only a GET without a body is taken now.
- When an upstream `--proxy` refused a browser tunnel, the connection to it was
  left open.
- Chrome dropping a connection during a browser check no longer prints a Python
  traceback.

### CI
- The tests ran only with Selenium installed: without it one file failed to
  import and stopped them all. Those tests are skipped now, and a job runs the
  rest on the base install.
- The release job installs a pinned `build`: it has write access to the
  repository, and took whatever version was newest.

## [0.2.6] - 2026-12-26

Fixes from two full reviews: credentials that could reach another host, limits
that limited nothing, a Ctrl-C that did not stop the scan, findings that were
marked confirmed without proof, and scans that looked complete when they were
not.

### Changed
- A run with neither `--checks` nor `--use-crawler` is refused. It used to crawl
  the target, and a crawl submits forms.
- `--max-pages`, `--max-workers`, `--mutate-cap` and `--mine-cap` below 1, a
  `--timeout` of 0 and a negative `--retries` or `--retry-backoff` are refused.
- A response that still trickles in after 60 seconds (`http.max_body_seconds`)
  is cut off and reported, like one that is too large.
- `sqli.blind_timing_factor` is gone from the config. A delay is confirmed by
  asking for none, the delay and three times the delay, so a page that is slow
  by itself no longer needs to become twice as slow.
- The crawler no longer requests scripts and images, only records them as
  endpoints, and every page it does request counts towards `--max-pages`.
- SARIF: a tentative lead has a rule of its own (`sqli_inj/lead`) with a low
  severity. Tools take the severity from the rule and showed it as critical.
- `--resume` covers the active checks and the path and query passes, and keeps
  the login name and the cookie and header names apart. A state file of an
  earlier run made with a login, cookies or headers starts over.
- A crawl on its own writes `crawl.json` to the `--out` folder.
- Internal: the unused adapter and port layers are gone, the run function is
  split into steps, and `except Exception` is left only at the edge of a thread,
  a phase, a check or the run, where the crash is reported. A bug in a check no
  longer passes for a page that did not answer.
- `--resume` needs a file name. Without one it used to take the target URL as
  the file when it came first.
- `--max-requests` below 1, a `--max-time` of `0`, `nan` or `inf`, and a
  negative `--max-rps` or `--rate-limit` are refused. They meant "unlimited".
- A response is read up to 10 MB (`http.max_response_mb`). A longer one is cut
  off and the run exits `2`.
- Reports, the request log, the resume file and the log are created readable by
  their owner only.
- The denylist no longer blocks `/presets` and `/installments`. `reset`,
  `install` and their other forms stay blocked.

### Fixed
- The crawler could submit a form that deletes or changes something when only a
  hidden value, a chosen option or the button text said so. All three go through
  the denylist now, one harmless button is sent, and a Delete form is not merged
  with a Save form to the same address.
- Login: a page without a login form counted as logged in, so the scan ran logged
  out. It now needs a new cookie or another page. The browser login typed the
  password before it looked at where the form goes. The host check ignored the
  port. `--login-path /` did not work. A login form shown in place of a page, with
  a normal status, was not seen as a lost session.
- SQLi: a word search, or a filter that answers a blocked `1=1` with a normal
  page, was reported as confirmed. The true and the false condition are now made
  of the same characters. A payload without a condition needs broken SQL to
  behave differently. Timing hits on slow pages were missed, and random delays
  were confirmed.
- SQLi in headers, cookies and JSON was verified with another request than the
  one that fired.
- A page that did not answer without a payload was skipped without a word. It is
  reported as not fully tested.
- XSS: a payload escaped in a JavaScript string was reported when the script held
  a `//` (any URL does), and so was one in a JavaScript comment, a template
  literal, a broken string, a JSON block or an `<img src="javascript:">`. Scripts
  are read once from left to right now, as a browser does.
- XSS in forms: the reflection probe filled every field at once, so one strict
  field (an email address) hid the others. Each field is probed on its own.
- DOM XSS: a page that opened an `alert()`, such as a payload stored earlier in
  the same run, was skipped without a word. When Chrome died the check ended with
  exit `0`. `--bail-on-hit` ended
  the check for every page, not only the one with the hit. Its evidence was not
  redacted.
- A POST or JSON request with a query string: the query was fuzzed as a plain GET
  without the body, or for JSON not at all.
- The anti-CSRF refresh overwrote payloads of the active and out-of-band checks in
  token-named fields.
- `-r`: only the last of several `Cookie` lines was kept (HTTP/2 sends several),
  bytes that are not UTF-8 were dropped, and a request saved from HTTPS went out
  over plain HTTP without `--ssl`.
- `--max-time` and Ctrl-C did not stop a request that was waiting for its turn or
  a page that was still loading.
- Path traversal: one weak sign (`/bin/bash`, `[fonts]`) made a finding. It takes
  two now, one is a tentative lead.
- SQL errors of PDO, SQLite, Oracle and the PostgreSQL drivers were not
  recognised, and any page saying "incorrect syntax" was.
- OpenAPI: a media type without a schema stopped the import, schemas that contain
  each other could keep it busy for good, booleans were sent as `True`, lists as
  Python text, and path values were not encoded.
- The authorisation prompt was skipped for the IPv6 address of the AWS metadata
  service.
- The password in a `--proxy` URL was printed, and was not sent to the proxy for
  the browser's HTTPS traffic.
- Files that were there already kept their open permissions. Two scans started in
  the same second wrote to one report folder.
- Finding counts grew with the square of the hits. A crash in the timing check of
  `cmdi` was not reported. Chrome was left running when the dynamic crawl failed
  at the login. Directories were recorded as `//a`.
- Credentials: a `--login-path` on another host got the password without a scope
  check or a place in the authorisation prompt. `-H`/`--cookie` were sent to the
  host of an OpenAPI spec that was not known to be the target. The cookies and
  headers of a `-r` file were sent to a different crawl host.
- Ctrl-C only stopped the main thread, and the scan ran on until its queue was
  empty. No new request is sent after it now, and the partial report is written.
- A `Retry-After` held back one thread while the others kept sending.
- `--dry-run` said yes to targets the real run refuses (out of scope, on the
  denylist, or `--safe`). It exits `2` for those.
- A lost session outlived its run, so the next scan in the same process sent
  nothing and looked clean. The password stayed in memory with it.
- `--log` crashed the run at the start.
- A check that crashed on a response, and an active check that crashed, still
  gave a clean exit. Both make it `2`, and `--resume` sends that request again.
- `-r`: a multipart or XML body was mangled or dropped without a word, and is
  refused now. A field sent more than once kept only its first value.
- OpenAPI: form-urlencoded bodies (and Swagger 2 `formData`) were ignored. Other
  body types are reported as not tested.
- Crawler: a link with a `#section` lost its query string in the XSS and
  traversal checks. A text input without a `type` was taken for the submit
  button, so the real one was left out.
- Wordlists: a space at the end of a line was removed.
- Path traversal findings of two directories were merged into one in the final
  report.
- Reports kept secrets in HTML inputs, JSON arrays and objects, multipart parts
  and XML.
- XSS form and stored checks fuzzed every field in one request, so a hit could
  not be pinned to a field and a payload in one field could fail another
  field's validation. Each field is fuzzed on its own now, with its own canary
  token, so a payload one field stored is never mis-attributed to another field
  whose later revisit happens to show it.
- A reflection probe that failed with a network error read the same as "not
  reflected", silently skipping the form or parameter. It is retried once, then
  the form or parameter is reported as untested (exit `2`).
- The anti-CSRF token refresh could overwrite a payload injected into a
  token-named field (under `--fuzz-all-fields` or `-p`), so that injection was
  never sent. The fuzzer now names the field it is injecting into and the
  refresh leaves it alone.
- Boolean-blind SQLi needed English success or failure words on the page, so it
  missed an injection whose only tell was a different number of rows, or a
  non-English page, and read a page holding both a "found" and a "not found"
  word as a difference. It now confirms on a status, structure or size
  difference between two normally-answered responses, and bases the condition on
  the parameter's real captured value. A condition the server blocks with a
  4xx/5xx (a WAF or input filter) is no longer read as a confirmed injection.
- A content-based SQLi was hidden whenever the page echoed the escaped payload.
  The echo now suppresses only the size signal, not the row or table structure.
- A 5xx with no SQL error text was reported firm whenever a plain letters-only
  value did not also 5xx. A non-SQL parser that chokes on a quote or bracket
  does the same, so it is now firm only when a SQL-specific check agrees: an
  unbalanced quote errors while a balanced one does not, or `n+1-1` behaves
  like `n`. Otherwise it is tentative.
- A payload reflected inside a JavaScript string literal (correctly escaped)
  was reported as XSS when it carried the canary assignment. A canary that sits
  inside a string, where it does not execute, is no longer counted.
- The crawler kept only the first value it saw for a query parameter, so a
  parameter whose value routes to different content (`page=a` versus `page=b`)
  was fuzzed with one value only. It now keeps a few distinct values per
  parameter and fuzzes each; complementary partial observations of one endpoint
  are still merged.

## [0.2.5] - 2026-12-26

Hard limits, a dry run, an authorisation prompt, anti-CSRF token refresh and
resume, a per-run engine in place of module-level state, and fixes from two
further reviews for scope, logins, secrets in reports and results that were
wrong or quietly incomplete.

### Added
- Hard ceilings on a run: `--max-requests N` and `--max-time DURATION` (e.g.
  `30s`, `15m`, `2h`). Once either is reached no more requests leave and the
  run exits `2`. Enforced in one place (the request adapter), so it caps the
  crawler, the fuzzers and the browser alike, retries and HTTPS tunnels
  included.
- `--dry-run` lists what would be tested (mode, injection points, checks,
  scope, budget) and sends nothing. A guard in the adapter refuses any request
  while it is on, so it is safe to point at anything.
- An authorisation prompt before the first request to a public target: confirm
  the host is in scope, or pass `-y`/`--yes` for CI and scripted runs.
  Loopback, private (RFC1918) and `.local`/`.test`/`.internal` hosts are taken
  as authorised, but not names that only look local (`10.example.com`) or the
  cloud metadata addresses. A public server named by an OpenAPI spec is
  confirmed too. With no terminal and no `--yes` the run refuses rather than
  hang.
- Anti-CSRF token refresh. A form carrying a `csrf`/`xsrf`/`_token`/`nonce`
  (and similar) field has its page refetched before each submit and the token
  replaced with the current one, so single-use tokens no longer reject every
  payload after the first. On by default for forms that have such a field;
  `--no-csrf-refresh` turns it off.
- `--resume FILE` records each completed request and skips those already done
  on a later run, so an interrupted scan does not resend everything. Keyed on
  the raw payload, the injection point and the rest of the request, not the
  per-run canary, so it matches across runs. A logged-out or rate-limited
  answer is not recorded as done.

### Changed
- `--scope` patterns are stricter. One for a path only counts on the target
  host, and one for another host has to match its whole name, so
  `target.example` no longer lets in `target.example.evil.test` or a subdomain.
- `--safe` also blocks a targeted POST, PUT, PATCH or DELETE, not only crawled
  POST forms.
- With `-r`, the request file sets the target. A different URL next to it no
  longer decides which host the authorisation prompt and the report name.
- An `--out` folder or `--resume` file that cannot be used stops the run before
  any traffic, and a report that cannot be written is exit `2`.
- XSS in an attribute is found by reading the tags. The `xss.regex` settings are
  gone.
- The crawler submits a form once with the option a browser would send, not once
  per `<select>` option. The `crawler.option_capacity` setting is gone.
- The denylist matches the path and query, not the host name, so
  `reset.example.com` can be tested. It now also covers `remove` and `drop`,
  and in the path `purge`, `wipe`, `erase`, `truncate`, `cancel`, `revoke`,
  `terminate`, `shutdown`, `reboot`, `transfer` and `pay`, as whole words. One
  `--allow` no longer switches off the whole denylist inside Chrome.
- An OpenAPI spec cannot pick the host: operations on a host that is not the
  spec's own, `--base-url` or in `--scope` are skipped with exit `2`.
- A `--scope` that names a path blocks the HTTPS target in the browser and says
  so, instead of ending as an empty crawl.
- `-p` together with `--use-crawler` is refused. It never had an effect there.
- `--crawler-mode` defaults to `static` when Selenium is not installed.
- A URL with a `FUZZ` marker runs every selected check that supports it.
- FuzzBucket says so when it runs as root, where Chrome has no sandbox.
- XSS is only confirmed when Chrome ran the script (`xss-dom`). XSS read from the
  response alone is firm, so it is a warning in SARIF. The exit code is the same.
- One `--cookie` can hold several cookies (`--cookie "a=1; b=2"`).
- `requests` 2.33.0 or newer is required: older ones have known vulnerabilities.
- CI also runs a type check (mypy) and a dependency audit, with read-only
  permissions and actions pinned to a commit.
- The graded benchmarks were run again and the README tables updated: set 1 F1
  0.95, set 2 F1 0.90. No true positive was lost.
- `webdriver-manager` is no longer a dependency (it was not used), and the
  package has a description, licence and project links.
- All per-run mutable state (rate limiter, counters, throttle settings, request
  audit log, run problems/findings, and the merged config) now lives on a
  single per-run Engine that is activated for the scan and discarded after, in
  place of the module-level singletons in `throttle`, `runstate` and `utility`.
  A run starts clean and leaves nothing behind for the next run in the same
  process, and the request adapter is handed its limiter and counters rather
  than reaching for globals. (One run at a time per process still holds; two
  scans at once want two processes.)
- The two longest functions the review flagged, and both crawler `run()`s, are
  split into named helpers (`StaticCrawler`/`DynamicCrawler` link and form
  helpers, `BlindSQLiFuzzer._build_bool_batch`/`_run_timing`,
  `collapse_duplicates._finding_group`). Behaviour is unchanged; the suite
  covers them.
- `controller/orchestrate.py` is split up (`gates`, `plan`, `phase_runner`,
  `marker`), and a run no longer changes the arguments it was given.
- The three SQLi fuzzers share one base (`fuzzers/sqli_common.py`) instead of
  each having a copy. The payloads are the same.
- The README screenshot is a real 0.2.5 run against the bundled benchmark target.

### Fixed
- Scope: the `--proxy` check sent a request to the target before the scope was
  checked. `--mine` fetched the site root outside `--scope`. Percent-encoding
  (`/%6cogout`) got past the denylist.
- The denylist and `--safe` were not applied to every targeted check: header,
  cookie, JSON and active checks could still send the request.
- A wrong password was posted once per session, phase and check, which can lock
  the account. It is now sent once (the browser's login counts separately).
- A POST was sent again on `429`/`503`.
- Secrets: `-H` headers went to third-party HTTP hosts through the browser.
  Reports and `requests.jsonl` kept secrets in URLs, request and response
  bodies and custom headers. The debug log kept cookie values.
- False positives: text that only looks like an event handler, or a value next
  to one, was reported as XSS.
- Results: a SQL error the page always shows, and markup echoed in JSON or plain
  text, were reported as findings. The same file read through two directories or
  pages was merged into one finding. A merged finding could show a payload that
  did not earn its confidence. An out-of-band hit could be credited to another
  page with the same parameter name.
- Coverage: picking `traversal` with other checks tested one page per directory
  for all of them. `-p` dropped the other path values of an OpenAPI operation.
  Captured values with `&` or `#` were cut short in GET forms. The collaborator
  was polled once and a failed poll was ignored. Checks that cannot test a JSON
  body, and traversal entries that become the same request, were skipped without
  a word.
- A login answered with an error status could pass as a success.
- A SQL error found after a plain server error kept the first payload.
- OpenAPI: only the first `allOf` part was used, and an example on the parameter
  itself was ignored.
- Browser: session cookies were lost for a target with a port, and IPv6 targets
  could not be tunnelled.
- Browser: `-H` headers were not sent over HTTPS, and `--cookie` cookies were not
  sent in the dynamic crawl, so pages behind that login were not seen. Both now
  go to the target only. If the headers cannot be sent the run exits `2`.
- The replay `curl` command in a report read a file when the body started with
  `@`. It now sends the body as it is.
- Control characters from the target reached the terminal.
- The rate limiter did not speed up again on `403` and `404` answers.
- `--cookie` and `-r` cookies are now sent on every request. The session pool
  cleared them, so the SQLi, XSS, traversal and DOM XSS phases ran logged out.
  With `--auth` as well, a cookie the target sets replaces a supplied one of
  the same name instead of both being sent.
- A wrong password is no longer read as a login when the app answers it with a
  redirect. The redirect is followed (inside scope) and judged by where it
  lands: back at the login page, a 401, or a page still showing the login form
  is a failed login. The run then exits `2` instead of reporting a logged-out
  scan as clean, and a static crawl that cannot log in exits `2` too.
- `--auth` now logs in for the active checks (`cmdi`, `ssti`, `redirect`,
  `crlf`), OOB and OpenAPI path parameters. They ran logged out, so a bug
  behind a login was missed and a wrong password exited `0`. A login that fails
  now stops the run with exit `2` before any payload is sent, a dropped session
  is logged back in, and a page still refused after that exits `2`. A stale
  `-r` cookie no longer travels next to the fresh session cookie.
- SQLi baselines keep the captured value of every field except the one being
  fuzzed, for the content, double-check and timing baselines. They used to
  send `1` for all of them, so `?page=product&id=5` was compared with a
  different page and `id` was reported as confirmed SQLi.
- Crawled HTML forms now retain submitted control values, including hidden
  fields, selected options, checked checkboxes/radio buttons, textareas and
  submit controls. The static and Selenium crawlers preserve these values,
  and the combined crawler merges them without discarding values already
  captured. Active form probes and SQLi probes therefore change the selected
  field while retaining the surrounding request context. Unchecked
  checkboxes/radio buttons and disabled controls are still fuzzed as
  injection points (the server may read them even if a browser omits them)
  and are sent with their own value instead of `1` when not the target.
- Multi-value fields (multi-selects, repeated checkboxes) are sent as repeated
  keys in hand-built GET URLs (reactivity and XSS probes, endpoint URLs,
  reported SQLi evidence) instead of the `str()` of a Python list.
- Boolean-blind SQLi now tests each eligible parameter independently and
  attributes a confirmed finding to that parameter. Previously, multiple
  parameters could be changed in the same true/false pair, making attribution
  ambiguous.
- Redirects are scope-checked for every request, not just the static
  crawler. All sessions now follow a redirect hop only if it stays on the host
  and port that sent it (plain HTTP to HTTPS on the default ports is fine, never
  the reverse) and passes `--scope`, `--exclude` and the built-in denylist;
  otherwise the 3xx itself is returned. This covers baselines, reactivity and
  XSS probes, stored XSS submit and revisit, form revisits, `--mine` fetches,
  login and the active checks.
  The browser is held to the same rule: the filtering proxy answers a
  redirect that breaks it with its 403 block page, so Chrome never follows
  it itself.
- `Retry-After` parsing now supports both delta-seconds and HTTP-date values.
- OpenAPI server variables are expanded using their declared defaults, and
  operation-level/path-level servers take precedence over the root server.
- Every targeted check logs in with `--auth`: JSON bodies, `--inject-header`,
  `--inject-cookie` and `FUZZ` runs took their baseline logged out, so any
  member page read as confirmed SQLi. A page that is still refused after a
  good login exits `2`.
- The login picks the form that has the password field (not a search box or a
  register form), only posts credentials to the target's own host and never
  from HTTPS to HTTP. The browser login is judged by the page it lands on, so
  a wrong password that redirects to `/login?error=1` is a failed login.
- The browser login (dynamic crawl, DOM XSS) finds the form fields and the
  submit button itself, like the HTTP login does. It only worked on apps whose
  button is named `Login`.
- The set 2 benchmark target answers a tier 4 request once. It sent a second
  response after each one, which corrupted reused connections.
- `-H`, `--cookie` and login credentials are no longer sent to the `--oob-poll`
  collaborator or to a spec hosted somewhere else than `--base-url`.
- A `user:pass@` in the target URL no longer ends up in the console, the audit
  log and every report. It is sent as an `Authorization` header instead.
- Runs that tested nothing, or less than asked, no longer exit `0`: no request
  sent, no `http(s)://` in the target, a misspelled `--checks`, `--tamper`,
  `--oob-classes` or `-p` name, a malformed `-H`, `--cookie` or JSON `--data`,
  a target on the denylist or outside `--scope`, a check that crashed, most
  requests failed, requests still refused with `429` or `503` after the
  retries, and a dynamic crawl without
  Selenium.
- Content-based SQLi needs a control. A changed page is only confirmed when a
  true and a false condition give different answers, so not-found pages, block
  pages and pages that change on their own are no longer reported as confirmed.
- A boolean-blind hit is asked again, in the other order, and is tentative when
  it does not repeat. Its keywords are matched as whole words ("not found" is
  not "found").
- Stored XSS is also looked for on the page a submit redirects to, and the
  `xss` check reports a payload that turns out to be stored instead of dropping
  it. DOM XSS tests the `#fragment` again, in the same page load as the query.
- A page that never finishes loading no longer holds the browser for 5 minutes
  per payload. Page loads give up after `http.timeout_page_seconds` (15).
- Open redirects in a page body count only when the redirect itself points at
  the payload. Path traversal error texts ("permission denied") are tentative.
- Findings keep the URL they were found on. Same-named files in different
  folders used to be merged under a shortened URL.
- Crawled query strings keep their values (`?id=5&lang=en`), blank parameters
  (`?q=`) are tested, and POST forms keep the query string of their action. The
  same form is submitted once per crawl, and failed pages count towards
  `--max-pages`.
- A POST is only resent after a network error when it never reached the server.
  A `Retry-After` above `rate.penalty_cap_seconds` is not waited out any more:
  the request is given up and the run exits `2`.
- OpenAPI: relative `servers` resolve against the spec's URL, and header and
  cookie parameters go with every check of their operation.
- `--log-json` writes valid JSON, and the default log file is `fuzzbucket.log`.
- Payloads can no longer break the layout of `report.md` or put HTML in it.
- The README's install line for the `browser` extra works with current pip.

### Validation notes
- The Selenium browser extra is optional. Its normal test module is skipped
  when Selenium is not installed; the form-value extraction path is also
  covered with a Selenium-compatible test double.
- HTTPS browser traffic is CONNECT-tunnelled. The proxy can enforce host scope
  but cannot inspect encrypted URL paths, so custom path-based `--scope` and
  `--exclude` rules are not guaranteed for browser-originated HTTPS requests.
  Use static crawling or targeted requests when strict path-level enforcement
  is required.

## [0.2.4] - 2026-12-15

### CI
- The lint job now checks that `src/fuzzbucket/__init__.py` has a
  `__version__` line before anything else. It is the single version source the
  dynamic build reads, so a blank or missing file used to fail the build with
  an opaque setuptools traceback; now it fails fast with a plain message, on
  every push (not just on a tag).

### Fixed
- Restored the 0.2.3 fixes that the 0.2.4 scope-fix commit accidentally
  reverted (it was a copy of an older tree over the repo): `auto_submits`
  reading the real submit control, the cached SQLi double-check baseline, the
  boolean-blind size floor, context-aware XSS on JSON/header/cookie
  transports, the `looks_logged_out` path boundary, and live SQLi detection
  config. The tests caught the regression in CI.

### Security / scope
- `--scope` is now absolute: `--allow` can no longer pull in a URL outside the
  `--scope` allowlist. `Scope.allows_url()` checked the `--allow` override
  before the `--scope` allowlist, so an `--allow` pattern that matched an
  out-of-scope URL (for example a URL outside `/api/` while `--scope /api/`
  was set) would permit it. `--allow`'s documented job is only to re-permit
  URLs the denylist blocks, never to widen scope. The check order is now
  scope, then allow, then the denylists, and `fuzz_allows_form()` had the same
  ordering flaw (it checked `--allow` before the URL/scope gate) and is fixed
  the same way. New tests cover the `--scope`/`--allow` interaction for URLs,
  endpoints and forms, including that `--allow` still re-permits a denylisted
  URL or field name when it is in scope.

## [0.2.3] - 2026-12-15

The code-quality work from an external review (release hygiene, one naming
convention, the controller split, and tests on the least-tested engine
paths), two new transports (OpenAPI/Swagger import and SARIF output), active
checks on crawled POST forms, and further detection and safety fixes.

### New: OpenAPI / Swagger import
- `--openapi SPEC` reads an OpenAPI 3 or Swagger 2 spec (JSON or YAML, a file
  or a URL) and fuzzes every operation, so an API with no HTML to crawl can be
  tested from its spec. Each operation becomes a target: query, header and
  cookie parameters, path parameters (the `{id}` in `/users/{id}`), and a JSON
  body built from the schema (nested objects, arrays, `$ref`, `allOf`/`oneOf`,
  examples, defaults, enums and formats). Query params and JSON leaves go
  through the existing fuzzers; path parameters are tested with the active
  checks, OOB and a SQLi/XSS pass.
- Only `GET` and `HEAD` are imported by default, since APIs have destructive
  operations; `--openapi-methods GET,POST,PUT,PATCH,DELETE` opts the rest in.
- `--base-url` sets the target when the spec has no `servers` block (or to
  point a spec at a staging host).

### New: SARIF output
- The report folder now also holds `findings.sarif` (SARIF 2.1.0), so results
  load into GitHub code scanning, DefectDojo and the VS Code SARIF viewer. One
  rule per finding type carries its CWE; confidence maps to level (confirmed =
  error, firm = warning, tentative = note). Each result's location is the URL
  tested, since a web scanner has no source line, and carries the replay curl.
  An incomplete or interrupted run is marked `executionSuccessful: false`.

### Active checks on crawled POST forms
- In crawler mode the active checks (cmdi/SSTI/open redirect/CRLF) and OOB now
  run over the body fields of in-scope POST forms, not only GET query
  parameters. The same gate applies, so `--safe`, the password/delete/logout
  denylist and `--scope` still keep them off state-changing forms.

### Release hygiene
- One version source: `pyproject.toml` reads the version from
  `fuzzbucket.__version__`, so the package, `fuzzbucket --version` and the
  installed metadata can no longer drift apart. A tag push now fails CI unless
  the tag matches `__version__` and the CHANGELOG has a section for it.
- CI runs the tests on Python 3.10, 3.11, 3.12 and 3.13 (it ran 3.11 only, while
  the README claimed all four), with the `browser` extra installed so the
  crawler tests run too.
- CI lints with ruff (pinned, rules in `pyproject.toml`) and enforces a
  coverage floor (80%, see Tests).
- `run()` is reentrant: the config is reset to defaults at the start of every
  run. CLI overrides (`--timeout`, `--proxy`, `--insecure`, `--user-agent`,
  `--fuzz-all-fields`...) used to stay in the cached config for the life of the
  process, so a second run inherited the first run's flags.
- The dynamic crawler returned from inside its `finally` block, which swallowed
  any exception, Ctrl-C included. A crawl error now keeps the pages crawled so
  far, says why it stopped and marks the run incomplete (exit `2`); Ctrl-C
  reaches the interrupt handler (exit `130`).
- Removed dead code (unused `run_oob` and `banner` parameters, an unused
  import, a self-assignment) and cleared every ruff finding; 266 were
  auto-fixed (import order, type-hint syntax, unused imports), the rest by hand.
- `SECURITY.md` has a real contact address.

### Code structure
- One naming convention: every function, method, argument and variable is
  snake_case (the code was half camelCase, with the adapter layer bridging the
  two). Internal dict keys followed (`form_fields`, `submit_fields`). ruff now
  enforces pep8-naming.
- `core/controller.py` (1,366 lines) is now the `core/controller/` package:
  `orchestrate` (run), `options` (CLI options folded into the run), `targeted`
  (JSON, header/cookie injection), `active` (active checks and OOB) and
  `discovery` (`--mine`). `from fuzzbucket.core import controller` and
  `controller.run()` work as before.
- The HTTP login block copied into ten fuzzer constructors is one
  `AbstractFuzzer.use_login()`.
- Removed the unused pre-`--out` output functions (`fuzzer_print`,
  `crawler_json`, `fuzzer_json`) and their port and adapter methods.

### Fixed
- HTTP login could report success after a failed login: it decided it was
  still on the login page only by looking for the username field's name, so
  a wrong `--login-field` (or a misread form) made a rejected login look like
  a success and the scan ran logged out. It now also treats any password
  input on the page as "still logged out".
- `auto_submits` now reads the form's real submit control from the parsed
  HTML instead of scanning the whole page for words like "search", "login" or
  "save". The old scan appended junk fields (`Search=Search`, `Login=Login`,
  ...) to almost every GET and POST because those words appear somewhere on
  most pages, inflating request volume and confusing apps that validate
  unexpected fields. It also mutated the caller's parameter dict in place; it
  now returns a copy and leaves the input untouched.
- The error/content SQLi fuzzer fetched a fresh "double-check" baseline for
  every response in the threaded batch (two requests per GET), roughly
  doubling (tripling on GET) that phase's request volume. The baseline is now
  cached per `(url, method, fields)` for the batch, so it is fetched once per
  target. Quieter and faster on a real target.
- Boolean-blind SQLi no longer confirms on a 1-byte size difference. On top of
  the success/failure keyword divergence it now requires either a status
  change or a size delta past both an absolute floor and a fraction of the
  page (`sqli.boolean_min_size_delta`, `boolean_min_size_ratio`), so a noisy
  page that merely drifts a few bytes between requests is not reported.
- Reflected-XSS coverage is consistent across transports. The JSON-leaf,
  header and cookie paths now run the same context-aware step the query/form
  path already did: a probe is reflected, its context is detected, and tailored
  break-out payloads (attribute, script string, href, ...) are tried, so a
  value reflected into one of those contexts via a JSON leaf, header or cookie
  is confirmed rather than only tried with the raw wordlist.
- `looks_logged_out` matches the login path on a path boundary, not a bare
  substring, so with the default `/login` a URL or `Location` such as
  `/loginhistory` or `/user/login-audit` no longer reads as logged-out and
  triggers a spurious mid-run re-login. `/login`, `/login/...` and
  `/login.php` still match.
- SQLi detection config (error signatures, timing thresholds, boolean keyword
  lists) is read through `get_cfg()` at call time instead of being snapshotted
  into module constants at import, so an override would apply instead of being
  silently ignored.

### Tests
- Coverage 68% -> 82%; CI floor raised to 80%.
- New tests for the OpenAPI import (schema-to-value, parameter locations,
  `$ref`, method filter, server resolution, YAML, and an end-to-end API run
  that finds query XSS, path-parameter SQLi and, with `--openapi-methods`, a
  JSON-leaf SQLi), the SARIF output, and crawler-mode active checks on POST
  form bodies (with the `--safe` counter-check).
- Blind SQLi (5% -> 85%) and stored XSS (9% -> 74%) run end to end against a
  fixture app backed by a real in-memory SQLite database: boolean blind with
  SQL errors hidden (GET and POST), timing blind on a page that never changes,
  stored XSS on a post/redirect/get guestbook, and a parameterised or escaped
  twin of each that must stay clean.
- The browser filtering proxy (15% -> 89%): forwarding, hop-by-hop header
  stripping, scope and denylist blocks that never reach the upstream, the
  audit log, 400/502 paths, and CONNECT tunnels direct and through `--proxy`.
- `start_browser` (15% -> 92%) and the dynamic crawler (14% -> 81%) with a
  fake WebDriver: Chrome always routed through the proxy, the in-Chrome
  denylist, start failures reported (exit 2), links, GET/POST forms, inputs
  outside a form, domain, scope and page-cap limits.
- HTTP login (36% -> 75%): field auto-detection with a CSRF token, redirect
  and 200-style success, wrong password, session pools, and an `--auth` run
  that only finds the XSS once logged in.

## [0.2.2] - 2026-12-15

Engagement-readiness pass: every item from the QA review of 0.2.1 is fixed and
re-tested against a local lab (127.0.0.1 only).

### Safety
- Error responses (4xx/5xx) are now analysed. They were dropped before
  analysis, so error-based SQLi answered with HTTP 500 (form, GET, JSON body
  and header injection points) was never reported, and a 401 never reached the
  session-drop check.
- The static crawler no longer submits POST forms that contain a password
  field, match the field-name denylist, or are blocked by `--safe`, and applies
  scope and the denylist to `<img>`/`<script>` URLs and to the page a form
  POST lands on.
- An invalid `--scope`, `--exclude` or `--allow` regex stops the run before any
  request (exit 2). It used to be dropped, which switched scope off.
- `--scope` now confines everything: path traversal no longer walks up to the
  site root, the 404 baseline is probed next to the URL under test, and in
  targeted mode an out-of-scope or denylisted target gets no request from any
  check (active checks, OOB, header/cookie and JSON injection included).
  Scope patterns match `scheme://host/path`, not the query string.
- The browser (dynamic crawl, DOM XSS) is forced through a local filtering
  proxy: scope and denylist (blocked requests get a 403 and are audited), the
  shared rate limit, the audit log and `--proxy` now apply to browser traffic.
  Chrome also blocks denylisted URL patterns itself, covering HTTPS paths.
- Selenium no longer phones out during a scan: usage stats are turned off and
  a `chromedriver` on `PATH` is used directly, so no online version lookup.
- Scope and the denylist judge the path that will actually be requested
  (`/about/../../etc/passwd` is `/etc/passwd`), since the HTTP library resolves
  `..` before sending.
- `--mine` no longer turns form actions into GET endpoints (it fuzzed a
  password-change action over GET with its password fields), and endpoints now
  get the same field-name denylist as forms.
- Session drops: the logged-out response is never analysed (it was reported as
  a confirmed SQLi), the request is resent after re-login, each session is
  re-logged in on its own, a failed re-login (or no authenticated session at
  all) stops the run with exit 2, and the default login path is used to spot a
  redirect to login when `-k` is not given.

### Correctness
- SQLi false positives from ordinary input handling: a 5xx with no SQL error
  text, or a status change (e.g. 200 -> 302) with no content difference, is no
  longer reported on its own. The parameter is re-sent a plain, letters-only
  control value first; if that gets the same reaction (an `int()` crash, a
  redirect for an invalid id) the finding drops to tentative. If only the SQL
  payloads trigger it, or a numeric context evaluates `n+1-1` like `n`, it is
  kept as firm. A status change used to be reported as confirmed. Applies to URL
  params, forms, JSON leaves, headers and cookies (new `fuzzers/sqli_verify.py`).
- DOM XSS false positives in crawl mode: every DOM test shared one canary, and
  `localStorage`/`sessionStorage` outlive a page load, so after one real hit
  every later page on the same origin read the stored canary and was reported
  as confirmed `xss_dom` (`dom_storage`), safely escaped pages included. Each
  test now mints its own canary, and a storage hit only counts when the
  payload's own key (`x` / `y`) holds exactly that canary. The old page-source
  guard is gone: Chrome serialises escaped text with its quotes restored, so a
  safe reflection still matched the event-handler rule.
- `-p` is honoured by XSS and traversal param fuzzing and by the reactivity
  and reflection probes (other params keep their captured value), and each
  param is fuzzed on its own.
- The rate cap holds at send time: authenticated session pools no longer block
  waiting for a connection after the limiter gave a slot, which let requests
  bunch up.
- No more confirmed SQLi false positives on post-redirect-get forms: baselines
  use the same redirect policy as the fuzz requests, and submit buttons are
  never fuzzed.
- Cookie injection payloads no longer contain `;` (which ended the cookie
  value); a cookie-safe and a percent-encoded variant are sent.
- `--mine` attaches mined params only where they were found (the page or the
  endpoints a script references), capped by `--mine-cap` (default 10). It used
  to attach 30 params to every endpoint, multiplying traffic about tenfold.
- `--tamper` now also applies to context-aware payloads, and encoding tampers
  apply to the XSS canary too, so nothing goes out raw.
- `__TIME__` in wordlists is filled in for every check, not only blind SQLi.
- Only GET/POST are accepted for form/query targets (other methods only with a
  JSON body), instead of silently sending GET.

### Errors and exit codes
- Exit 2 whenever the scan did not run as asked: no response from the target
  (refused, DNS failure, timeouts), a bad `-r` file (empty, missing, no blank
  line before the body, unknown method), a missing wordlist (named in the
  message), a dead `--proxy` (preflight now aborts), Chrome failing to start, a
  crashed phase, an out-of-scope target or a lost session. The reason is
  printed and recorded in the report.
- Ctrl-C exits 130 and still writes the findings so far, marked as partial.
- `--timeout` now applies to crawling and baselines too. Read timeouts are
  counted in the run summary and written to `requests.jsonl`.

### Output
- Every finding carries its parameter (XSS, stored XSS, DOM XSS, blind SQLi,
  traversal), and duplicates are merged per class, page, method and parameter.
- Stored-XSS evidence replays the submit and then the page; blind SQLi
  findings now carry evidence.
- `requests.jsonl` has millisecond timestamps and logs failed, timed-out and
  blocked requests, plus all browser traffic.
- Reports redact credential headers (`Authorization`, `Cookie`, ...) unless
  `--no-redact` is given.
- The default User-Agent is `FuzzBucket/<version> (authorised security
  testing)` on every request, active checks, OOB and the browser included.
- Notices at the start when a run will change target state (stored-XSS
  testing, crawler form submission).

### Detection and coverage
- The active checks (command injection, SSTI, open redirect, CRLF) and
  out-of-band detection now run on JSON request-body leaves, not only query
  and form fields. A single injection-point builder feeds all of them, so a
  JSON API endpoint gets the same coverage as a query endpoint.
- Path-segment traversal: the path fuzzer now also grafts the payload in
  place of the final filename segment (`/files/report.pdf` ->
  `/files/<payload>`), where a traversal parameter usually sits, not only by
  appending to the whole path.
- Path traversal is no longer blocked by its own payloads: scope and the
  denylist now gate the directory being fuzzed, judged once, instead of each
  payload URL. Before, a `/etc/passwd` payload was dropped because the default
  denylist matches `passwd` and `..` canonicalises the URL out of the start
  path, so nothing was sent. An explicit `--scope`/`--exclude` still confines
  which endpoints are probed.
- Path-traversal detection recognises Windows `win.ini`/`boot.ini` reads: the
  indicator match no longer uses a `\b...\b` boundary that could never match a
  bracketed marker like `[extensions]`, and `[fonts]`, `[mci extensions]` and
  the win.ini header line were added as indicators.
- CRLF detection adds a raw `U+560A`/`U+560D` (overlong-UTF-8 fold) injection.
  The pre-percent-encoded payloads were being percent-encoded again when sent
  as a query/JSON value, so they arrived double-encoded and never decoded.

### Benchmarks
- Replaced the flat `benchmarks/selfbench/` (8 vulnerabilities, 4 traps) with
  two graded benchmarks, `benchmarks/gradedbench/` (52 vulnerabilities, 28
  traps) and `benchmarks/gradedbench2/` (50 vulnerabilities, 16 traps), each
  across four difficulty tiers: plain lab, real-app responses, filtered input,
  and alternative transports (JSON, form body, headers, cookies, path
  segments, auth-gated, `--mine`-only, double-encoded).
- Recorded runs of the current engine with sqlmap, dalfox and ffuf baselines
  on both sets: FuzzBucket F1 0.99 on set 1 and 0.92 on set 2. The README
  Benchmarks section reports both sets by class and by tier, the baseline
  comparison as scored and on like-for-like endpoints, and where detection
  still tails off.
- Fixed the baseline rows in the scorers' `results.md` (Tool and Class were
  merged into one cell).

## [0.2.1] - 2026-12-13

### Crawler-mode active checks and OOB
- The active checks (`cmdi`, `ssti`, `redirect`, `crlf`) and out-of-band
  detection (`--oob-host`) now run over every in-scope discovered endpoint during
  a crawl, not just in targeted mode. A full `--use-crawler` run exercises them
  across the whole surface, with the safety denylist and scope still applied.

### Context-aware XSS for forms and stored
- Context-aware payload selection now covers reflected **form** XSS and **stored**
  XSS as well as query parameters. Each form is probed to see where its value is
  reflected (for stored XSS, after a submit-and-revisit), and break-out payloads
  tailored to that context are tried first.

### Reproducible self-benchmark
- New `benchmarks/selfbench/`: a bundled deliberately-vulnerable target with a
  documented ground truth (8 vulns across 6 classes + 4 non-vulnerable traps) and
  a scoring harness, so anyone can measure the current engine's precision/recall/F1
  locally and compare against sqlmap, dalfox and ffuf. The recorded run has
  FuzzBucket confirming all 8 with no false positives; the README benchmark
  section now leads with these current numbers.

## [0.2.0] - 2026-12-13

A general-purpose release for real, authorised targets: targeting, confirmation,
mutation, new vulnerability classes, out-of-band detection and discovery.

### Banner and README
- The startup banner is now the full FuzzBucket logo rendered in braille (the
  goblin, laptop and bug bucket above the bracketed "FuzzBucket" wordmark, green
  and amber), converted dot-for-dot from the project artwork so the terminal
  matches the logo. It prints above `fuzzbucket --help` too. Generated
  `runtime/art.py`; the old figlet wordmark (`runtime/_banner_art.py`) is gone.
  Falls back to a compact wordmark on terminals under 94 columns, and still
  auto-disables when output is not a terminal or `--no-banner` is set.
- README rewritten: a single sample-run screenshot at the top
  (`docs/images/run.png`, showing the banner and findings), clearer install
  (pipx) and usage, an accurate check table, and removal of stale references
  (the old `fuzz` alias and the dropped LLM wordlist filter).

### Discovery and context-aware XSS (9)
- `--mine` (with `--use-crawler`): mines extra parameters and endpoints from page
  HTML and linked same-origin JavaScript (query keys, input names, `searchParams`
  / `getParameter` / `FormData` calls, `fetch`/`axios`/XHR URLs, path literals),
  attaches discovered params to the crawled endpoints so the fuzzers test them
  (Arjun-style), and adds newly found endpoints. New `core/mining.py`.
- Static DOM-XSS leads: `--mine` also flags source->sink flows in JS (e.g.
  `location.hash` -> `innerHTML`, `location.search` -> `eval`) as tentative
  `dom_taint` findings with the snippet, complementing live `--checks xss-dom`.
- Context-aware reflected-XSS payloads: after the reflexivity probe, FuzzBucket
  works out where the input landed (HTML text, single/double-quoted attribute,
  unquoted attribute, `<script>` string or block, HTML comment, `javascript:`
  URL) and tries break-out payloads tailored to that context first, with the
  detection token already in an executable position. New `fuzzers/xss_context.py`,
  wired into the query-param XSS fuzzer.

### Out-of-band detection (8)
- `--oob-host HOST` fires DNS/HTTP callback payloads (command injection, SSRF,
  OOB SQLi) at each targeted injection point, minting a unique `<token>.HOST`
  per point so a hit pinpoints the exact parameter and payload.
- `--oob-poll URL` points at a collaborator that returns the tokens it has seen
  (interactsh/Burp-Collaborator style); matching hits are reported as confirmed.
  Without it, the token->injection-point map is written to `oob_correlation.jsonl`
  in the report folder for manual correlation. `--oob-classes` narrows the
  payload set. New `fuzzers/oob.py`.

### New active checks: cmdi, SSTI, open redirect, CRLF (7)
- Four new checks that confirm rather than guess, wired into targeted mode on
  every query and body parameter (`--checks cmdi,ssti,redirect,crlf`, included
  in `all`):
  - Command injection: proves execution with an arithmetic echo marker
    (`;echo <marker>$((a*b))<marker>`) and only fires when the computed product
    comes back between the markers, so a plain reflection is never flagged.
    Optional blind timing (off by default) confirmed by linear scaling.
  - SSTI: an arithmetic marker across Jinja2/Twig, Mako/Freemarker, ERB, Smarty
    and Razor syntaxes; fires only when the template actually evaluates it, and
    names the likely engine.
  - Open redirect: injects a unique off-site sentinel and confirms a 3xx
    `Location` to it (confirmed) or a meta/JS redirect (firm), never a same-site
    redirect.
  - CRLF/header injection: confirms a real header split by looking for its
    injected marker header in the response.
- New `core/confirm.py` holds the reusable timing-scaling and boolean-difference
  maths (SLEEP(N) vs SLEEP(2N)); `fuzzers/active_checks.py` holds the detectors,
  built around an injection-point abstraction so they are injection-surface
  agnostic. Findings carry full request/response/curl evidence and a confidence.

### Payload mutation engine (6)
- New `mutators/` package: a set of composable tamper transforms (URL / double-URL
  / HTML-entity / byte encoding, random and fixed case, SQL inline and versioned
  comments, space-to-comment/plus/newline/tab, `=`-to-`LIKE`, NUL append,
  apostrophe mask) in the spirit of sqlmap's `--tamper` scripts.
- `--tamper name1,name2` runs every payload through the named chain, in order,
  replacing it. `--mutate` instead expands each seed into encoded/recased
  variants (urlencode, randomcase, space2comment, htmlencode) to widen coverage.
  Both can combine; `--mutate-cap N` caps the resulting list (default 5000).
- `--list-tampers` prints the available transforms. Mutation is applied centrally
  in `loadWordlist`, so every check (SQLi, XSS, traversal, JSON/header/cookie
  injection) picks it up, and it resets per run so it never leaks through the
  cached config.

### Startup logo
- The startup banner now shows the FuzzBucket logo: the goblin-and-bucket mascot
  braille-converted from the project artwork (green goblin, amber bucket, the
  same method ProbeGoblin uses) above the two-colour "FuzzBucket" wordmark and an
  "AUTOMATED WEB SCANNER / FUZZER" tagline. Generated `runtime/art.py` and
  `runtime/_banner_art.py`. Falls back to a compact wordmark on narrow terminals,
  and still auto-disables when output is not a terminal or `--no-banner` is set.

### Session-drop detection (5c)
- During an authenticated run FuzzBucket now detects a dropped session (a 401, a
  redirect to the login path, or a login form reappearing) and re-logs in, with
  a cooldown so threads do not stampede. If it cannot restore the session it
  stops loudly and exits `2`, so a dead session is never mistaken for a clean
  scan. New `runtime/session_guard.py`.

### Header and cookie injection (5b-ii)
- `--inject-header NAME` and `--inject-cookie NAME` (repeatable) add a request
  header or cookie as an injection point. The rest of the request (query, body,
  other headers/cookies) is sent intact; only the chosen header/cookie carries
  the payload. Findings are attributed as `header:NAME` / `cookie:NAME`.
- Covers SQLi and reflected XSS per `--checks`, and is additive to the main
  target. Shared detection logic with the JSON fuzzer (`fuzzers/_inject_common.py`).

### JSON body injection (5b)
- API targets with a JSON body are now fuzzed instead of skipped. A raw request
  with `Content-Type: application/json` (or `--data '{...}'`) is parsed, every
  scalar leaf (including nested objects and array items, e.g. `user.name`,
  `items.0.id`) becomes an injection point, and each is fuzzed with the rest of
  the body intact. Findings are attributed to the JSON path.
- Covers SQLi (error/content) and reflected XSS via `--checks sqli` / `xss`, and
  any HTTP method (PUT/PATCH included). `-p` restricts which leaves are fuzzed.
- New `fuzzers/json_inject.py`. Header and cookie injection points follow in 5b-ii.

### Request fidelity in targeted mode (5a)
- `-r`/`--data`/URL targeting now keeps every captured parameter and sends it
  with its original value; only the injection point is swapped. `-p` restricts
  which params are fuzzed but no longer drops the others, so requests that need
  a valid id, token or session field still succeed (sqlmap behaviour). Fixes the
  false negatives from previously blanking fields to `1`/`test`.
- `-p` now targets a named field directly even if it looks like a token, without
  flipping the global skip list (removed a config mutation that leaked between
  runs).
- Still to come in phase 5: JSON body / header / cookie injection points (5b)
  and session-drop detection with re-login (5c).

### Output and reporting (4c)
- `--out DIR` writes a timestamped per-target folder (`{host}_{timestamp}/`)
  containing `findings.json`, a Markdown summary, a coloured offline HTML report,
  and `requests.jsonl`, a JSON-lines audit log of every request (time, method,
  URL, status). Replaces the old `-o`/`-O` that overwrote fixed filenames.
- Console is quieter by default: the per-thread lines and the full crawl dump
  are behind `-v/--verbose`, and a run ends with a findings table.
- Findings carry a confidence tier (confirmed, firm, tentative). The console
  shows confirmed and firm by default; `--report-all` also shows tentative
  leads, and the JSON/report always include them.
- Each finding stores full evidence: the complete request, the response, and a
  replayable `curl` command (what EvidenceGoblin consumes).
- Exit codes: `0` clean, `1` findings, `2` error.

### Heuristics and latent bugs (4b)
- Fewer false positives on real apps:
  - Dropped the bare `error: ` SQL signature (matched far too much).
  - A client error (4xx, e.g. a WAF 403) is never treated as SQLi now; only a
    real SQL error or a differing 5xx counts.
  - The content size-change rule is baseline-relative (an absolute floor plus a
    fraction of the baseline), so a large dynamic page drifting a little no
    longer reads as SQLi.
  - Path-traversal indicators are compared to the baseline page, so a site that
    always shows a stack trace or source is not flagged on every payload.
- Fixed latent bugs: `probeReflexivity` argument order is now consistent across
  the port, adapter and caller (was a double-swap that only happened to work);
  `sql_inj.run` no longer overwrites its results each target iteration.
- Benchmarks: the figures still need re-running in a DVWA/bWAPP lab; they remain
  labelled "v0.1, before generalisation" until then.

### Cleanup, CLI redesign and safer defaults (4a)
- Checks are now selected with one flag: `--checks sqli,xss,traversal,...`
  (`--checks all` replaces `-A`). The eight per-class switches are gone.
- Flag changes: `-H` now means `--header` (like curl/ffuf); `--no-headless` is
  long-only; the non-standard multi-letter single-dash aliases (`-pw`, `-wp`,
  `-wx`, `-ws`, `-ll`, `-lf`) are removed; `--fuzz-params` is now the
  `traversal-params` check.
- The password is prompted for when omitted, so client credentials stay out of
  shell history and the process list.
- Wordlist flags are optional overrides now; checks default to the bundled
  starter lists, so a run needs no `--?wordlist` at all.
- Safer defaults: requests are capped at ~10/s per host by default
  (`--max-rps 0` to disable), and per-fuzzer concurrency is bounded
  (`concurrency.batch_workers`), so nested pools no longer reach ~100 in flight.
- Removed: the `fuzz` command alias (use `fuzzbucket`), the `--llm` filter and
  the sentence-transformers extra, and the empty `mutators/` and
  `config/config.py`.
- README rewritten for professional authorised-testing use; the benchmark table
  is labelled "v0.1, before generalisation" until it is re-run.
- Build artifacts (`build/`, `dist/`, `*.egg-info`) are git-ignored so a stale
  build tree can't leak removed modules back into an install.

### Safety defaults (follow-up to the review)
- Dangerous endpoints and forms are now excluded **by default**, not just under
  `--safe`: logout/sign-out, delete, reset, password, setup and similar are
  skipped for crawling and fuzzing, matched on URL and on form field names. This
  fixes a crawler run still submitting a change-password form dozens of times
  and still reaching logout when `--safe` was not passed.
- `--scope REGEX` (allowlist), `--exclude REGEX` (adds to the built-in denylist)
  and `--allow REGEX` (re-permit a blocked case) replace the earlier `--include`.
- `--safe` now means: never submit a crawler-found POST form unless `--allow`-ed.
- A selected check that has nothing in scope to test now says so, instead of
  reporting a clean result.

### Correctness and safety (from a real run + code review)
- SQLi now tested on URL query parameters, not just forms: `ParamSQLFuzzer` is
  registered and wired into the endpoint phase (and `--all`), with per-parameter
  attribution so a finding tells you which param is injectable.
- No more silent no-ops: using form/SQLi/DOM flags with a `FUZZ` marker in the
  URL now prints a clear message instead of doing nothing, and a crashed phase
  is reported to the console (not only at `--log` debug level).
- Scope control: `--include REGEX` / `--exclude REGEX` to keep the tool on
  target, applied to crawl, endpoints and forms.
- `--safe` skips state-changing forms (logout, delete, reset, password, setup,
  ...) so the tool no longer submits, for example, a change-password form over
  and over.
- Logout avoidance: the crawler never follows logout/sign-out links, so an
  authenticated run can't log itself out. If it does get bounced to a login
  page mid-crawl it re-logs in once and continues.
- Forms are now recorded against the final URL after a redirect, fixing a login
  form being mis-recorded under the redirect target (e.g. `/logout`).
- Shipped small starter wordlists (`sqli`, `xss`, `lfi`) so a fresh clone works
  out of the box: `--swordlist sqli --xwordlist xss --pwordlist lfi`.
- Added an integration test: FuzzBucket runs end to end against a bundled
  vulnerable fixture app (reflected XSS, URL-param SQLi, path traversal) and a
  safety test asserts `--safe` + logout avoidance never hit state-changing
  endpoints. Runs in CI, no network or browser needed.

### Rebrand + packaging
- Renamed to **FuzzBucket** (repo `fuzz-bucket`, import package `fuzzbucket`,
  commands `fuzzbucket` and `fuzz`). Startup banner shows the FuzzBucket
  wordmark (full ASCII-art logo to follow).
- Fixed the install crash: a plain `pip install .` (or pipx) now works, not just
  editable mode. Added `[build-system]`, package discovery and package-data so
  `config/defaults.yaml` ships with the wheel, and added the missing
  `__init__.py` to `config/`, `phases/` and the resource dirs.
- Dropped `orjson` from dependencies (it was never imported).

### Phase 3b - targeted mode (aim it like sqlmap)
- No-crawl targeting: point the tool at a single endpoint, a `--data` body, or a
  raw HTTP request file and it fuzzes exactly that, running the full phase
  pipeline (so proxy, throttle, dedup and the progress bar all apply).
- `-r/--request FILE` loads a captured request (Burp "Copy to file"), including
  its method, URL, headers and cookies; `--ssl` forces https when the saved
  request has no absolute URL.
- `-p/--param NAME` restricts fuzzing to named params/fields (across query and
  body); repeatable or comma-separated. Explicit `-p` targets are always fuzzed,
  even token-like names.
- `--data` and `-X/--method` for curl/sqlmap-style body targeting.
- The target URL is now optional when `-r/--request` is given.
- Internals: controller refactored so the crawler and targeted paths share one
  `run_phases`; new `core/targeting.py`.
- Flag change to match sqlmap muscle memory: `-r` now means `--request` (was a
  short for `--rate-limit`) and `-p` means `--param` (was a short for
  `--fuzz-params`). The long options `--rate-limit` and `--fuzz-params` are
  unchanged.

### Phase 3a - proxy support
- `--proxy URL` routes every request (crawl, baseline, probe, fuzz) through an
  intercepting proxy such as Burp or ZAP, sitting behind the shared throttle.
- `--insecure` disables TLS verification (for HTTPS through Burp) and silences
  the resulting warning.
- Proxy pre-flight on startup with a clear, actionable message if the proxy is
  unreachable, instead of a wall of per-request errors.
- Config: `http.proxy` and `http.verify_tls`.

### Phase 2 - terminal UI
- ASCII banner on startup, with version.
- Colour-coded output: findings coloured by class, status markers and the run
  summary highlighted. Honours `NO_COLOR` and auto-disables when output is not
  a terminal.
- Live per-phase progress bar (endpoint and form fuzzing) that advances as
  targets complete; per-thread log lines print cleanly above it.
- New flags: `--no-color`, `--no-progress`, `--no-banner`.
- New `runtime/console.py`; all of it degrades to the previous plain text when
  not attached to a TTY, so piped and file/JSON output is unchanged.

### Phase 1 - generalise the engine (de-overfit)
- Removed the DVWA/bWAPP tailoring so discovery and detection are general:
  - `skipped_fields` reduced to a small generic set (anti-CSRF tokens, captcha,
    upload size hints) instead of app-specific field names.
  - `junk_keywords` reduced to generic UI-framework prefixes so real inputs are
    no longer dropped during discovery.
  - Removed the DVWA-specific "user id exists/is missing in the database"
    false-positive guard from the SQLi content heuristic.
- Login forms are now auto-detected (username, password and submit fields) from
  the page instead of relying on hardcoded selectors; config selectors are a
  fallback only.
- New flags: `--fuzz-all-fields` (skip nothing) and `--login-field` /
  `--password-field` / `--submit-name` (override the detected login fields).
- Every skipped field or dropped identifier is now logged at debug level, so
  nothing is silently excluded.

### Throttle, resilience and packaging

- Shared per-host request throttle applied to every phase (crawl, baseline,
  probe and fuzz) through one `ThrottledHTTPAdapter` mounted on all sessions.
  - `--rate-limit` now paces fuzzing too, not just the crawler.
  - `--max-rps` caps requests per second per host (converted to a minimum
    interval; wins over `--rate-limit` when stricter).
  - The cap is enforced across all threads and sessions, so it is a true
    per-host rate rather than per worker.
- Resilience: automatic retries for dropped connections and connect timeouts,
  plus adaptive back off that honours `Retry-After` on `429`/`503` and decays
  again after clean responses (`--retries`, `--retry-backoff`, config `rate:`).
- End-of-run summary: total requests, elapsed time, effective req/s, retries,
  throttled responses and network errors.
- New CLI flags: `--max-rps`, `--max-workers`, `--retries`, `--retry-backoff`,
  `--timeout`, `--header` (repeatable), `--cookie` (repeatable), `--user-agent`
  and `--version`.
- New `rate:` section in `config/defaults.yaml`.
- `Ctrl-C` now stops the run cleanly and still prints the summary.
- Test suite for the throttle (pacing, 429 retry/back off, accurate network
  timing, custom headers/cookies) driven by a local HTTP server.

### Changed
- Selenium and sentence-transformers are now imported lazily and are optional
  extras (`.[browser]`, `.[llm]`). A core install only needs `requests`,
  `beautifulsoup4` and `PyYAML`, so params/forms/SQLi runs need neither Chrome
  nor PyTorch. Missing an extra produces a clear message and skips that step
  instead of failing the run.
- Blind SQLi timing now measures network time directly (excluding any rate
  limit wait), keeping timing detection accurate when throttling is enabled.
- `--rate-limit` defaults to the config value instead of always forcing `0.0`.

## [0.1.0]

- Initial public version: crawlers (static and dynamic) and fuzzers for path
  traversal, XSS (params, forms, stored, DOM) and SQL injection (error/content
  and blind boolean/timing), with session pooling, deduplicated findings and
  terminal/JSON reporting. Benchmarked against ZAP, SQLMap, Dalfox, XSSer and
  wfuzz on DVWA and bWAPP.
