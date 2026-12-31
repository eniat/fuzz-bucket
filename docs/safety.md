# Scope and safety

- [Scope and denylist](#scope-and-denylist)
- [What it sends to forms](#what-it-sends-to-forms)
- [Authorisation prompt](#authorisation-prompt)
- [Pace and limits](#pace-and-limits)
- [Logins and credentials](#logins-and-credentials)
- [Resume](#resume)

## Scope and denylist

- **Built-in denylist.** By default FuzzBucket never touches URLs or forms named logout/sign-out, delete, destroy, remove, drop, reset, password, setup, install, deactivate or unsubscribe, so it will not log itself out or submit a change-password form. In the URL path it also skips purge, wipe, erase, truncate, cancel, revoke, terminate, shutdown, reboot, transfer and pay. The host name is not matched.
- **`--scope REGEX`** is an allowlist: only touch URLs whose `scheme://host/path` matches (repeatable).
  - The query string is not considered, so `--scope /about` does not let in `/go?next=/about`.
  - A pattern for a path only counts on the target host. For any other host the pattern has to match the whole name, so `target\.tld` lets in neither `target.tld.evil.example` nor `api.target.tld` (use `.*\.target\.tld` for subdomains).
  - It applies to everything: the crawler, every check, OOB and header/cookie injection, and the browser.
  - The one exception is what traversal payloads are for: the directory they start from must be in scope, but `../../etc/passwd` climbs out of a `--scope` path on that same host.
- **`--exclude REGEX`** is an extra denylist on top of the built-in one (repeatable).
- **`--allow REGEX`** re-permits something the denylist blocks (e.g. a delete endpoint you are authorised to test). It cannot widen `--scope`, so a URL outside the allowlist stays out even if `--allow` matches it.
  - It is matched against the path, so `--allow shop` does not lift the denylist for all of `shop.example.com`. A whole address (`https://target\.tld/account/delete`) works too.
  - A match in the query only counts when the query is what is blocked: `--allow action=delete` lets in `/index.php?action=delete`, and `--allow /reset-demo` does not let in `/delete?next=/reset-demo`.
- **An invalid regex** in any of these stops the run before any request is sent (exit `2`).
- **Redirects** are held to the same rules. A request follows one only while it stays on the same host and port (plain `http` to `https` on the default ports is fine, never the reverse) and inside `--scope`/`--exclude`/the denylist, otherwise it stops at the 3xx.
- **HTTPS stays HTTPS.** On an `https` target, the crawlers and `--mine` open a link to the same host over plain `http` as `https`, and the browser is kept off `http` on that host, so the `-H` headers and cookies are not sent in the clear. A page that redirects to `http` is left out, and the run says so and exits `2`.

The browser gets the same rules through a local proxy, with some limits over HTTPS. See [The browser](browser.md).

## What it sends to forms

- **SQL payloads can change data.** A payload such as `' OR 1=1` makes a condition true for every row. In a search that lists more rows, but behind a form that updates or deletes it can hit the whole table, whatever the form is called. Test such forms on a copy, name the fields with `-p`, or use `--safe` to leave crawled POST forms out.
- **Stored XSS leaves payloads behind.** `--checks all` includes `xss-stored`, which writes to the target's stored content. A notice says so at the start; leave it out for a read-only scan.
- **The crawler submits same-site POST forms** to find pages behind them, but never a form with a password field or a denylisted name. The denylist also reads what the form would send (hidden values, chosen options) and what its buttons say, and only one harmless button is sent, as a browser would.
- **The active checks** (`cmdi`, `ssti`, `redirect`, `crlf`) and OOB run over crawled POST form bodies as well as GET query parameters, under the same gate.
- **`--safe`** stops crawler POSTs entirely, active checks included, and any targeted request that is not `GET`, `HEAD` or `OPTIONS`; `--allow` re-permits one.
- **Anti-CSRF tokens.** A form carrying a `csrf`/`xsrf`/`_token`/`nonce` field is refetched before each submit, from the page the crawler found it on, and the token replaced with the current one, so single-use tokens do not reject every payload after the first. `--no-csrf-refresh` turns it off.

## Authorisation prompt

- The first time a run targets a public host it asks you to confirm the host is in scope. With more than one (a login page or a spec elsewhere), it asks for each.
- Loopback, private and `.local`/`.test`/`.internal` lab hosts are taken as authorised and never prompt.
- With `-r`, the host in the file is the one confirmed and tested, even if you give another URL next to it.
- A public server that an OpenAPI spec names is confirmed the same way once the spec is read.
- Pass `-y`/`--yes` to confirm up front (CI, scripted engagements); with no terminal and no `--yes` the run refuses rather than hang.

## Pace and limits

- **Dry run.** `--dry-run` prints the plan (mode, injection points, checks, scope, budget) and sends nothing:

```bash
fuzzbucket "https://target.tld/item?id=1" --data "q=a" --checks sqli,xss --dry-run
```

- **Rate.** Pace it against fragile targets with `--max-rps` or `--rate-limit`; the throttle is shared across every thread and session, so the cap is a true per-host rate.
- **Hard ceilings.** `--max-requests N` and `--max-time 15m` (seconds, or `s`/`m`/`h`) stop the scan once hit: no further request leaves, a page that is still loading is dropped, and the run exits `2`. The limit covers the crawler, every fuzzer and the browser, because it is enforced at the one point every request passes through. Retries count too, and an HTTPS tunnel from the browser counts as one request.

```bash
fuzzbucket https://target.tld --use-crawler --checks all --max-requests 5000 --max-time 20m
```

- **Busy servers.** Retries and adaptive back-off honour a server's `Retry-After` on `429`/`503` instead of pushing harder. One longer than `rate.penalty_cap_seconds` is not waited out: that request is given up and the run exits `2`. Only GET, HEAD and OPTIONS are retried on `429`/`503`; a POST is only resent when it never reached the server.
- **Response size.** A response is read up to 10 MB (`http.max_response_mb` in the config). A longer one is cut off and reported, and the run exits `2`. The same goes for one that still trickles in after 60 seconds (`http.max_body_seconds`).

## Logins and credentials

- **Credentials stay on the target.** The login only posts to the server of the target or of the login page, host and port both, and never from HTTPS to HTTP. A `--login-path` on another host has to be named with `--scope`, and is part of the authorisation prompt.
- `-H`/`--cookie` go to an OpenAPI spec's own host only when `--base-url` or `--scope` names it. A `-r` file for one host is refused next to a target on another.
- The browser login checks the page, the form's action and its button the same way before it types anything.
- **A dropped session is noticed** (a 401, a login redirect, or the login form in place of the page). FuzzBucket never analyses the logged-out response: it logs in again and resends the request, or stops loudly with exit `2` if it cannot.
- **No lockouts from a typo.** A password the target turns down is not tried again by later sessions and checks (the browser's own login counts separately).
- **JavaScript logins.** A login page without a form cannot be checked over HTTP: pass the session with `--cookie` or `-H` instead.

What reports hide is in [Secrets in reports](output.md#secrets-in-reports).

## Resume

`--resume state.jsonl` records each completed request, and each active check that got all its answers, and skips the ones already done on a later run with the same file, so an interrupted scan does not resend everything:

```bash
fuzzbucket https://target.tld --use-crawler --checks all --resume run1.jsonl   # Ctrl-C, then re-run the same line
```

- The login name and the names of the cookies and headers you pass are part of the record: a run as another user is tested in full, a new value of the same session cookie is not. Use another file for a second account with the same cookie name.
- Stored-XSS submits, true/false SQLi pairs, out-of-band payloads and the browser checks are always sent again, since they only mean something within one run.
- Findings from the earlier run are in that run's report; the resumed run reports the rest.
