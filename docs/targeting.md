# Aiming a run

- [Crawl, then fuzz](#crawl-then-fuzz)
- [One target, no crawl](#one-target-no-crawl)
- [Headers and cookies](#headers-and-cookies)
- [OpenAPI and Swagger](#openapi-and-swagger)
- [Parameter mining](#parameter-mining)
- [Payload mutation](#payload-mutation)
- [Out-of-band detection](#out-of-band-detection)

## Crawl, then fuzz

`--use-crawler` discovers endpoints and forms first (`-m static`, `dynamic` or `both`), then fuzzes what it found. The default is `both`, or `static` when Selenium is not installed.

```bash
fuzzbucket https://target.tld --use-crawler --checks xss,sqli
```

`-p`, `--data`, `-X`, `--inject-header` and `--inject-cookie` are refused here, since they describe one request of a targeted run.

The active checks (`cmdi`, `ssti`, `redirect`, `crlf`) run in targeted mode on the query and body parameters, and during a crawl (`--use-crawler`) over every in-scope discovered endpoint's query parameters and every in-scope POST form's body fields.

XSS payloads fit the place they land in. After a reflection is confirmed in a query parameter, a form or a stored value, FuzzBucket works out where it landed (HTML text, a quoted/unquoted attribute, a `<script>` string, an `href`, ...) and tries break-out payloads tailored to that context first.

## One target, no crawl

Without `--use-crawler` it targets exactly what you give it, taking injection points from the URL query, a `--data` body, or a raw request file:

```bash
fuzzbucket https://target.tld/search --data "q=a&category=2" --checks xss
```

- It needs `--checks` (or `--use-crawler`, to only crawl): a run with neither is refused and sends nothing.
- `-p/--param` narrows to named params (and JSON leaves). It chooses what to fuzz without dropping the rest.
- Every captured parameter keeps its real value and only the injection point is swapped, so a request that needs a valid id, token or session field still works.
- The query of a request with a body is fuzzed in that same request; `sqli-blind` cannot do that yet and says so.
- A target the denylist covers (a `password` field, `/reset`) is skipped with a warning and exit `2`; add `--allow` when you are authorised to test it.

### A saved request

`-r` reads a request saved from Burp with "Copy to file". To match sqlmap, `-r` is `--request` and `-p` is `--param`:

```bash
fuzzbucket -r request.txt -p id --checks sqli --out ./reports
```

A saved request does not say whether it was HTTPS. FuzzBucket takes it for HTTPS when it is HTTP/2, names port 443, or has an `Origin` or `Referer` on `https://` of the same host. Add `--ssl` for the rest.

### A `FUZZ` marker

Put `FUZZ` in the URL to test exactly that spot: `xss` and `traversal-params` in the query, `traversal` in the path. Other checks do not support the marker and exit `2`.

### JSON bodies

A request with `Content-Type: application/json` (or an inline `--data '{...}'`) is parsed and every scalar leaf, nested objects and array items included (`user.name`, `items.0.id`), becomes an injection point, fuzzed with the rest of the body intact:

```bash
fuzzbucket https://api.target.tld/login --data '{"user":"admin","remember":true}' --checks sqli
```

## Headers and cookies

Fuzz a named header or cookie as the injection point, the rest of the request sent intact:

```bash
fuzzbucket https://target.tld/api --inject-header X-Api-Version --inject-cookie sid --checks sqli
```

Only `sqli` and `xss` can test a header or a cookie. Any other check named next to one still runs on the parameters, but the run says what it skipped and exits `2`.

## OpenAPI and Swagger

No HTML links to an API, so a crawler cannot find it. `--openapi` reads a spec (OpenAPI 3 or Swagger 2, JSON or YAML, a file or a URL) and fuzzes every operation: query, header, cookie and path parameters, plus a JSON or form-urlencoded body built from the schema. A body of any other type (`multipart/form-data`, XML) is not built, and the run says so and exits `2`. Path parameters such as the `{id}` in `/users/{id}` become injection points too.

```bash
fuzzbucket --openapi https://api.target.tld/openapi.json --checks sqli,xss,cmdi,ssti
```

- Path values, header/cookie values and request bodies are filled from the spec's examples, defaults, enums and declared types, so each request is well-formed enough to reach the code behind it.
- Use `--base-url` if the spec has no server block, or a relative one in a local file.
- A spec cannot choose who gets attacked: operations on a host you did not name (the spec's own URL, `--base-url` or `--scope`) are skipped and the run exits `2`.
- Only **GET and HEAD** are imported by default; add the rest explicitly when you are authorised to send them, since APIs have destructive operations:

```bash
fuzzbucket --openapi spec.yaml --base-url https://api.target.tld --openapi-methods GET,POST,PUT --checks sqli
```

- `PUT`, `PATCH` and `DELETE` operations are only tested when the spec gives them a JSON body. One without is skipped, and the run says so and exits `2`.
- A `HEAD` operation is listed and skipped: its answer has no page to look at.

## Parameter mining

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

## Payload mutation

```bash
fuzzbucket "https://target.tld/item?id=1" --checks sqli --tamper space2comment,randomcase
```

- `--tamper name1,name2` runs every payload through that chain of transforms, in order (sqlmap style).
- `--mutate` instead keeps the originals and adds encoded/recased variants of each.
- `--mutate-cap N` bounds the result (default 5000). `--list-tampers` prints the full set.

Mutation is applied centrally, so it feeds every check. Transforms include URL / double-URL / HTML / byte encoding, random and fixed case, inline and versioned SQL comments, space swaps, `=`→`LIKE`, NUL append and apostrophe mask.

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
