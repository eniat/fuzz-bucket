# Output and exit codes

## Reports

By default the console shows a findings table (confirmed and firm; tentative leads go in the report, or add `--report-all`). `--out DIR` writes a timestamped per-target folder:

- `findings.json`: every finding with confidence and evidence
- `findings.sarif`: SARIF 2.1.0, so results load into GitHub code scanning, DefectDojo, the VS Code SARIF viewer and other tools. One rule per finding type (with its CWE), and confidence maps to severity: confirmed = error, firm = warning, tentative = note. Tentative leads have rules of their own (`sqli_inj/lead`) with a low severity. A web scanner has no source line, so each result's location is the URL that was tested.
- `report.md` / `report.html`: readable reports, HTML coloured
- `crawl.json`: the endpoints and forms (field names, no values) of a run that only crawled
- `requests.jsonl`: an audit log of every request sent, browser traffic included, with millisecond timestamps. Failed requests are logged as `error` or `timeout`, and requests the scope or denylist refused as `blocked`.

Findings for the same class, page, method and parameter are merged into one, keeping every context in its indicator.

## Confidence

- **Confirmed** and **firm** findings are in the console table and set exit code `1`.
- **Tentative** leads are only in the report, unless you add `--report-all`.
- Each finding carries the parameter it was found in, and the full request, response and a replayable `curl`. For stored XSS the curl replays the submit and then the page that shows the payload.
- XSS found by `xss` and `xss-stored` is firm, not confirmed: those checks read the response, and a Content-Security-Policy can still stop the script. Add `xss-dom` to have Chrome run it on URL parameters.

## Secrets in reports

- Redacted: `Authorization`, `Cookie`, `Set-Cookie` and similar credential headers, any header you pass with `-H` (ordinary ones like `Accept` aside), and the value of URL, form, JSON, multipart, XML and HTML input fields named like a secret (`password`, `token`, `api_key`...).
- `requests.jsonl` leaves out the same URL values.
- It goes by name, so still read a report before you share it.
- A `user:pass@` in the target URL is moved into an `Authorization` header, so it is covered too.
- `--no-redact` keeps them for replay.
- Reports, `requests.jsonl`, the resume file and the log are readable by you only, also when the file was there before (not on Windows, which has no such mode).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The scan ran as asked and found nothing confirmed or firm |
| `1` | Confirmed or firm findings |
| `2` | The scan did not run as asked |
| `130` | Interrupted with Ctrl-C. Findings so far are still printed and written to the report, marked as partial |

`2` wins over `1`, so a `2` can come with findings: `summary` in `findings.json` counts them next to `incomplete`. The reason is printed as `[!] Scan incomplete: ...` and recorded in the report. `--dry-run` is not a failure: it lists the plan and exits `0`, or `2` when the scan would not start.

What leads to a `2`:

**The command**

- a misspelled `--checks`, `--tamper` or `-p` name, or neither `--checks` nor `--use-crawler`
- a bad `--scope`/`--exclude`/`--allow` regex, or a target without `http(s)://`
- a limit or pool size that means nothing (`--max-requests 0`, `--timeout 0`)
- a check that cannot test what it was pointed at
- an option the run would ignore (`--mine` without `--use-crawler`, `--username` without `--auth`)
- a `--login-path` or `-r` file for another host than the target

**Files**

- a bad `-r` file, or one with a body that is not form-urlencoded or JSON
- a missing wordlist
- a `--resume` file or `--out` folder that cannot be used, or a report that could not be written

**Permission and limits**

- the target is out of scope or on the denylist, or there was nothing to test so no request was sent
- authorisation for a public target was not confirmed
- a hard `--max-requests`/`--max-time` limit was reached

**The target**

- unreachable, no response at all, or a dead `--proxy`
- most requests failed, or a test request got no answer (a GET that times out is tried twice)
- a request was still refused with `429`/`503` after the retries
- a response too large to read whole
- a failed login or a lost authenticated session

**The checks**

- a check that crashed
- Chrome would not start, or opened a page without a script from another host
