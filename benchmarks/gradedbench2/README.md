# Graded self-benchmark, set 2

A second graded target, built to be shaped differently from
[`gradedbench`](../gradedbench/) so a scanner cannot be overfit to the first
one. Same four tiers, same in-process simulation guarantees, same answer-key and
scoring shape, but nothing is reused: new endpoint and parameter names, new SQL
query positions, new SSTI engines, new reflection contexts, new traversal
styles, new transports and new traps. The vulnerabilities are weighted toward
the harder tiers (6 / 10 / 16 / 18 across tiers 1-4).

Run it exactly like set 1:

```bash
cd benchmarks/gradedbench2
PYTHONPATH=../../src python run.py
```

Baselines are the same optional flags (`--sqlmap`, `--dalfox`, `--ffuf` with
`--ffuf-wordlist`).

## What is different from set 1

- **SQLi** is injected in positions set 1 never used: a `LIKE '%...%'` search, an
  `ORDER BY`, a `LIMIT`, a WAF-then-second-decode query, and a genuine
  time-based blind (the endpoint really `time.sleep`s for a parsed `SLEEP(n)`,
  no DB sleep function and no shell), alongside the familiar string and boolean
  contexts.
- **SSTI** uses four engine syntaxes: Jinja `{{ }}`, Freemarker/JSP-EL `${ }`,
  ERB `<%= %>`, Smarty `{ }` and Razor `@( )`. Each endpoint evaluates one, so
  the detector's engine coverage is what is measured, not a single syntax.
- **XSS** lands in new contexts: an unquoted attribute, a `<script>` string, an
  `href` attribute, a double-quote-stripping reflector, and two stored sinks,
  plus the familiar HTML text.
- **Traversal** comes in new styles: an absolute-path read, a null-byte
  truncation, a `../`-stripping filter beaten by nested `....//`, a
  Windows-backslash path, and two path-segment services (one double-decoded).
- **Transports** go well past a query string: nested JSON object and array
  leaves, a urlencoded form body, request-header injection points
  (`X-Forwarded-For`, `User-Agent`), cookie injection points (`sid`, `theme`), a
  parameter behind a login (`--auth`), a `--mine`-only diagnostic parameter, and
  two double-URL-encoded parameters that need a `doubleurlencode` tamper.
- **Traps** are a fresh set of precision stressors (see below).

## The simulation (unchanged guarantees)

No shell, no `subprocess`, no `os.system`/`popen`, no `eval`/`exec` of input, no
real file opened. SQLi runs on a real in-memory SQLite backend; command
injection on the same tiny in-process interpreter as set 1 (echo/id/whoami,
separators and substitution, `$((a*b))` via an ast integer evaluator); SSTI on
the safe integer evaluator per engine; traversal on a virtual file map with real
`posixpath` normalisation (plus a drive-preserving Windows variant); XSS by raw
reflection for true cases and encoded for traps; CRLF into a manually composed
header; open redirect into a 302 `Location`. The time-based SQLi uses a real
`time.sleep` for a parsed delay, which is not a shell and touches nothing.

## Traps (precision stressors, new kinds)

- `/t1/age` benign 500 from `int()` on bad input (not SQL)
- `/t1/show` attribute-encoded reflection (quotes escaped)
- `/t1/home` always 302 to a fixed internal path, ignores input
- `/t1/calc0` echoes `$((a*b))` literally, never evaluates (not cmdi/ssti)
- `/t2/banner` page always contains `root:x:0:0` in its baseline (not traversal)
- `/t2/status` generic 500 stack trace, no SQL signature
- `/t2/mirror` reflection JS-string-escaped inside `<script>` (no break-out)
- `/t2/slow` randomly slow, unrelated to input (not time-based SQLi)
- `/t2/find0` parameterised `LIKE` query, quotes safe
- `/t3/noise` content changes every request; success and failure words both appear
- `/t3/block` 403 on any quote or angle bracket (a WAF, not a bug)
- `/t3/safe` 302 only to same-site allowlisted paths
- `/t3/sethdr` reflects into a header but strips all CR/LF (not CRLF)
- `/t4/api/safe` JSON leaf used in a parameterised query
- `/t4/static2` path segment ignored, fixed file
- `/t4/head` request header reflected but HTML-encoded (not XSS)

## The answer key

`target.py` holds `GROUND_TRUTH` and `TRAPS`, keyed by tier, method, path, param
and class, with an `access` descriptor (`query`, `encoded`, `json`, `form`,
`pathseg`, `stored`, `mine`, `header`, `cookie`, `auth`) that the scorer uses to
choose the transport. Scoring is identical to set 1: right class on a true
endpoint is a true positive; a trap or a wrong class is a false positive; a
documented vulnerability not reported is a false negative; only confirmed and
firm findings count.

Authorised testing only: this target exists to be attacked by your own tools.
