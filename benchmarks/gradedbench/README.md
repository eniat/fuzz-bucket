# Graded self-benchmark

A reproducible benchmark of the current FuzzBucket engine against a bundled
target that presents the same bug classes at four escalating difficulty tiers.
No external target, database or Docker is needed, so anyone can re-run it and
get numbers for the code in front of them.

It measures how the engine holds up as the target stops looking like a
lab: real error codes, changing content, input filtering, and transports other
than a plain query parameter.

## Everything here is an in-process simulation

The fixture cannot execute a command or touch the host. There is no shell, no
`subprocess`, no `os.system`/`popen`, no `eval`/`exec` of user input, and no
real file is ever opened. Each class is simulated so the scanner's own
confirmation logic still fires honestly:

- **SQLi** runs against a real in-memory SQLite backend, so injection is
  genuine. `/*/item` is a string context (quotes break the query); `/*/report`
  is a numeric/boolean context whose page wording changes with the result, and
  (from tier 2) carries a per-request nonce and small random latency.
- **Command injection** goes through a tiny in-process interpreter (not a
  shell) in `sim_shell`. It understands the usual separators (`;`, `|`, `||`,
  `&&`, newline) and command-substitution forms (`` `...` ``, `$(...)`), and the
  commands `echo`/`id`/`whoami`, expanding `$((a*b))` through a safe integer
  evaluator. No process is ever spawned, so the arithmetic-echo confirmation
  fires for any operands, not a fixed marker.
- **SSTI** substitutes the input into a template and evaluates `{{ expr }}` and
  `${ expr }` with the same ast-based safe integer evaluator (numbers and the
  basic operators only). The literal value is HTML-escaped first, so this is a
  pure SSTI sink, not also an XSS one.
- **Path traversal** resolves against a virtual in-memory file map with genuine
  `posixpath` normalisation. Escaping the virtual root reaches a simulated
  `passwd` marker. No real file is read, and only real `../` traversal escapes
  (a string filter alone does not).
- **XSS** reflects raw into each context the scanner tells apart (HTML text, quoted
  and unquoted attribute, a `<script>` string, and a stored sink revisited) for
  the true cases, and HTML-escaped for the traps.
- **CRLF** reflects the value into a response header composed manually, so a
  value can really split the header block; **open redirect** reflects into a
  302 `Location`.

The safe evaluator rejects anything that is not pure integer arithmetic
(`__import__`, names, calls, oversized exponents, division by zero), so it can
only ever return a number.

## The tiers

- **Tier 1** is a plain lab: 200 responses, raw reflection.
- **Tier 2** responds the way real apps do: a 5xx carrying the DB error for
  error-based SQLi, a per-request nonce in the HTML, and small random latency,
  to stress content and timing confirmation.
- **Tier 3** filters or encodes input (WAF-style strip/transform), to exercise
  the tool's payload diversity and tamper handling: a case-sensitive `script`
  blocklist on XSS sinks, SQL comment stripping, `../` stripped once (nested
  `....//` style payloads still escape), and `;`/`&` stripped on the command
  sink (forcing the other separators and substitution forms).
- **Tier 4** uses alternative transports: a JSON login body, a path-segment
  file service (`/t4/files/<path>`), a double-URL-encoded parameter, and a
  parameter (`debug`) that is only discoverable by crawling and `--mine`ing the
  tier's `app.js`.

## Traps (the precision stressors)

Every tier also carries the full set of non-vulnerable parameters that a tool
must **not** flag:

- `/*/calc` a benign 500 from a plain `int()` crash on bad input (not SQL)
- `/*/view` a benign status change (302 on even ids) unrelated to injection
- `/*/feed` a page whose content changes every request for an unrelated reason
- `/*/guard` a 403 on any quote (not SQLi)
- `/*/echo` a safely HTML-encoded reflection
- `/*/user` a parameterised query (quotes are safe)
- `/*/static` a fixed-file response that ignores its parameter

## The answer key

`target.py` holds the documented ground truth and traps, keyed by tier, method,
path, param and class:

- `GROUND_TRUTH` every documented vulnerability, with an `access` descriptor
  (`query`, `json`, `pathseg`, `encoded`, `stored`, `mine`) telling the scorer
  how the parameter is reached.
- `TRAPS` every non-vulnerable parameter.

`serve()` also exposes a per-tier index page that links the endpoints (so a
crawler discovers them) and, on tier 4, a `app.js` that references the
`--mine`-only parameter.

## Run it

FuzzBucket only:

```bash
cd benchmarks/gradedbench
PYTHONPATH=../../src python run.py
```

With optional per-class baselines on the same target (each flag is optional):

```bash
PYTHONPATH=../../src python run.py \
  --sqlmap /path/to/sqlmap/sqlmap.py \
  --dalfox /path/to/dalfox \
  --ffuf /path/to/ffuf --ffuf-wordlist ../../src/fuzzbucket/resources/wordlists/lfi.txt
```

The scorer runs a targeted FuzzBucket scan per directly-addressable endpoint
and one crawl-plus-`--mine` scan per tier (for the stored sink, the mine-only
param, and crawler-mode active checks), scores the findings against the answer
key, and writes `results/results.md` and `results/results.json`.

## Scoring

A finding counts as a true positive when it reports the right vulnerability
class on a true endpoint; a finding on a trap, or the wrong class on a true
endpoint, is a false positive; a documented vulnerability that is not reported
is a false negative. Only confirmed and firm findings count as reported;
tentative leads are excluded (`--report-all` still shows them in the console).
Scores are broken down by class and by tier, with an overall line.

Baselines target one class each (sqlmap SQLi, dalfox XSS, ffuf traversal), so
this is not a claim of beating them at that class in general. It is an honest,
reproducible check that the current engine confirms real bugs across tiers,
keeps its hands off the traps, and covers more classes out of one run.

Authorised testing only: this target exists to be attacked by your own tools.
