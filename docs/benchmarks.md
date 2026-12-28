# Benchmarks

## Current engine

Two bundled, deliberately-vulnerable targets with a documented answer key,
each at four escalating difficulty tiers, run entirely on 127.0.0.1 (see
[`benchmarks/`](../benchmarks/) to re-run them):

- **Tier 1** a plain lab: 200 responses, raw reflection.
- **Tier 2** behaves like a real app: 5xx DB errors, a per-request nonce, latency jitter.
- **Tier 3** filters or encodes input (WAF-style strip and transform).
- **Tier 4** moves the bug off the query string: JSON leaves, form bodies,
  headers, cookies, path segments, auth-gated and `--mine`-only parameters,
  double-encoded values.

[Set 1](../benchmarks/gradedbench/) repeats the same bug classes per tier (52
vulnerabilities, 28 traps). [Set 2](../benchmarks/gradedbench2/) is shaped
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

The FuzzBucket scores are from 0.2.7. Its ten false positives are all XSS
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

## Historical comparison (v0.1, DVWA and bWAPP)

> These figures are from **v0.1**, against DVWA and bWAPP, and have not been
> re-run on the current engine; treat them as historical. Raw per-run output is
> under [`benchmarks/`](../benchmarks/).

An earlier version was evaluated against OWASP ZAP, SQLMap, Dalfox, XSSer and wfuzz across DVWA and bWAPP under one automated harness. The framing was unattended, scope-aligned automation across whole apps, not hand-tuned single-target runs, which is why the baselines, several of which are not built for that, scored low. Read it as "an integrated crawl-fuzz-confirm pipeline with session handling beats off-the-shelf scanners under unattended automation", not as a claim to beat SQLMap or ZAP on a single target with manual setup.

| Class | Target | FuzzBucket (F1) | Best baseline |
|---|---|---|---|
| XSS | DVWA | 0.67 | 0.00 |
| XSS | bWAPP | 0.53 | 0.15 (Dalfox) |
| SQLi | DVWA | 0.80 | 0.00 |
| SQLi | bWAPP | 0.55 | 0.00 |
| Path traversal | DVWA | 1.00 | 0.00 |
| Path traversal | bWAPP | 0.67 | 0.00 |
