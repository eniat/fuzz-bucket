# Self-benchmark

A reproducible benchmark of the **current** FuzzBucket engine against a bundled
deliberately-vulnerable target with a documented ground truth. No external
target, database or Docker is needed, so anyone can re-run it and get numbers
for the code in front of them (unlike the historical DVWA/bWAPP comparison in
the top-level README, which was run against an earlier version).

- `target.py` - a small stdlib web app with 8 documented vulnerabilities across
  6 classes (XSS, SQLi, path traversal, command injection, SSTI, open redirect)
  plus 4 non-vulnerable **trap** parameters (safe encoded reflection, a
  parameterised query, a fixed-file download, a WAF 403) that must not be flagged.
- `run.py` - starts the target, runs FuzzBucket against every endpoint, scores
  the findings against the answer key, and (optionally) runs sqlmap, dalfox and
  ffuf as per-class baselines on the same target. Writes `results/results.md`
  and `results/results.json`.

## Run it

FuzzBucket only:

```bash
cd benchmarks/selfbench
PYTHONPATH=../../src python run.py
```

With baselines (each optional; point at the installed tool):

```bash
PYTHONPATH=../../src python run.py \
  --sqlmap /path/to/sqlmap/sqlmap.py \
  --dalfox /path/to/dalfox \
  --ffuf /path/to/ffuf --ffuf-wordlist ../../src/fuzzbucket/resources/wordlists/lfi.txt
```

## Scoring

A finding counts as a true positive when it reports the right vulnerability
class on a true endpoint; anything else reported (a trap, or the wrong class on
a real endpoint) is a false positive; a documented vulnerability that is not
reported is a false negative. Only confirmed/firm findings are counted as
reported (tentative leads are excluded). sqlmap is scored on SQLi, dalfox on
XSS, ffuf on traversal; classes with no baseline here are FuzzBucket-only.

Baselines target one class each, so this is not a claim that FuzzBucket beats
them at that class in general; it is an honest, reproducible check that the
current engine confirms real bugs, keeps its hands off the traps, and covers
more classes out of one run.
