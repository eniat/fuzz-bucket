# Benchmarks

## Graded benchmarks (current engine)

Two bundled, deliberately-vulnerable targets with a documented answer key,
each at four escalating difficulty tiers. Everything runs in-process on
127.0.0.1: no Docker, no external target, no real shell or file access.

- [`gradedbench/`](gradedbench/) set 1: 52 vulnerabilities across 7 classes,
  28 non-vulnerable traps. The same bug classes repeated per tier, so it shows
  where detection tails off as the target gets harder.
- [`gradedbench2/`](gradedbench2/) set 2: 50 vulnerabilities across 7 classes,
  16 traps, weighted toward tiers 3 and 4. New endpoints, SQL query positions,
  SSTI engines, reflection contexts, traversal styles and transports (JSON,
  form body, headers, cookies, auth-gated, double-encoded), so a scanner tuned
  to set 1 cannot coast.

Each folder holds `target.py` (the app plus `GROUND_TRUTH` and `TRAPS`),
`run.py` (the scorer) and `results/` (the latest `results.md` and
`results.json`). The results by class and tier are in
[docs/benchmarks.md](../docs/benchmarks.md).

Re-run either set:

```bash
cd benchmarks/gradedbench          # or gradedbench2
PYTHONPATH=../../src python run.py
```

With the per-class baselines (each flag optional):

```bash
PYTHONPATH=../../src python run.py \
  --sqlmap /path/to/sqlmap/sqlmap.py \
  --dalfox /path/to/dalfox \
  --ffuf /path/to/ffuf --ffuf-wordlist ../../src/fuzzbucket/resources/wordlists/lfi.txt
```

A full run with all three baselines takes over an hour per set, most of it
sqlmap at `--level 3 --risk 2` with a 180 second cap per URL.

## Historical (v0.1, DVWA and bWAPP)

Raw output from the v0.1 runs against DVWA and bWAPP, three runs per target
per class (SQL injection, XSS, path traversal), under [`DVWA/`](DVWA/) and
[`bWAPP/`](bWAPP/). Each run directory has `crawler-output.json`,
`fuzzer-output.json` and the exact `Command.txt`. These predate the current
engine and have not been re-run.
