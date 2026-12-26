# FuzzBucket graded self-benchmark

A four-tier vulnerable target: 52 documented vulnerabilities across 7 classes, plus 28 non-vulnerable trap parameters at every tier, scored against a documented answer key.

- Tier 1 is a plain lab (200 responses, raw reflection).
- Tier 2 responds like real apps (5xx DB errors, per-request nonce, latency jitter).
- Tier 3 filters/encodes input (WAF-style strip/transform).
- Tier 4 uses alternative transports (JSON body, path segment, double-encoded param, a --mine-only param).

## FuzzBucket by vulnerability class

| Class | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| cmdi | 4 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| crlf | 4 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| redirect | 4 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| sqli | 9 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| ssti | 4 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| traversal | 5 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| xss | 21 | 4 | 1 | 0.84 | 0.95 | 0.89 |

## FuzzBucket by tier

| Tier | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| tier 1 | 12 | 1 | 0 | 0.92 | 1.0 | 0.96 |
| tier 2 | 12 | 1 | 0 | 0.92 | 1.0 | 0.96 |
| tier 3 | 12 | 1 | 0 | 0.92 | 1.0 | 0.96 |
| tier 4 | 15 | 1 | 1 | 0.94 | 0.94 | 0.94 |

| **overall** | 51 | 4 | 1 | 0.93 | 0.98 | 0.95 |

## Baselines (same target, all tiers, same answer key)

| Tool | Class | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| sqlmap | sqli | 8 | 0 | 1 | 1.0 | 0.89 | 0.94 |
| fuzzbucket | sqli | 9 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| dalfox | xss | 17 | 0 | 5 | 1.0 | 0.77 | 0.87 |
| fuzzbucket | xss | 21 | 4 | 1 | 0.84 | 0.95 | 0.89 |
| ffuf | traversal | 4 | 0 | 1 | 1.0 | 0.8 | 0.89 |
| fuzzbucket | traversal | 5 | 0 | 0 | 1.0 | 1.0 | 1.0 |

FuzzBucket is scored on every class; a baseline is scored only on the class it targets (sqlmap SQLi, dalfox XSS, ffuf traversal). This is not a claim of beating them at their class in general, but a reproducible check that the current engine confirms real bugs across tiers, keeps its hands off the traps, and covers more classes from one run.
