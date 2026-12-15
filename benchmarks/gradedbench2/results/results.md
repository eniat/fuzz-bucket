# FuzzBucket graded self-benchmark (set 2)

A second, independently-shaped four-tier target: 50 documented vulnerabilities across 7 classes, plus 16 non-vulnerable traps, weighted toward the harder tiers. New endpoint names, SQL query positions, SSTI engines, reflection contexts, traversal styles and transports vs set 1, so a tool tuned to set 1 cannot coast.

## FuzzBucket by vulnerability class

| Class | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| cmdi | 5 | 0 | 1 | 1.0 | 0.83 | 0.91 |
| crlf | 3 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| redirect | 4 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| sqli | 10 | 1 | 1 | 0.91 | 0.91 | 0.91 |
| ssti | 6 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| traversal | 7 | 1 | 0 | 0.88 | 1.0 | 0.93 |
| xss | 12 | 3 | 1 | 0.8 | 0.92 | 0.86 |

## FuzzBucket by tier

| Tier | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| tier 1 | 6 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| tier 2 | 10 | 3 | 0 | 0.77 | 1.0 | 0.87 |
| tier 3 | 14 | 2 | 2 | 0.88 | 0.88 | 0.88 |
| tier 4 | 17 | 0 | 1 | 1.0 | 0.94 | 0.97 |

| overall | 47 | 5 | 3 | 0.9 | 0.94 | 0.92 |

## Baselines (same target, same answer key)

| Tool | Class | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| sqlmap | sqli | 5 | 0 | 6 | 1.0 | 0.45 | 0.62 |
| fuzzbucket | sqli | 10 | 1 | 1 | 0.91 | 0.91 | 0.91 |
| dalfox | xss | 6 | 0 | 7 | 1.0 | 0.46 | 0.63 |
| fuzzbucket | xss | 12 | 3 | 1 | 0.8 | 0.92 | 0.86 |
| ffuf | traversal | 4 | 0 | 3 | 1.0 | 0.57 | 0.73 |
| fuzzbucket | traversal | 7 | 1 | 0 | 0.88 | 1.0 | 0.93 |
