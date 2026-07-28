# Benchmark output

Raw output from this fuzzer's own runs against DVWA and bWAPP, three runs per
target per vulnerability class (SQL injection, XSS, path traversal).

Each run directory contains:
- `crawler-output.json` — endpoints and forms discovered
- `fuzzer-output.json` — findings from the fuzzing phase
- `Command.txt` — the exact command used, for reproducibility

These are this tool's results only. The comparative figures in the main
[README](../README.md#benchmark-results) were scored against a documented
ground truth. Raw output from the baseline tools (ZAP, SQLMap, Dalfox, XSSer,
wfuzz) is available on request.