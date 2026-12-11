# Changelog

All notable changes to this project are documented here. The format loosely
follows [Keep a Changelog](https://keepachangelog.com/) and the project aims to
use [semantic versioning](https://semver.org/).

## [0.2.0] - 2026-12-10

### Added
- Shared per-host request throttle applied to every phase (crawl, baseline,
  probe and fuzz) through one `ThrottledHTTPAdapter` mounted on all sessions.
  - `--rate-limit` now paces fuzzing too, not just the crawler.
  - `--max-rps` caps requests per second per host (converted to a minimum
    interval; wins over `--rate-limit` when stricter).
  - The cap is enforced across all threads and sessions, so it is a true
    per-host rate rather than per worker.
- Resilience: automatic retries for dropped connections and connect timeouts,
  plus adaptive back off that honours `Retry-After` on `429`/`503` and decays
  again after clean responses (`--retries`, `--retry-backoff`, config `rate:`).
- End-of-run summary: total requests, elapsed time, effective req/s, retries,
  throttled responses and network errors.
- New CLI flags: `--max-rps`, `--max-workers`, `--retries`, `--retry-backoff`,
  `--timeout`, `--header` (repeatable), `--cookie` (repeatable), `--user-agent`
  and `--version`.
- New `rate:` section in `config/defaults.yaml`.
- `Ctrl-C` now stops the run cleanly and still prints the summary.
- Test suite for the throttle (pacing, 429 retry/back off, accurate network
  timing, custom headers/cookies) driven by a local HTTP server.

### Changed
- Selenium and sentence-transformers are now imported lazily and are optional
  extras (`.[browser]`, `.[llm]`). A core install only needs `requests`,
  `beautifulsoup4` and `PyYAML`, so params/forms/SQLi runs need neither Chrome
  nor PyTorch. Missing an extra produces a clear message and skips that step
  instead of failing the run.
- Blind SQLi timing now measures network time directly (excluding any rate
  limit wait), keeping timing detection accurate when throttling is enabled.
- `--rate-limit` defaults to the config value instead of always forcing `0.0`.

## [0.1.0]

- Initial public version: crawlers (static and dynamic) and fuzzers for path
  traversal, XSS (params, forms, stored, DOM) and SQL injection (error/content
  and blind boolean/timing), with session pooling, deduplicated findings and
  terminal/JSON reporting. Benchmarked against ZAP, SQLMap, Dalfox, XSSer and
  wfuzz on DVWA and bWAPP.
