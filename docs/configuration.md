# Options and settings

## Flags

Run `fuzzbucket --help` for the full list. Most-used flags:

- Discovery: `--use-crawler`, `--mine` (param/endpoint mining + DOM-XSS leads), `--mine-cap N` (mined params per endpoint, default 10), `-m/--crawler-mode {static,dynamic,both}`, `-n/--max-pages N`, `--no-headless`
- Targeting: `-r/--request FILE`, `--data "a=b&c=d"` or `'{"k":"v"}'`, `-X/--method`, `-p/--param NAME`, `--inject-header NAME`, `--inject-cookie NAME`, `--ssl`
- API import: `--openapi SPEC` (file or URL), `--base-url URL`, `--openapi-methods GET,HEAD,...` (default `GET,HEAD`)
- Checks: `--checks LIST` (see [What it checks](../README.md#what-it-checks))
- Mutation: `--tamper LIST`, `--mutate`, `--mutate-cap N`, `--list-tampers`
- Wordlists (optional; default to the bundled starter lists): `-w/--wordlist`, `--pwordlist` (traversal, default `lfi`), `--xwordlist` (XSS, default `xss`), `--swordlist` (SQLi, default `sqli`)
- Pacing/resilience: `--rate-limit`, `--max-rps`, `--max-workers`, `--retries`, `--retry-backoff`, `--timeout`
- Limits/safety: `--max-requests N`, `--max-time 15m`, `--dry-run`, `-y/--yes` (skip the authorisation prompt), `--resume FILE`, `--no-csrf-refresh`
- Proxy: `--proxy URL` (Burp/ZAP), `--insecure` (TLS off, for HTTPS through Burp)
- Request shaping: `-H/--header "K: V"`, `--cookie "k=v; k2=v2"`, `--user-agent`
- Auth: `--auth --username --password --login-path`; `--login-field`, `--password-field`, `--submit-name` override auto-detection
- Scope/safety: `--scope`, `--exclude`, `--allow`, `--safe`, `--fuzz-all-fields`, `--browser-host HOST` (let Chrome load from a CDN the pages need)
- Settings: `--config FILE` (YAML, for the settings without a flag)
- Output: `--out DIR`, `--no-redact`, `-v/--verbose`, `--report-all`, `--bail-on-hit`, `--no-color`, `--no-progress`, `--no-banner`
- Logging: `--log`, `--log-level`, `--log-file`, `--log-console`, `--log-json`
- About: `--version`, `--help`

Extra wordlists dropped into `src/fuzzbucket/resources/wordlists/` can be used by their name (without `.txt`) with any of the wordlist flags.

## Settings file

A few settings have no flag of their own (blind command-injection timing, the
timing thresholds and probe counts, pool sizes). `--config FILE` reads a YAML
file laid out like `config/defaults.yaml`, with only the keys you change. A flag
wins over the file, and an unknown key, a wrong type or a fraction where a count
belongs stops the run before any request. For example, to switch on blind `cmdi` timing:

```yaml
active:
  cmdi_timing_enabled: true
  cmdi_timing_delay: 5
```

```bash
fuzzbucket "https://target.tld/ping?host=127.0.0.1" --checks cmdi --config fuzz.yaml
```

## Defaults

[`defaults.yaml`](../src/fuzzbucket/config/defaults.yaml) covers HTTP timeouts and redirect policy, concurrency pools, the per-host rate limiter, crawler limits, SQLi timing thresholds, and the active-check timing.

- CLI flags override the relevant keys per run, so for most work you never need a settings file.
- The config is reset to these defaults at the start of every run, so a second run in the same process (a harness, a test, an embedding) never inherits the previous run's flags.
- Run one scan per process at a time: concurrent scans in one process would share run state.
- Network jitter can nudge timing-based SQLi; the code already uses medians and confirmation probes to keep that in check.
