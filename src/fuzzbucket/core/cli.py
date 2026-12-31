import argparse
from typing import Any, NoReturn

from .. import __version__
from ..core.controller import run
from ..core.run_options import Options
from ..runtime import console

CHECKS_HELP = ("Comma-separated checks to run: sqli, sqli-blind, xss, xss-stored, "
               "xss-dom, traversal, traversal-params, cmdi, ssti, redirect, crlf, "
               "or 'all'. Repeatable.")


class _BannerParser(argparse.ArgumentParser):
    """
        An ArgumentParser that prints the FuzzBucket banner above --help, so the
        logo is the first thing you see (like PortGoblin).
    """
    def format_help(self) -> str:
        console.configure(color=None, progress=False, banner=True)
        return console.banner(__version__) + "\n" + super().format_help()

    def parse_known_args(self, args: Any = None, namespace: Any = None) -> Any:
        return super().parse_known_args(args, Options() if namespace is None else namespace)


def build_parser() -> argparse.ArgumentParser:

    parser = _BannerParser(prog="fuzzbucket",
                           description="FuzzBucket - web vulnerability fuzzer (crawl, target, confirm)")

    parser.add_argument("--version", action="version", version=f"FuzzBucket {__version__}")
    parser.add_argument("start_url", nargs="?", default="", help="The target URL (optional when -r/--request is given)")

    # What to run
    parser.add_argument("--checks", action="append", default=None, metavar="LIST", help=CHECKS_HELP)

    # Targeting (no crawl)
    parser.add_argument("-r", "--request", type=str, default=None, help="Raw HTTP request file to target (Burp 'Copy to file'), no crawl")
    parser.add_argument("--data", type=str, default=None, help="Request body to target, e.g. 'user=a&pass=b' (implies POST)")
    parser.add_argument("-X", "--method", type=str, default=None, help="HTTP method for targeted mode (default GET, or POST with --data)")
    parser.add_argument("-p", "--param", action="append", default=None, metavar="NAME", help="Only fuzz these params/fields. Repeatable or comma-separated")
    parser.add_argument("--ssl", action="store_true", help="Use https for a raw request file without an absolute URL")
    parser.add_argument("--inject-header", action="append", default=None, metavar="NAME", help="Also fuzz this request header as an injection point. Repeatable")
    parser.add_argument("--inject-cookie", action="append", default=None, metavar="NAME", help="Also fuzz this cookie as an injection point. Repeatable")

    # API import
    parser.add_argument("--openapi", type=str, default=None, metavar="SPEC", help="Import an OpenAPI 3 / Swagger 2 spec (file or URL) and fuzz every operation; use --base-url if the spec has no server")
    parser.add_argument("--base-url", type=str, default=None, metavar="URL", help="Base URL for --openapi operations (overrides the spec's server)")
    parser.add_argument("--openapi-methods", type=str, default=None, metavar="LIST", help="HTTP methods to import from --openapi (default GET,HEAD; add POST,PUT,PATCH,DELETE to test state-changing operations, the last three only where the spec gives a JSON body). A HEAD operation is listed but not tested, it has no page to look at")

    # Crawling
    parser.add_argument("-c", "--use-crawler", action="store_true", help="Crawl to discover endpoints and forms before fuzzing")
    parser.add_argument("--mine", action="store_true", help="Mine extra params/endpoints from page HTML and JS, and flag DOM-XSS source->sink leads (with --use-crawler)")
    parser.add_argument("--mine-cap", type=int, default=None, metavar="N", help="Most mined params attached to any one endpoint (default 10)")
    parser.add_argument("-m", "--crawler-mode", choices=["static", "dynamic", "both"], default=None, help="Crawling mode. Default = both, or static when Selenium is not installed")
    parser.add_argument("-n", "--max-pages", type=int, default=None, help="Max pages to crawl (default 50)")
    parser.add_argument("--no-headless", action="store_true", help="Run the browser with a visible window (dynamic crawl / DOM XSS)")

    # Scope & safety
    parser.add_argument("--scope", action="append", default=None, metavar="REGEX", help="Allowlist: only touch URLs matching this host/regex. Repeatable")
    parser.add_argument("--browser-host", action="append", default=None, metavar="HOST", help="Let the browser also load scripts and images from this host, such as a CDN. It never gets the -H headers. Repeatable")
    parser.add_argument("--exclude", action="append", default=None, metavar="REGEX", help="Extra denylist on top of the built-in one (logout/delete/reset/password/...). Repeatable")
    parser.add_argument("--allow", action="append", default=None, metavar="REGEX", help="Re-permit URLs whose path matches (or a form field name) that the denylist would block. Repeatable")
    parser.add_argument("--safe", action="store_true", help="Never send state-changing requests (crawled POST forms, or a targeted POST/PUT/PATCH/DELETE) unless --allow-ed")
    parser.add_argument("--no-csrf-refresh", action="store_true", help="Do not refetch a fresh anti-CSRF token before each form submit")

    # Wordlists (optional; default to the bundled starter lists)
    parser.add_argument("-w", "--wordlist", type=str, help="Fallback payload wordlist for all checks")
    parser.add_argument("--pwordlist", type=str, help="Wordlist for path/param traversal (default: bundled 'lfi')")
    parser.add_argument("--xwordlist", type=str, help="Wordlist for XSS (default: bundled 'xss')")
    parser.add_argument("--swordlist", type=str, help="Wordlist for SQLi (default: bundled 'sqli')")
    parser.add_argument("--fuzz-all-fields", action="store_true", help="Fuzz every field, ignore the skip list")

    # Payload mutation (WAF / filter evasion)
    parser.add_argument("--mutate", action="store_true", help="Expand each payload into encoded/recased variants (urlencode, randomcase, space2comment, htmlencode)")
    parser.add_argument("--tamper", action="append", default=None, metavar="LIST", help="Run every payload through these tamper transforms, in order. Comma-separated or repeatable. See --list-tampers")
    parser.add_argument("--mutate-cap", type=int, default=None, metavar="N", help="Ceiling on payloads per wordlist after mutation (default 5000)")
    parser.add_argument("--list-tampers", action="store_true", help="List the available tamper transforms and exit")

    # Out-of-band (OOB) detection
    parser.add_argument("--oob-host", type=str, default=None, metavar="HOST", help="Collaborator domain for out-of-band checks, e.g. an interactsh/Burp Collaborator host. Mints <token>.HOST callbacks")
    parser.add_argument("--oob-poll", type=str, default=None, metavar="URL", help="Collaborator poll endpoint that returns seen tokens as text/JSON; hits are auto-confirmed. Without it the token map is written to the report")
    parser.add_argument("--oob-classes", action="append", default=None, metavar="LIST", help="Which OOB payload classes to send: cmdi, ssrf, sqli (default: all). Comma-separated or repeatable")

    # Network / pacing
    parser.add_argument("--rate-limit", type=float, default=None, help="Minimum delay in seconds between requests per host")
    parser.add_argument("--max-rps", type=float, default=None, help="Cap requests per second per host (default ~10; 0 = unlimited)")
    parser.add_argument("--max-workers", type=int, default=None, help="Override the concurrency pool size")
    parser.add_argument("--retries", type=int, default=None, help="Retries for dropped connections and 429/503 responses")
    parser.add_argument("--retry-backoff", type=float, default=None, help="Base backoff in seconds between retries, doubled each attempt")
    parser.add_argument("--timeout", type=float, default=None, help="Override GET/POST request timeout in seconds")
    parser.add_argument("--max-requests", type=int, default=None, metavar="N", help="Stop the scan after N requests have been sent (a hard ceiling on traffic)")
    parser.add_argument("--max-time", type=str, default=None, metavar="DURATION", help="Stop the scan after this long, e.g. 90, 30s, 15m, 2h")
    parser.add_argument("--proxy", type=str, default=None, help="Route all requests through this proxy, e.g. http://127.0.0.1:8080 (Burp/ZAP)")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification (needed for HTTPS through Burp)")

    # Request shaping
    parser.add_argument("-H", "--header", action="append", default=None, metavar="K:V", help="Extra header on every request. Repeatable")
    parser.add_argument("--cookie", action="append", default=None, metavar="K=V", help="Extra cookie on every request. Repeatable, or 'a=1; b=2'")
    parser.add_argument("--user-agent", type=str, default=None, help="Override the User-Agent sent on every request")

    # Auth
    parser.add_argument("-a", "--auth", action="store_true", help="Use if the app is behind a login page")
    parser.add_argument("-u", "--username", type=str, help="Login username")
    parser.add_argument("--password", type=str, help="Login password (prompted for if omitted, so it stays out of shell history)")
    parser.add_argument("-k", "--login-path", type=str, help="Login path or absolute URL")
    parser.add_argument("--login-field", type=str, help="Override the username field name (else auto-detected)")
    parser.add_argument("--password-field", type=str, help="Override the password field name (else auto-detected)")
    parser.add_argument("--submit-name", type=str, help="Override the login submit field name (else auto-detected)")

    # Output & behaviour
    parser.add_argument("--config", type=str, default=None, metavar="FILE", help="YAML file with settings that have no flag, laid out like config/defaults.yaml. Flags win over it")
    parser.add_argument("-R", "--report-all", action="store_true", default=False, help="Also show tentative findings in the console")
    parser.add_argument("-B", "--bail-on-hit", action="store_true", help="Stop a thread on its first confirmed hit")
    parser.add_argument("--no-redact", action="store_true", help="Keep Authorization/Cookie and similar credential headers in report files (redacted by default)")
    parser.add_argument("--out", type=str, default=None, metavar="DIR", help="Write a timestamped per-target report folder (JSON, SARIF, Markdown, HTML, log, request audit) under DIR")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose: show per-thread progress and the full crawl dump")
    parser.add_argument("--no-color", action="store_true", help="Disable coloured output")
    parser.add_argument("--no-progress", action="store_true", help="Disable the live progress bar")
    parser.add_argument("--resume", type=str, default=None, metavar="FILE", help="Skip requests already completed in an earlier run recorded in FILE, and record this run's to it")
    parser.add_argument("-y", "--yes", action="store_true", help="Skip the authorisation prompt for a public target (confirm you are authorised; for CI/scripted runs)")
    parser.add_argument("--dry-run", action="store_true", help="List what would be tested and send no requests")
    parser.add_argument("--no-banner", action="store_true", help="Do not print the banner")

    # Logging
    parser.add_argument("-L", "--log", action="store_true", help="Enable logging to a file")
    parser.add_argument("--log-level", default=None, choices=["DEBUG", "INFO", "WARNING", "ERROR"], help="Logging level (default INFO)")
    parser.add_argument("--log-file", default=None, help="Log file name. Default fuzzbucket.log")
    parser.add_argument("-J", "--log-json", action="store_true", help="Log as JSON")
    parser.add_argument("-C", "--log-console", action="store_true", help="Also log to the console")

    return parser


def _print_tampers() -> None:
    from ..mutators import list_tampers
    print("Available tamper transforms (--tamper name1,name2 ...):\n")
    width = max(len(n) for n, _ in list_tampers())
    for name, desc in list_tampers():
        print(f"  {name.ljust(width)}  {desc}")


def main() -> NoReturn:
    parser = build_parser()
    args = parser.parse_args()
    if args.list_tampers:
        _print_tampers()
        raise SystemExit(0)
    if not args.start_url and not args.request and not args.openapi:
        parser.error("a target URL is required (or use -r/--request with a request file, or --openapi with a spec)")
    raise SystemExit(run(args))


if __name__ == "__main__":
    main()
