import argparse

from ..core.controller import run
from .. import __version__

def buildParser():

    parser = argparse.ArgumentParser(prog="fuzzbucket",
                                     description="FuzzBucket - web vulnerability fuzzer (crawl, target, confirm)")

    parser.add_argument("--version", action="version", version=f"FuzzBucket {__version__}")
    parser.add_argument("start_url", nargs="?", help="The target URL (optional when -r/--request is given)")
    parser.add_argument("-r","--request", type=str, default=None, help="Raw HTTP request file to target (Burp 'Copy to file'), no crawl")
    parser.add_argument("--data", type=str, default=None, help="Request body to target, e.g. 'user=a&pass=b' (implies POST)")
    parser.add_argument("-X","--method", type=str, default=None, help="HTTP method for targeted mode (default GET, or POST with --data)")
    parser.add_argument("-p","--param", action="append", default=None, metavar="NAME", help="Only fuzz these params/fields. Repeatable or comma-separated")
    parser.add_argument("--ssl", action="store_true", help="Use https for a raw request file without an absolute URL")
    parser.add_argument("-c","--use-crawler", action="store_true", help="Use crawler to discover paths before fuzzing")
    parser.add_argument("-m","--crawler-mode", choices=["static", "dynamic", "both"], default="both",help="Crawling mode. Default = both")
    parser.add_argument("-n","--max-pages", type=int, default=50, help="Max pages to crawl")
    parser.add_argument("--rate-limit", type=float, default=None,help="Minimum delay in seconds between requests per host (crawl and fuzz). Default = config")
    parser.add_argument("--max-rps", type=float, default=None, help="Cap requests per second per host. Overrides --rate-limit if stricter")
    parser.add_argument("--max-workers", type=int, default=None, help="Override the concurrency pool size")
    parser.add_argument("--retries", type=int, default=None, help="Retries for dropped connections and 429/503 responses")
    parser.add_argument("--retry-backoff", type=float, default=None, help="Base backoff in seconds between retries, doubled each attempt")
    parser.add_argument("--timeout", type=float, default=None, help="Override GET/POST request timeout in seconds")
    parser.add_argument("--proxy", type=str, default=None, help="Route all requests through this proxy, e.g. http://127.0.0.1:8080 (Burp/ZAP)")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification (needed for HTTPS through Burp)")
    parser.add_argument("--user-agent", type=str, default=None, help="Override the User-Agent sent on every request")
    parser.add_argument("--header", action="append", default=None, metavar="K:V", help="Extra header sent on every request. Repeatable")
    parser.add_argument("--cookie", action="append", default=None, metavar="K=V", help="Extra cookie sent on every request. Repeatable")
    parser.add_argument("-H","--no-headless", action="store_true", help="Run browser in headless")
    parser.add_argument("-f","--fuzz-paths", action="store_true", help="Enable path traversal fuzzing")
    parser.add_argument("--fuzz-params", action="store_true", help="Enable parameter (traversal) fuzzing of query values")
    parser.add_argument("-x","--xss-params", action="store_true", help="Enable XSS parameter fuzzing. (requires FUZZ in url)")
    parser.add_argument("-F","--xss-forms", action="store_true", help="Enable XSS form fuzzing. (requires crawler to be used)")
    parser.add_argument("-S","--xss-stored", action="store_true",help="Enable stored XSS fuzzing. (requires crawler to be used)")
    parser.add_argument("-d","--xss-dom", action="store_true",help="Enable dom XSS fuzzing. (requires crawler and doesn't use wordlist")
    parser.add_argument("-s","--fuzz-sqli", action="store_true",help="Enable SQL injection fuzzing. (requires crawler to be used)")
    parser.add_argument("-b","--fuzz-sqli-b", action="store_true", help="Enable SQL Blind injection fuzzing. (requires crawler to be used)")
    parser.add_argument("-w","--wordlist", type=str, help="Path to payload wordlist for fuzzing")
    parser.add_argument("-wp","--pwordlist", type=str, help="Wordlist for path traversal and parameter fuzzing")
    parser.add_argument("-wx","--xwordlist", type=str, help="Wordlist for XSS fuzzing")
    parser.add_argument("-ws","--swordlist", type=str, help="Wordlist for SQLi fuzzing")
    parser.add_argument("-A","--all", action="store_true", help="Run all fuzzers ")
    parser.add_argument("--no-color", action="store_true", help="Disable coloured output")
    parser.add_argument("--no-progress", action="store_true", help="Disable the live progress bar")
    parser.add_argument("--no-banner", action="store_true", help="Do not print the ASCII banner")
    parser.add_argument("-o","--output-to-file", action="store_true", help="Save output to a file")
    parser.add_argument("-O", "--output-to-json", action="store_true", help="Save output to a json file")
    parser.add_argument("-l","--llm", type =str, help="Natural language prompt to filter the default wordlist using local ML")
    parser.add_argument("-a","--auth", action="store_true", help="Use if webapp is behind a login page")
    parser.add_argument("-u","--username", type=str, help="Username for Selenium/HTTP login")
    parser.add_argument("-pw","--password", type=str, help="Password for Selenium/HTTP login")
    parser.add_argument("-k","--login-path", type=str, help="Login path or absolute URL")
    parser.add_argument("--login-field", type=str, help="Override the username field name (else auto-detected)")
    parser.add_argument("--password-field", type=str, help="Override the password field name (else auto-detected)")
    parser.add_argument("--submit-name", type=str, help="Override the login submit field name (else auto-detected)")
    parser.add_argument("--fuzz-all-fields", action="store_true", help="Fuzz every field, ignore the skip list")
    parser.add_argument("--scope", action="append", default=None, metavar="REGEX", help="Allowlist: only touch URLs matching this host/regex. Repeatable")
    parser.add_argument("--exclude", action="append", default=None, metavar="REGEX", help="Extra denylist on top of the built-in one (logout/delete/reset/password/...). Repeatable")
    parser.add_argument("--allow", action="append", default=None, metavar="REGEX", help="Re-permit URLs the denylist would block. Repeatable")
    parser.add_argument("--safe", action="store_true", help="Never submit crawler-found POST forms unless --allow-ed")
    parser.add_argument("-R","--report-all", action="store_true", default=False, help="Include potential and path 'interesting' findings in the report.")
    parser.add_argument("-B", "--bail-on-hit", action="store_true", help="Stop fuzzing as soon as the first hit is detected.")
    parser.add_argument("-L", "--log", action="store_true", help="Enable logging")
    parser.add_argument("-ll", "--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING","ERROR"], help="Logging level")
    parser.add_argument("-lf", "--log-file", default="fuzzer.log", help="set the log file name. default fuzzer.log")
    parser.add_argument("-J", "--log-json", action="store_true", help="Log as JSON format")
    parser.add_argument("-C", "--log-console", action="store_true", help="Also log to console")

    return parser

def main():
    parser = buildParser()
    args = parser.parse_args()
    if not args.start_url and not args.request:
        parser.error("a target URL is required (or use -r/--request with a request file)")
    run(args)

if __name__ == "__main__":
    main()