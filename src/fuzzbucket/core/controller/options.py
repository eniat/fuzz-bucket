"""
    CLI options folded into the run: config overrides, header/cookie
    parsing, --checks expansion, password prompt, default wordlists, proxy
    preflight.
"""
import ipaddress
import logging
import socket
from base64 import b64encode
from urllib.parse import unquote, urlparse, urlsplit

from ... import __version__
from ...fuzzers import oob
from ...mutators import tampers

log = logging.getLogger(__name__)

def apply_overrides(cfg, args):
    """
        Fold CLI overrides into the run's config before any session is built.
        Mutates cfg in place so every module that already holds a reference
        sees it. run() resets cfg to defaults first, so nothing outlives a run.
    """
    rate = cfg.setdefault("rate", {})

    if getattr(args, "rate_limit", None) is not None:
        rate["min_interval_seconds"] = args.rate_limit
    if getattr(args, "max_rps", None) is not None:
        rate["max_rps"] = args.max_rps
    if getattr(args, "retries", None) is not None:
        rate["retries"] = args.retries
    if getattr(args, "retry_backoff", None) is not None:
        rate["retry_backoff_seconds"] = args.retry_backoff

    if getattr(args, "no_csrf_refresh", False):
        cfg.setdefault("csrf", {})["refresh"] = False

    if getattr(args, "max_workers", None):
        cfg["concurrency"]["max_workers"] = int(args.max_workers)
    if getattr(args, "timeout", None) is not None:
        # Every non-timing request honours --timeout: fuzzing, baselines and the
        # crawler. Blind-SQLi timing probes keep their own (longer) ceiling but
        # never less than --timeout.
        cfg["http"]["timeout_get_seconds"] = args.timeout
        cfg["http"]["timeout_post_seconds"] = args.timeout
        cfg["http"]["crawl_get"] = args.timeout
        cfg["http"]["crawl_post"] = args.timeout
    if getattr(args, "user_agent", None):
        cfg["http"]["user_agent"] = args.user_agent
    cfg["http"]["user_agent"] = str(cfg["http"].get("user_agent") or "FuzzBucket").replace("{version}", __version__)
    if getattr(args, "proxy", None):
        cfg["http"]["proxy"] = args.proxy
    if getattr(args, "insecure", False):
        cfg["http"]["verify_tls"] = False

    if getattr(args, "fuzz_all_fields", False):
        cfg["fuzz"]["fuzz_all_fields"] = True

    # Payload mutation (cfg is reset at the start of each run)
    tamper = split_params(getattr(args, "tamper", None)) or []
    expand = bool(getattr(args, "mutate", False))
    if tamper or expand:
        cfg["mutate"] = {
            "tamper": tamper,
            "expand": expand,
            "cap": int(getattr(args, "mutate_cap", 5000) or 5000),
        }
    else:
        cfg.pop("mutate", None)

    # Login field overrides, honoured by both HTTP and Selenium login
    sel_over = {}
    if getattr(args, "login_field", None):
        sel_over["username_field"] = args.login_field
    if getattr(args, "password_field", None):
        sel_over["password_field"] = args.password_field
    if getattr(args, "submit_name", None):
        sel_over["submit_name"] = args.submit_name
    if sel_over:
        cfg.setdefault("auth", {}).setdefault("selectors_override", {}).update(sel_over)


def parse_headers(items):
    """
        Parse repeated --header "Key: Value" into a dict
    """
    out = {}
    for raw in (items or []):
        key, sep, val = raw.partition(":")
        key = key.strip()
        # Dropping it would scan without the header the operator asked for
        if not sep or not key:
            raise ValueError(f"malformed --header {raw!r} (expected 'Key: Value')")
        out[key] = val.strip()
    return out


def login_from_url(args, headers):
    """
        Move a user:pass@ in the target URL into an Authorization header, the
        same request on the wire. Left in the URL it ends up in the console,
        the audit log and every report; the header is redacted there.
    """
    names = ["start_url", "base_url"]
    if not getattr(args, "base_url", None):
        names.append("openapi")
    for name in names:
        url = getattr(args, name, None) or ""
        if not url.lower().startswith(("http://", "https://")) or "@" not in urlparse(url).netloc:
            continue
        userinfo, host = urlparse(url).netloc.rsplit("@", 1)
        setattr(args, name, urlparse(url)._replace(netloc=host).geturl())
        if not any(k.lower() == "authorization" for k in headers):
            user, _, password = userinfo.partition(":")
            pair = f"{unquote(user)}:{unquote(password)}".encode()
            headers["Authorization"] = "Basic " + b64encode(pair).decode()
    return headers


def parse_cookies(items):
    """
        Parse repeated --cookie "name=value" into a dict. One can also hold a
        whole Cookie header, "a=1; b=2".
    """
    out = {}
    for raw in (items or []):
        parts = [part for part in raw.split(";") if part.strip()]
        for part in parts or [raw]:
            key, sep, val = part.partition("=")
            key = key.strip()
            if not sep or not key:
                raise ValueError(f"malformed --cookie {raw!r} (expected 'name=value')")
            out[key] = val.strip()
    return out


def preflight_proxy(app_ctx, args):
    """
        Quick reachability check for the proxy so misconfiguration fails loudly
        and early rather than as a wall of per-request errors.
    """
    proxy = app_ctx.cfg["http"].get("proxy")
    if not proxy:
        return True

    verify = app_ctx.cfg["http"].get("verify_tls", True)
    app_ctx.util.status(f"[*] Routing all requests through proxy {proxy}"
                       + ("" if verify else " (TLS verification disabled)"))

    # Only the proxy itself is contacted: the target has not been through the
    # scope gate yet, so nothing may be sent to it from here
    try:
        parts = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
        port = parts.port or {"http": 80, "https": 443}.get(parts.scheme, 1080)
        socket.create_connection((parts.hostname, port), timeout=app_ctx.cfg["http"]["timeout_get_seconds"]).close()
        return True
    except (OSError, ValueError, TypeError) as e:
        app_ctx.util.status(f"[!] Proxy pre-flight failed: {e.__class__.__name__}. "
                           "Check the proxy is running and the address is correct. Not starting the scan.")
        log.debug("Proxy preflight failed", exc_info=True)
        return False


_CHECK_FLAGS = ("fuzz_paths", "fuzz_params", "xss_params", "xss_forms",
                "xss_stored", "xss_dom", "fuzz_sqli", "fuzz_sqli_b",
                "fuzz_cmdi", "fuzz_ssti", "fuzz_redirect", "fuzz_crlf", "all")


def apply_checks(args):
    """
        Translate --checks tokens into the internal per-check booleans the
        phase builder reads. Front-end only; keeps the pipeline unchanged.
        Raises ValueError on an unknown token: a typo would skip that check.
    """
    for name in _CHECK_FLAGS:
        if not hasattr(args, name):
            setattr(args, name, False)

    raw = getattr(args, "checks", None)
    if not raw:
        return

    tokens = [t.strip().lower() for chunk in raw for t in chunk.split(",") if t.strip()]
    unknown = []
    for t in tokens:
        if t == "all":
            args.all = True
        elif t == "sqli":
            args.fuzz_sqli = True
        elif t in ("sqli-blind", "blind"):
            args.fuzz_sqli_b = True
        elif t == "xss":
            args.xss_params = True
            args.xss_forms = True
        elif t in ("xss-stored", "stored"):
            args.xss_stored = True
        elif t in ("xss-dom", "dom"):
            args.xss_dom = True
        elif t == "traversal":
            args.fuzz_paths = True
        elif t in ("traversal-params", "param-traversal"):
            args.fuzz_params = True
        elif t in ("cmdi", "cmd", "command"):
            args.fuzz_cmdi = True
        elif t == "ssti":
            args.fuzz_ssti = True
        elif t in ("redirect", "open-redirect", "openredirect"):
            args.fuzz_redirect = True
        elif t == "crlf":
            args.fuzz_crlf = True
        else:
            unknown.append(t)
    if unknown:
        raise ValueError(f"unknown --checks value(s): {', '.join(unknown)}")


def check_names(args):
    """
        Refuse --tamper and --oob-classes names that do not exist. A typo used
        to be skipped, so the scan ran without the transform or the payloads.
    """
    known = {
        "--tamper": ("tamper", tampers.TAMPERS),
        "--oob-classes": ("oob_classes", oob.CLASSES),
    }
    for flag, (attr, names) in known.items():
        unknown = [n for n in split_params(getattr(args, attr, None)) or [] if n not in names]
        if unknown:
            raise ValueError(f"unknown {flag} value(s): {', '.join(unknown)} (known: {', '.join(names)})")


_PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


def is_local_host(host):
    """
        A loopback, .localhost/.local or RFC1918 private address: a lab or
        internal target that does not need the authorisation prompt.
    """
    host = (host or "").lower().strip("[]").rstrip(".")
    # The cloud metadata service hands out credentials: never a lab target
    if host == "metadata.google.internal":
        return False
    if host in ("", "localhost") or host.endswith((".localhost", ".local", ".internal", ".test")):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False        # a name such as 10.example.com, not an address
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_loopback or any(ip in net for net in _PRIVATE_NETS if net.version == ip.version)


def hosts_needing_authorisation(args):
    """
        The public hosts a run would send real traffic to (target, --base-url,
        an --openapi URL), so the operator can confirm they are in scope.
    """
    from urllib.parse import urlparse
    seen = []
    for url in (getattr(args, "start_url", None), getattr(args, "base_url", None),
                getattr(args, "openapi", None)):
        if not url or not str(url).lower().startswith(("http://", "https://")):
            continue
        host = (urlparse(url).hostname or "").lower()
        if host and not is_local_host(host) and host not in seen:
            seen.append(host)
    return seen


def parse_duration(text):
    """
        Seconds from "90", "30s", "15m", "2h". Raises ValueError on anything
        else so a typo stops the run instead of being read as 0 (no limit).
    """
    if text is None:
        return 0.0
    raw = str(text).strip().lower()
    units = {"s": 1, "m": 60, "h": 3600}
    unit = units.get(raw[-1:], 1) if raw and raw[-1] in units else 1
    number = raw[:-1] if raw and raw[-1] in units else raw
    try:
        seconds = float(number) * unit
    except ValueError:
        raise ValueError(f"--max-time {text!r} is not a duration (try 90, 30s, 15m, 2h)") from None
    if seconds < 0:
        raise ValueError("--max-time cannot be negative")
    return seconds


def check_target(args):
    """
        Refuse a run that cannot send what was asked: a target without
        http(s)://, or --auth with half its credentials. Both used to end as a
        clean scan with nothing sent.
    """
    urls = [("--base-url", getattr(args, "base_url", None))]
    if not getattr(args, "openapi", None):
        urls.append(("target", args.start_url))
    for name, url in urls:
        if not url:
            continue
        parts = urlparse(url)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValueError(f"{name} {url!r} is not a full URL (expected http://host/... or https://host/...)")

    if getattr(args, "auth", False) and not (getattr(args, "username", None) and getattr(args, "password", None)):
        raise ValueError("--auth needs --username and --password")
    if getattr(args, "use_crawler", False) and getattr(args, "param", None):
        raise ValueError("-p/--param narrows a targeted run and has no effect with --use-crawler; drop one of them")


def prompt_password(args):
    """
        Prompt for the login password if auth is on and it was not given, so
        client credentials stay out of shell history and the process list.
    """
    if getattr(args, "auth", False) and getattr(args, "username", None) and not getattr(args, "password", None):
        import sys
        if sys.stdin.isatty():
            import getpass
            try:
                args.password = getpass.getpass(f"Password for {args.username}: ")
            except Exception:
                pass


def wordlist_defaults(args):
    """
        Wordlist flags are optional overrides: default to the bundled starter
        lists so a check always has payloads to send.
    """
    if getattr(args, "wordlist", None):
        return
    if not getattr(args, "swordlist", None):
        args.swordlist = "sqli"
    if not getattr(args, "xwordlist", None):
        args.xwordlist = "xss"
    if not getattr(args, "pwordlist", None):
        args.pwordlist = "lfi"


def split_params(value):
    if not value:
        return None
    out = []
    for chunk in value:
        out.extend(p.strip() for p in chunk.split(",") if p.strip())
    return out or None
