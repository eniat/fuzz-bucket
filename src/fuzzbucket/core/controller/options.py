"""
    CLI options folded into the run: config overrides, header/cookie
    parsing, --checks expansion, password prompt, default wordlists, proxy
    preflight.
"""
from __future__ import annotations

import ipaddress
import logging
import math
import re
import socket
from base64 import b64encode
from collections.abc import Callable
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urljoin, urlparse, urlsplit

from ... import __version__
from ...fuzzers import oob
from ...mutators import tampers
from ...runtime import engine
from ...runtime.context import AppContext, Config
from ..openapi import host_is_expected
from ..run_options import Options

if TYPE_CHECKING:
    from ...core.scope import Scope

log = logging.getLogger(__name__)

# Options that replace one value of the config when they are given
_OVERRIDES = {
    "rate_limit": [("rate", "min_interval_seconds")],
    "max_rps": [("rate", "max_rps")],
    "retries": [("rate", "retries")],
    "retry_backoff": [("rate", "retry_backoff_seconds")],
    "max_workers": [("concurrency", "max_workers")],
    "max_pages": [("crawler", "max_pages_default")],
    # Every non-timing request honours --timeout: fuzzing, baselines and the
    # crawler. Blind-SQLi timing probes keep their own (longer) ceiling but
    # never less than --timeout.
    "timeout": [("http", "timeout_get_seconds"), ("http", "timeout_post_seconds"),
                ("http", "crawl_get"), ("http", "crawl_post")],
    "user_agent": [("http", "user_agent")],
    "proxy": [("http", "proxy")],
}
# Switches, and what they set
_SWITCHES = {
    "no_csrf_refresh": ("csrf", "refresh", False),
    "no_headless": ("crawler", "headless_default", False),
    "insecure": ("http", "verify_tls", False),
    "fuzz_all_fields": ("fuzz", "fuzz_all_fields", True),
}
# 0 is a value for these, for the others it means "not given"
_ZERO_COUNTS = ("rate_limit", "max_rps", "retries", "retry_backoff", "timeout")


def apply_overrides(cfg: Config, args: Options) -> None:
    """
        Fold CLI overrides into the run's config before any session is built.
        Mutates cfg in place so every module that already holds a reference
        sees it. run() resets cfg to defaults first, so nothing outlives a run.
    """
    for option, places in _OVERRIDES.items():
        value = getattr(args, option)
        if value or (option in _ZERO_COUNTS and value is not None):
            for section, key in places:
                cfg.setdefault(section, {})[key] = value
    for option, (section, key, value) in _SWITCHES.items():
        if getattr(args, option):
            cfg.setdefault(section, {})[key] = value

    cfg["http"]["user_agent"] = str(cfg["http"].get("user_agent") or "FuzzBucket").replace("{version}", __version__)

    # Payload mutation (cfg is reset at the start of each run)
    tamper = split_params(args.tamper) or []
    cfg.pop("mutate", None)
    if tamper or args.mutate:
        cfg["mutate"] = {"tamper": tamper, "expand": bool(args.mutate), "cap": args.mutate_cap or 5000}

    # Login field overrides, honoured by both HTTP and Selenium login
    fields = {"username_field": args.login_field, "password_field": args.password_field, "submit_name": args.submit_name}
    fields = {k: v for k, v in fields.items() if v}
    if fields:
        cfg.setdefault("auth", {}).setdefault("selectors_override", {}).update(fields)


def parse_headers(items: list[str] | None) -> dict[str, str]:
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


def login_from_url(args: Options, headers: dict[str, str]) -> dict[str, str]:
    """
        Move a user:pass@ in the target URL into an Authorization header, the
        same request on the wire. Left in the URL it ends up in the console,
        the audit log and every report; the header is redacted there.
    """
    names = ["start_url", "base_url"]
    if not args.base_url:
        names.append("openapi")
    for name in names:
        url = getattr(args, name) or ""
        if not url.lower().startswith(("http://", "https://")) or "@" not in urlparse(url).netloc:
            continue
        userinfo, host = urlparse(url).netloc.rsplit("@", 1)
        setattr(args, name, urlparse(url)._replace(netloc=host).geturl())
        if not any(k.lower() == "authorization" for k in headers):
            user, _, password = userinfo.partition(":")
            pair = f"{unquote(user)}:{unquote(password)}".encode()
            headers["Authorization"] = "Basic " + b64encode(pair).decode()
    return headers


def parse_cookies(items: list[str] | None) -> dict[str, str]:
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


def preflight_proxy(app_ctx: AppContext, args: Options) -> bool:
    """
        Quick reachability check for the proxy so misconfiguration fails loudly
        and early rather than as a wall of per-request errors.
    """
    proxy = app_ctx.cfg["http"].get("proxy")
    if not proxy:
        return True

    verify = app_ctx.cfg["http"].get("verify_tls", True)
    # Not the user:password@ part, the console is what ends up in a screenshot
    app_ctx.util.status(f"[*] Routing all requests through proxy {proxy.rsplit('@', 1)[-1]}"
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


# What each --checks name turns on
_CHECKS = {
    "all": ("all",),
    "sqli": ("fuzz_sqli",),
    "sqli-blind": ("fuzz_sqli_b",), "blind": ("fuzz_sqli_b",),
    "xss": ("xss_params", "xss_forms"),
    "xss-stored": ("xss_stored",), "stored": ("xss_stored",),
    "xss-dom": ("xss_dom",), "dom": ("xss_dom",),
    "traversal": ("fuzz_paths",),
    "traversal-params": ("fuzz_params",), "param-traversal": ("fuzz_params",),
    "cmdi": ("fuzz_cmdi",), "cmd": ("fuzz_cmdi",), "command": ("fuzz_cmdi",),
    "ssti": ("fuzz_ssti",),
    "redirect": ("fuzz_redirect",), "open-redirect": ("fuzz_redirect",), "openredirect": ("fuzz_redirect",),
    "crlf": ("fuzz_crlf",),
}


def apply_checks(args: Options) -> None:
    """
        Translate --checks tokens into the internal per-check booleans the
        phase builder reads. Front-end only; keeps the pipeline unchanged.
        Raises ValueError on an unknown token: a typo would skip that check.
    """
    tokens = [t.lower() for t in split_params(args.checks) or []]
    for t in tokens:
        for option in _CHECKS.get(t, ()):
            setattr(args, option, True)
    unknown = [t for t in tokens if t not in _CHECKS]
    if unknown:
        raise ValueError(f"unknown --checks value(s): {', '.join(unknown)}")


def check_names(args: Options) -> None:
    """
        Refuse --tamper and --oob-classes names that do not exist. A typo used
        to be skipped, so the scan ran without the transform or the payloads.
    """
    known = {
        "--tamper": ("tamper", tampers.TAMPERS),
        "--oob-classes": ("oob_classes", oob.CLASSES),
    }
    for flag, (attr, names) in known.items():
        unknown = [n for n in split_params(getattr(args, attr)) or [] if n not in names]
        if unknown:
            raise ValueError(f"unknown {flag} value(s): {', '.join(unknown)} (known: {', '.join(names)})")


# The cloud metadata service hands out credentials: never a lab target, though
# these look like an internal name and a private address
_METADATA = {"metadata.google.internal", "instance-data.ec2.internal", "fd00:ec2::254"}
_PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


def is_local_host(host: str) -> bool:
    """
        A loopback, .localhost/.local or RFC1918 private address: a lab or
        internal target that does not need the authorisation prompt.
    """
    host = (host or "").lower().strip("[]").rstrip(".")
    if host in _METADATA:
        return False
    if host in ("", "localhost") or host.endswith((".localhost", ".local", ".internal", ".test")):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False        # a name such as 10.example.com, not an address
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if str(ip) in _METADATA:        # however it was written
        return False
    return ip.is_loopback or any(ip in net for net in _PRIVATE_NETS if net.version == ip.version)


def hosts_needing_authorisation(args: Options) -> list[str]:
    """
        The public hosts a run would send real traffic to (target, --base-url,
        an --openapi URL, a --login-path on another host), so the operator can
        confirm they are in scope.
    """
    from urllib.parse import urlparse
    seen = []
    for url in (args.start_url, args.base_url,
                args.openapi, login_url(args)):
        if not url or not str(url).lower().startswith(("http://", "https://")):
            continue
        host = (urlparse(url).hostname or "").lower()
        if host and not is_local_host(host) and host not in seen:
            seen.append(host)
    return seen


def check_request_host(args: Options, request_url: str) -> None:
    """
        Refuse -r next to a target on another host. The file's cookies and
        Authorization header go out with every request, so they would be handed
        to it, and dropping them would scan logged-out pages.
    """
    target = args.start_url
    if args.openapi:
        target = args.base_url or args.openapi
    theirs, ours = urlparse(target or "").hostname, urlparse(request_url).hostname
    if not theirs:
        raise ValueError("its cookies and headers need a known target: add --base-url")
    if theirs != ours:
        raise ValueError(f"it is for {ours}, but the target is {theirs}, which would get its cookies and headers")


def login_url(args: Options) -> str:
    """The login page --login-path names, or "" when no login is asked for."""
    path = args.login_path
    if not (args.auth and path):
        return ""
    return urljoin(args.base_url or args.start_url, path)


def check_login(args: Options, scope: Scope) -> None:
    """
        Refuse a --login-path on a host that is neither the target nor named
        by a --scope: the password would go to it.
    """
    url = login_url(args)
    host = (urlparse(url).hostname or "").lower()
    known = {scope.target_host, (urlparse(args.base_url or "").hostname or "").lower()}
    if args.openapi and host_is_expected(url, args.openapi):
        return
    if host and host not in known and not scope.names_host(url):
        raise ValueError(f"--login-path is on {host}, which is not the target. If you may send the login there, "
                         "name that host with --scope as well")


def check_limits(args: Options) -> None:
    """
        Refuse a number that means nothing. 0 and negative limits used to end up
        as "unlimited"; only --max-rps and --rate-limit document 0 as that. The
        others made every request fail, or tested nothing, and looked clean.
    """
    def check(flags: tuple[str, ...], allowed: Callable[[Any], bool], hint: str) -> None:
        for flag in flags:
            value = getattr(args, flag)
            if value is not None and not (math.isfinite(value) and allowed(value)):
                raise ValueError(f"--{flag.replace('_', '-')} {value} is not valid ({hint})")

    check(("max_requests", "max_pages", "max_workers", "mutate_cap", "mine_cap"), lambda n: n >= 1, "give 1 or more")
    check(("timeout",), lambda n: n > 0, "give more than 0 seconds")
    check(("max_rps", "rate_limit", "retries", "retry_backoff"), lambda n: n >= 0, "give 0 or more")


def parse_duration(text: str | None) -> float:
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
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError(f"--max-time {text!r} is not a limit (give more than 0, or leave it out)")
    return seconds


_REQUEST = {"--data": "data", "-X/--method": "method"}
_INJECT = {"--inject-header": "inject_header", "--inject-cookie": "inject_cookie"}
_CRAWL = {"--mine": "mine", "-m/--crawler-mode": "crawler_mode", "-n/--max-pages": "max_pages"}
_WORDS = {"-w/--wordlist": "wordlist", "--mutate": "mutate", "--tamper": "tamper"}
_LOG = {"--log-level": "log_level", "--log-file": "log_file", "-J/--log-json": "log_json",
        "-C/--log-console": "log_console"}
_LOGIN = {"-u/--username": "username", "--password": "password", "-k/--login-path": "login_path",
          "--login-field": "login_field", "--password-field": "password_field", "--submit-name": "submit_name"}


def option_rules(args: Options) -> list[tuple[dict[str, str], bool, str]]:
    """
        (options, whether this run would ignore them, why) of every option that
        depends on another one. An ignored option is a scan that did less than
        was asked and still looked clean, so check_options() refuses it. One
        that works in every run is listed in tests/test_option_rules.py.
    """
    crawl, api, raw = args.use_crawler, bool(args.openapi), bool(args.request)
    marker = not crawl and not api and "FUZZ" in args.start_url
    checks = any(getattr(args, name) for name in _CHECK_FLAGS)
    chrome = args.xss_dom or args.all or (crawl and args.crawler_mode != "static")
    # The checks that take a wordlist, the others bring their own payloads
    sqli = args.fuzz_sqli or args.fuzz_sqli_b or args.all
    xss = args.xss_params or args.xss_forms or args.xss_stored or args.all
    paths = args.fuzz_paths or args.fuzz_params or args.all
    return [
        ({**_REQUEST, "-c/--use-crawler": "use_crawler", **_CRAWL}, api,
         "no effect with --openapi, the spec names the requests"),
        ({"the target URL": "start_url"}, api,
         "--openapi takes the address of the API from --base-url"),
        ({"-p/--param": "param", **_REQUEST, **_INJECT}, crawl and not api,
         "only for a targeted run, no effect with --use-crawler. Test that request in a run of its own"),
        ({"-p/--param": "param", **_REQUEST}, marker, "no effect with a FUZZ marker in the URL"),
        (_REQUEST, raw and not marker, "the -r file already says what to send"),
        ({"--ssl": "ssl"}, not raw, "only for a -r file. Write https:// in the URL"),
        (_CRAWL, not crawl, "needs --use-crawler"),
        ({"--mine": "mine"}, not checks, "needs --checks, a crawl on its own does not mine"),
        ({"--mine-cap": "mine_cap"}, not args.mine, "needs --mine"),
        ({"--base-url": "base_url", "--openapi-methods": "openapi_methods"}, not api, "needs --openapi"),
        ({"--oob-poll": "oob_poll", "--oob-classes": "oob_classes"}, not args.oob_host, "needs --oob-host"),
        (_LOGIN, not args.auth, "needs --auth"),
        ({"--browser-host": "browser_host", "--no-headless": "no_headless"}, not chrome,
         "needs xss-dom or the dynamic crawler"),
        ({"--swordlist": "swordlist"}, not sqli, "needs sqli or sqli-blind"),
        ({"--xwordlist": "xwordlist"}, not xss, "needs xss or xss-stored"),
        ({"--pwordlist": "pwordlist"}, not paths, "needs traversal or traversal-params"),
        (_WORDS, not (sqli or xss or paths), "none of the checks uses a wordlist"),
        ({"--mutate-cap": "mutate_cap"}, not (args.mutate or args.tamper), "needs --mutate or --tamper"),
        (_LOG, not args.log, "needs --log"),
    ]


def check_options(args: Options) -> None:
    """
        Refuse an option this run would ignore.
    """
    unset = Options()
    for options, ignored, why in option_rules(args):
        given = [flag for flag, attr in options.items()
                 if getattr(args, attr) != getattr(unset, attr)]
        if ignored and given:
            raise ValueError(f"{', '.join(given)}: {why}")


def check_marker_file(args: Options) -> None:
    """
        A -r file whose URL has a FUZZ marker is a marker run, which only sends
        a GET. The file is read after check_options(), so it is checked here.
    """
    spec = engine.current().request_spec
    if args.use_crawler or args.openapi or "FUZZ" not in args.start_url:
        return
    if args.param:
        raise ValueError("-p/--param: no effect with a FUZZ marker in the URL")
    if spec is not None and (spec.method != "GET" or spec.body_values or spec.json_body is not None):
        raise ValueError(f"The -r file is a {spec.method} with a FUZZ marker in its URL, which is only tested as a GET "
                         "without a body. Take the marker out to test the parameters")


def check_target(args: Options) -> None:
    """
        Refuse a run that cannot send what was asked: a target without
        http(s)://, or --auth with half its credentials. Both used to end as a
        clean scan with nothing sent.
    """
    urls = [("--base-url", args.base_url)]
    if not args.openapi:
        urls.append(("target", args.start_url))
    for name, url in urls:
        if not url:
            continue
        parts = urlparse(url)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValueError(f"{name} {url!r} is not a full URL (expected http://host/... or https://host/...)")

    if args.auth and not (args.username and args.password):
        raise ValueError("--auth needs --username and --password")


def browser_hosts(args: Options) -> set[str]:
    """
        The hosts of --browser-host. Raises ValueError on one that is no plain
        host name: it would match nothing, and the pages would stay broken.
    """
    hosts = {host.strip().lower() for host in args.browser_host or []}
    wrong = sorted(host for host in hosts if not re.fullmatch(r"[\w.-]+", host))
    if wrong:
        raise ValueError(f"--browser-host {', '.join(map(repr, wrong))}: give a host name only, such as cdn.example.com")
    return hosts


def prompt_password(args: Options) -> None:
    """
        Prompt for the login password if auth is on and it was not given, so
        client credentials stay out of shell history and the process list.
    """
    if args.auth and args.username and not args.password:
        import sys
        if sys.stdin.isatty():
            import getpass
            try:
                args.password = getpass.getpass(f"Password for {args.username}: ")
            except (EOFError, KeyboardInterrupt):
                pass        # no password: check_target() then refuses to start


def wordlist_defaults(args: Options) -> None:
    """
        Wordlist flags are optional overrides: default to the bundled starter
        lists so a check always has payloads to send.
    """
    if args.wordlist:
        return
    if not args.swordlist:
        args.swordlist = "sqli"
    if not args.xwordlist:
        args.xwordlist = "xss"
    if not args.pwordlist:
        args.pwordlist = "lfi"


def split_params(value: list[str] | None) -> list[str] | None:
    if not value:
        return None
    out: list[str] = []
    for chunk in value:
        out.extend(p.strip() for p in chunk.split(",") if p.strip())
    return out or None
