"""
    CLI options folded into the run: config overrides, header/cookie
    parsing, --checks expansion, password prompt, default wordlists, proxy
    preflight.
"""
import logging

from ... import __version__
from ...runtime import throttle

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
        if ":" not in raw:
            log.warning("Ignoring malformed --header (expected 'Key: Value'): %s", raw)
            continue
        key, _, val = raw.partition(":")
        key = key.strip()
        if key:
            out[key] = val.strip()
    return out


def parse_cookies(items):
    """
        Parse repeated --cookie "name=value" into a dict
    """
    out = {}
    for raw in (items or []):
        if "=" not in raw:
            log.warning("Ignoring malformed --cookie (expected 'name=value'): %s", raw)
            continue
        key, _, val = raw.partition("=")
        key = key.strip()
        if key:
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

    sess = throttle.build_session()
    try:
        sess.get(args.start_url, timeout=app_ctx.cfg["http"]["timeout_get_seconds"])
        return True
    except Exception as e:
        app_ctx.util.status(f"[!] Proxy pre-flight to {args.start_url} failed: {e.__class__.__name__}. "
                           "Check the proxy is running and the address is correct"
                           + ("" if not verify else ", or pass --insecure for HTTPS through Burp")
                           + ". Not starting the scan.")
        log.debug("Proxy preflight failed", exc_info=True)
        return False
    finally:
        try:
            sess.close()
        except Exception:
            pass


_CHECK_FLAGS = ("fuzz_paths", "fuzz_params", "xss_params", "xss_forms",
                "xss_stored", "xss_dom", "fuzz_sqli", "fuzz_sqli_b",
                "fuzz_cmdi", "fuzz_ssti", "fuzz_redirect", "fuzz_crlf", "all")


def apply_checks(args):
    """
        Translate --checks tokens into the internal per-check booleans the
        phase builder reads. Front-end only; keeps the pipeline unchanged.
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
        log.warning("Unknown --checks token(s) ignored: %s", ", ".join(unknown))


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
