"""
    The options of a run, typed. The parser fills one in, so a misspelled option
    in the code is an error for mypy and at run time, not a quiet None.
"""
import copy
from dataclasses import dataclass, fields
from typing import Any


@dataclass
class Options:
    """
        One field per command line option (core/cli.py), under the name argparse
        gives it and with the same default, then the switches --checks turns on.
    """
    start_url: str = ""
    checks: list[str] | None = None

    # Targeting
    request: str | None = None
    data: str | None = None
    method: str | None = None
    param: list[str] | None = None
    ssl: bool = False
    inject_header: list[str] | None = None
    inject_cookie: list[str] | None = None
    openapi: str | None = None
    base_url: str | None = None
    openapi_methods: str | None = None

    # Crawling
    use_crawler: bool = False
    mine: bool = False
    mine_cap: int | None = None
    crawler_mode: str | None = None
    max_pages: int | None = None
    no_headless: bool = False

    # Scope and safety
    scope: list[str] | None = None
    browser_host: list[str] | None = None
    exclude: list[str] | None = None
    allow: list[str] | None = None
    safe: bool = False
    no_csrf_refresh: bool = False

    # Payloads
    wordlist: str | None = None
    pwordlist: str | None = None
    xwordlist: str | None = None
    swordlist: str | None = None
    fuzz_all_fields: bool = False
    mutate: bool = False
    tamper: list[str] | None = None
    mutate_cap: int | None = None
    list_tampers: bool = False
    oob_host: str | None = None
    oob_poll: str | None = None
    oob_classes: list[str] | None = None

    # Traffic
    rate_limit: float | None = None
    max_rps: float | None = None
    max_workers: int | None = None
    retries: int | None = None
    retry_backoff: float | None = None
    timeout: float | None = None
    max_requests: int | None = None
    max_time: str | None = None
    proxy: str | None = None
    insecure: bool = False
    header: list[str] | None = None
    cookie: list[str] | None = None
    user_agent: str | None = None

    # Login
    auth: bool = False
    username: str | None = None
    password: str | None = None
    login_path: str | None = None
    login_field: str | None = None
    password_field: str | None = None
    submit_name: str | None = None

    # Output
    config: str | None = None
    report_all: bool = False
    bail_on_hit: bool = False
    no_redact: bool = False
    out: str | None = None
    verbose: bool = False
    no_color: bool = False
    no_progress: bool = False
    resume: str | None = None
    yes: bool = False
    dry_run: bool = False
    no_banner: bool = False
    log: bool = False
    log_level: str | None = None
    log_file: str | None = None
    log_json: bool = False
    log_console: bool = False

    # Set by apply_checks()
    all: bool = False
    fuzz_sqli: bool = False
    fuzz_sqli_b: bool = False
    xss_params: bool = False
    xss_forms: bool = False
    xss_stored: bool = False
    xss_dom: bool = False
    fuzz_paths: bool = False
    fuzz_params: bool = False
    fuzz_cmdi: bool = False
    fuzz_ssti: bool = False
    fuzz_redirect: bool = False
    fuzz_crlf: bool = False

    @classmethod
    def of(cls, args: Any) -> "Options":
        """
            A copy of the options for one run. Also takes any other object that
            has some of them, as a caller of run() may hand in.
        """
        if isinstance(args, cls):
            return copy.copy(args)
        given = {f.name: getattr(args, f.name) for f in fields(cls) if getattr(args, f.name, None) is not None}
        return cls(**given)
