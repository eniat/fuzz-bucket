"""
    The scan controller, split by concern:

    orchestrate  run(): context, crawl, phases, extra checks, report
    gates        what has to be true before anything is sent
    plan         which checks and crawler run, notices, --dry-run
    phase_runner the fuzzing phases over a set of endpoints and forms
    marker       a single point marked with FUZZ in the URL
    options      CLI options folded into the run (overrides, --checks, wordlists)
    targeted     targeted mode: JSON bodies, header/cookie injection, active/OOB
    active       active checks and OOB over injection points (both modes)
    discovery    --mine parameter and endpoint mining
"""
from .options import apply_checks, apply_overrides, parse_cookies, parse_headers
from .orchestrate import build_ctx, run
from .phase_runner import run_phases

__all__ = ["apply_checks", "apply_overrides", "build_ctx", "parse_cookies",
           "parse_headers", "run", "run_phases"]
