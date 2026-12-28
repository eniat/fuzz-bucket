"""
    Tests for endpoint coverage: picking traversal
    next to another check must not cut that check to one page per directory.
"""
from types import SimpleNamespace

import pytest

from fuzzbucket.core import controller
from fuzzbucket.phases.endpoints import EndpointsPhase
from fuzzbucket.phases.fuzzer_phases import PhaseContext
from fuzzbucket.runtime import engine

PAGES = [{"url": f"http://t.test/app/{name}.php", "params": ["id"]} for name in ("a", "b", "c")]


@pytest.mark.parametrize("paths", [True, False])
def test_traversal_does_not_drop_pages_from_the_other_checks(paths, tmp_path, monkeypatch):
    words = tmp_path / "w.txt"
    words.write_text("x\n")
    ran = []

    def create(kind, base_url, **kw):
        return SimpleNamespace(run=lambda *a, **k: ran.append((kind, base_url.split("?")[0])) or [],
                               vulnerable_paths={}, interesting200=[], interesting=[])

    ctx = controller.build_ctx(SimpleNamespace())
    ctx.fuzz = SimpleNamespace(create=create)
    ctx.auth = SimpleNamespace(build_sessions=lambda *a, **k: [])
    monkeypatch.setattr(ctx.util, "status", lambda *a: None)
    args = SimpleNamespace(bail_on_hit=False, auth=False, username=None, password=None, start_url="http://t.test/",
                           login_path=None)
    phase = EndpointsPhase(run_paths=paths, run_params=True, run_xss_params=True, run_sqli=True, run_sqli_b=True,
                           wordlist_paths_params=str(words), wordlist_xss=str(words), wordlist_sqli=str(words))
    with engine.activate():
        shared = PhaseContext(args=args, cfg=ctx.cfg, endpoints=PAGES, forms=[],
                              base_url="http://t.test/", shared={}, log=None, runtime=ctx)
        phase.prepare(shared)
        phase.run(shared)

    for kind in ("param", "xss_param", "sqli_param", "sqli_blind"):
        assert sorted(url for k, url in ran if k == kind) == [p["url"] for p in PAGES]
    # the directory is still fuzzed from one page only
    assert len({url for k, url in ran if k == "path"}) == (1 if paths else 0)
