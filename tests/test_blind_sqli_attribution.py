from types import SimpleNamespace

from fuzzbucket.core import controller
from fuzzbucket.fuzzers.sql_iblind import BlindSQLiFuzzer
from offline import select


def test_boolean_blind_probes_one_parameter_at_a_time(monkeypatch):
    ctx = controller.build_ctx(SimpleNamespace())
    ctx.base = SimpleNamespace(sqli_baseline=lambda *a, **k: ("baseline", 200))
    fuzzer = BlindSQLiFuzzer("http://app.test/", ctx=ctx, cfg=ctx.cfg)
    captured = {}

    def capture(batch, concurrency=1):
        captured["batch"] = batch
        return []

    monkeypatch.setattr(fuzzer, "run_batch", capture)
    forms = [{
        "url": "http://app.test/search", "method": "GET",
        "form_fields": ["id", "category"],
        "values": {"id": "42", "category": "books"},
    }]
    fuzzer.run({"forms": forms})

    batch = captured["batch"]
    assert batch
    # Each true/false pair must mutate exactly one candidate parameter.
    for _method, _url, kwargs, meta in batch:
        params = kwargs.get("params") or kwargs.get("data")
        target = meta["target"]
        assert target in {"id", "category"}
        other = "category" if target == "id" else "id"
        assert params[other] == ("books" if other == "category" else "42")
        assert params[target] != ("books" if target == "category" else "42")
    assert {meta["target"] for *_rest, meta in batch} == {"id", "category"}


def _boolean_run(monkeypatch, pages):
    """Run only the boolean part, answering each true/false condition from pages(cond)"""
    ctx = controller.build_ctx(SimpleNamespace())
    ctx.base = SimpleNamespace(sqli_baseline=lambda *a, **k: ("baseline", 200))
    fuzzer = BlindSQLiFuzzer("http://app.test/", ctx=ctx, cfg=ctx.cfg)
    monkeypatch.setattr(fuzzer, "send_request", lambda method, url, **kw: SimpleNamespace(
        text=pages(kw["params"]["id"]), status_code=200, url=url, headers={}))
    return fuzzer.run({"forms": [{"url": "http://app.test/s", "method": "GET", "form_fields": ["id"]}]})


def test_boolean_hit_that_repeats_is_kept(monkeypatch):
    found = _boolean_run(monkeypatch, lambda v: "welcome back, order found" + " item" * 9 if select(f"id={v}")
                         else "sorry, order not found")
    assert found and all(f.confidence is None for f in found)


def test_boolean_hit_that_does_not_repeat_is_tentative(monkeypatch):
    # A rotating banner lines up with the conditions once, then moves on
    seen = set()

    def pages(value):
        first = value not in seen
        seen.add(value)
        return "welcome, order found" if first == ("1=1" in value or "2>1" in value) else "order not found, failed again"

    found = _boolean_run(monkeypatch, pages)
    assert found and all(f.confidence == "tentative" for f in found)
