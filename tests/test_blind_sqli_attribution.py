from types import SimpleNamespace

from fuzzbucket.core import controller
from fuzzbucket.fuzzers.sql_iblind import BlindSQLiFuzzer


def test_boolean_blind_probes_one_parameter_at_a_time(monkeypatch):
    ctx = controller.build_ctx(SimpleNamespace())
    ctx.base.sqli_baseline = lambda *a, **k: ("baseline", 200)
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
