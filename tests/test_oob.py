"""
    Tests for out-of-band (OOB) detection: payload generation and the
    correlation loop (fire callbacks, then confirm which tokens were seen).
"""
from fuzzbucket.fuzzers import oob
from fuzzbucket.fuzzers.active_checks import InjectionPoint


def test_mint_token_unique_and_dns_safe():
    a, b = oob.mint_token(), oob.mint_token()
    assert a != b
    assert a.replace("fz", "").isalnum()


def test_oob_payloads_cover_requested_classes():
    pays = oob.oob_payloads("t.example.com", classes=["cmdi"])
    assert pays and all(c == "cmdi" for c, _ in pays)
    assert any("nslookup t.example.com" in p for _, p in pays)

    allp = oob.oob_payloads("t.example.com")
    classes = {c for c, _ in allp}
    assert classes == {"cmdi", "ssrf", "sqli"}
    assert any("http://t.example.com/" == p for _, p in allp)         # ssrf
    assert any("LOAD_FILE" in p for _, p in allp)                     # sqli


def test_run_oob_no_poll_sends_and_records_no_findings():
    sent = []
    def handler(value, allow_redirects=True):
        sent.append(value)
        return None
    point = InjectionPoint(send=handler, param="host", method="GET", url="http://t/ping")

    findings, corr = oob.run_oob([point], "oob.example", client=oob.NullOOBClient())
    assert findings == []
    # every payload was sent, and the correlation map has one row each
    assert len(corr) == len(sent)
    assert all(r["param"] == "host" for r in corr)
    # each fqdn is token.host and appears in its payload
    for r in corr:
        assert r["fqdn"].endswith(".oob.example")
        assert r["token"] in r["fqdn"]


class _VulnServer:
    """A fake target that 'resolves' any fqdn it is told to, recording the token."""
    def __init__(self):
        self.seen = set()

    def send(self, value, allow_redirects=True):
        import re
        for m in re.finditer(r"fz[0-9a-f]{12}", value):
            self.seen.add(m.group(0))
        return None


class _Collaborator:
    def __init__(self, server):
        self.server = server

    def poll(self):
        # the collaborator reports the tokens the server reached out with
        return set(self.server.seen)


def test_run_oob_confirms_tokens_the_collaborator_saw():
    server = _VulnServer()
    point = InjectionPoint(send=server.send, param="host", method="GET", url="http://t/ping")
    client = _Collaborator(server)

    findings, corr = oob.run_oob([point], "oob.example", client=client, classes=["cmdi"])
    assert findings, "expected confirmed OOB findings once the collaborator saw the tokens"
    f = findings[0]
    assert f.type == "oob"
    assert f.confidence == "confirmed"
    assert f.param == "host"
    assert f.evidence and f.evidence.get("oob_host") == "oob.example"


def test_run_oob_only_confirms_seen_tokens():
    # server only resolves cmdi nslookup payloads, not ssrf URLs
    class Picky:
        def __init__(self):
            self.seen = set()
        def send(self, value, allow_redirects=True):
            import re
            if "nslookup" in value:
                for m in re.finditer(r"fz[0-9a-f]{12}", value):
                    self.seen.add(m.group(0))
            return None
    s = Picky()
    point = InjectionPoint(send=s.send, param="q", method="GET", url="http://t/x")
    findings, corr = oob.run_oob([point], "oob.example",
                                 client=type("C", (), {"poll": lambda self: s.seen})())
    # confirmed findings only for the nslookup (cmdi) tokens
    assert findings
    assert all(f.indicator.startswith("oob_callback (cmdi)") for f in findings)


def test_a_callback_in_mixed_case_is_still_seen():
    server = _VulnServer()
    point = InjectionPoint(send=server.send, param="host", method="GET", url="http://t/ping")

    class Resolver:
        def poll(self):
            return " ".join(f"{t.swapcase()}.OOB.example" for t in server.seen)

    findings, corr = oob.run_oob([point], "oob.example", client=Resolver(), classes=["cmdi"])
    assert len(findings) == len(corr) > 0
