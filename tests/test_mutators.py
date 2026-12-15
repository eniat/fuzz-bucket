"""
    Tests for the payload mutation engine (mutators/).
"""
import pytest

from fuzzbucket import mutators
from fuzzbucket.core import utility
from fuzzbucket.mutators import tampers

# --- individual transforms -------------------------------------------------

def test_urlencode_encodes_reserved():
    assert tampers.urlencode("' OR 1=1--") == "%27%20OR%201%3D1--"


def test_doubleurlencode_is_urlencode_twice():
    once = tampers.urlencode("<script>")
    assert tampers.doubleurlencode("<script>") == tampers.urlencode(once)


def test_charencode_encodes_every_byte():
    out = tampers.charencode("AB")
    assert out == "%41%42"


def test_htmlencode_decimal_entities():
    assert tampers.htmlencode("<>") == "&#60;&#62;"


def test_htmlencodehex_entities():
    assert tampers.htmlencodehex("<") == "&#x3c;"


def test_space2comment_collapses_runs():
    assert tampers.space2comment("UNION  SELECT") == "UNION/**/SELECT"


def test_space2newline_and_tab():
    assert tampers.space2newline("a b") == "a%0ab"
    assert tampers.space2tab("a b") == "a%09b"


def test_inlinecomment_only_between_keywords():
    assert tampers.inlinecomment("UNION SELECT 1") == "UNION/**/SELECT 1"
    # a lone keyword followed by a non-keyword is left alone
    assert tampers.inlinecomment("SELECT col") == "SELECT col"


def test_equaltolike():
    assert tampers.equaltolike("id=1") == "id LIKE 1"


def test_appendnull():
    assert tampers.appendnull("../../etc/passwd") == "../../etc/passwd%00"


def test_versionedcomment_wraps_keywords():
    assert tampers.versionedcomment("SELECT 1") == "/*!SELECT*/ 1"


def test_uppercase_lowercase():
    assert tampers.uppercase("SeLeCt") == "SELECT"
    assert tampers.lowercase("SeLeCt") == "select"


def test_randomcase_preserves_payload_ignoring_case():
    src = "UNION select 1"
    out = tampers.randomcase(src)
    assert out.upper() == src.upper()
    assert out != src or True  # non-deterministic; just assert shape above


# --- chaining & expansion --------------------------------------------------

def test_apply_chain_order_matters():
    # space2comment then urlencode encodes the comment slashes
    chained = mutators.apply_chain("a b", ["space2comment", "urlencode"])
    assert chained == "a%2F%2A%2A%2Fb"


def test_apply_chain_skips_unknown(caplog):
    assert mutators.apply_chain("x", ["nope", "uppercase"]) == "X"


def test_expand_payload_keeps_original_first_and_dedupes():
    out = mutators.expand_payload("abc", ["uppercase", "uppercase"])
    assert out[0] == "abc"
    assert "ABC" in out
    # the duplicate uppercase only appears once
    assert out.count("ABC") == 1


def test_mutate_wordlist_expand_grows_list():
    words = ["<x>", "'a"]
    out = mutators.mutate_wordlist(words, expand=True)
    # originals survive
    assert "<x>" in out and "'a" in out
    # and at least one encoded variant appears
    assert any("%" in w or "&#" in w for w in out)


def test_mutate_wordlist_tamper_replaces():
    out = mutators.mutate_wordlist(["a b"], tamper=["space2plus"])
    assert out == ["a+b"]


def test_mutate_wordlist_noop_without_config():
    words = ["a", "b"]
    assert mutators.mutate_wordlist(words) == words


def test_mutate_wordlist_cap():
    words = [str(i) for i in range(100)]
    out = mutators.mutate_wordlist(words, expand=True, cap=10)
    assert len(out) == 10


def test_mutate_wordlist_dedupes_across_seeds():
    # two seeds that collapse to the same tampered value
    out = mutators.mutate_wordlist(["A", "a"], tamper=["uppercase"])
    assert out == ["A"]


# --- wiring through load_wordlist ------------------------------------------

@pytest.fixture
def _clear_mutate():
    cfg = utility.get_cfg()
    saved = cfg.get("mutate")
    cfg.pop("mutate", None)
    yield cfg
    if saved is None:
        cfg.pop("mutate", None)
    else:
        cfg["mutate"] = saved


def test_loadwordlist_applies_mutation(_clear_mutate):
    _clear_mutate["mutate"] = {"tamper": ["space2plus"], "expand": False, "cap": 5000}
    assert utility.load_wordlist(["a b", "c d"]) == ["a+b", "c+d"]


def test_loadwordlist_noop_when_unconfigured(_clear_mutate):
    # fixture already cleared the mutate block
    assert utility.load_wordlist(["a b"]) == ["a b"]
