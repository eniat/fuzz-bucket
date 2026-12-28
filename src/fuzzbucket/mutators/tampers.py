"""
    Tamper transforms: small, composable payload rewrites used to dodge naive
    filters and WAFs, in the spirit of sqlmap's --tamper scripts.

    Each transform is a pure str -> str function. They are deliberately generic
    (no target context) so they can be chained in any order and applied to any
    payload class (SQLi, XSS, traversal, ...). A transform that does not apply
    to a given payload just returns it unchanged.
"""
import random
import re
from collections.abc import Callable
from urllib.parse import quote

# SQL keywords we know how to pad / recase. Kept short on purpose: these are the
# ones that actually matter for the comment / whitespace tricks below.
_SQL_KEYWORDS = (
    "UNION", "SELECT", "FROM", "WHERE", "AND", "OR", "ORDER", "BY",
    "GROUP", "HAVING", "LIMIT", "INSERT", "UPDATE", "DELETE", "SLEEP",
    "BENCHMARK", "LIKE", "NULL", "INTO", "CONCAT", "CASE", "WHEN", "THEN",
)


def urlencode(p: str) -> str:
    """Percent-encode everything that is not strictly unreserved."""
    return quote(p, safe="")


def doubleurlencode(p: str) -> str:
    """Percent-encode, then percent-encode the result again."""
    return quote(quote(p, safe=""), safe="")


def charencode(p: str) -> str:
    """Percent-encode every byte, reserved or not (sqlmap 'charencode')."""
    return "".join("%%%02X" % b for b in p.encode("utf-8", "surrogatepass"))


def htmlencode(p: str) -> str:
    """Turn each character into a decimal HTML entity (&#NN;)."""
    return "".join("&#%d;" % ord(c) for c in p)


def htmlencodehex(p: str) -> str:
    """Turn each character into a hex HTML entity (&#xNN;)."""
    return "".join("&#x%x;" % ord(c) for c in p)


def randomcase(p: str) -> str:
    """Randomly upper/lower each alpha character. Non-deterministic by design."""
    return "".join(random.choice((c.upper(), c.lower())) if c.isalpha() else c for c in p)


def uppercase(p: str) -> str:
    return p.upper()


def lowercase(p: str) -> str:
    return p.lower()


def space2comment(p: str) -> str:
    """Replace run-of-the-mill spaces with an empty SQL inline comment."""
    return re.sub(r" +", "/**/", p)


def space2plus(p: str) -> str:
    return p.replace(" ", "+")


def space2newline(p: str) -> str:
    """Swap spaces for an encoded newline (dodges 'space' signatures)."""
    return p.replace(" ", "%0a")


def space2tab(p: str) -> str:
    return p.replace(" ", "%09")


def inlinecomment(p: str) -> str:
    """
        Drop an empty inline comment between adjacent SQL keywords, e.g.
        'UNION SELECT' -> 'UNION/**/SELECT'. Only touches known keyword pairs so
        it stays safe on non-SQL payloads.
    """
    kw = "|".join(_SQL_KEYWORDS)
    pattern = re.compile(r"(?i)\b(%s)\s+(?=(%s)\b)" % (kw, kw))
    return pattern.sub(lambda m: m.group(1) + "/**/", p)


def equaltolike(p: str) -> str:
    """Rewrite '=' comparisons as ' LIKE ' (survives '=' blacklists)."""
    return re.sub(r"\s*=\s*", " LIKE ", p)


def appendnull(p: str) -> str:
    """Append an encoded NUL byte (old path/string truncation trick)."""
    return p + "%00"


def apostrophemask(p: str) -> str:
    """Replace ASCII apostrophes with the UTF-8 fullwidth apostrophe (U+FF07)."""
    return p.replace("'", "%EF%BC%87")


def versionedcomment(p: str) -> str:
    """Wrap SQL keywords in MySQL versioned comments: SELECT -> /*!SELECT*/."""
    kw = "|".join(_SQL_KEYWORDS)
    return re.sub(r"(?i)\b(%s)\b" % kw, lambda m: "/*!%s*/" % m.group(1), p)


# name -> (function, one-line description). Order here is the order --list-tampers
# prints them in.
TAMPERS = {
    "urlencode":        (urlencode,        "Percent-encode reserved characters"),
    "doubleurlencode":  (doubleurlencode,  "Percent-encode twice"),
    "charencode":       (charencode,       "Percent-encode every byte"),
    "htmlencode":       (htmlencode,       "Decimal HTML entities (&#NN;)"),
    "htmlencodehex":    (htmlencodehex,    "Hex HTML entities (&#xNN;)"),
    "randomcase":       (randomcase,       "Randomise letter case"),
    "uppercase":        (uppercase,        "Upper-case the payload"),
    "lowercase":        (lowercase,        "Lower-case the payload"),
    "space2comment":    (space2comment,    "Spaces -> /**/"),
    "space2plus":       (space2plus,       "Spaces -> +"),
    "space2newline":    (space2newline,    "Spaces -> %0a (newline)"),
    "space2tab":        (space2tab,        "Spaces -> %09 (tab)"),
    "inlinecomment":    (inlinecomment,    "Empty comment between SQL keywords"),
    "versionedcomment": (versionedcomment, "MySQL versioned comments /*!...*/"),
    "equaltolike":      (equaltolike,      "'=' -> ' LIKE '"),
    "appendnull":       (appendnull,       "Append an encoded NUL byte"),
    "apostrophemask":   (apostrophemask,   "' -> fullwidth apostrophe (U+FF07)"),
}


def get(name: str) -> Callable[[str], str] | None:
    """Return the transform function for a tamper name, or None."""
    entry = TAMPERS.get(name)
    return entry[0] if entry else None


def names() -> list[str]:
    return list(TAMPERS.keys())
