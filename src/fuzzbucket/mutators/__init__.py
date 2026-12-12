"""
    Payload mutation engine.

    Two modes, both driven off the same tamper transforms in `tampers.py`:

      * tamper chain  - run every payload through a fixed ordered chain of
                        transforms, replacing it (sqlmap --tamper model).
      * expand        - grow each payload into several encoded / recased
                        variants, widening coverage without hand-writing them.

    The engine never invents payloads from nothing: it only rewrites the seeds
    the fuzzers already load, so it layers cleanly on top of every check.
"""

import logging

from . import tampers

log = logging.getLogger(__name__)

# The default spread applied by --mutate. Chosen to be cheap and broadly useful
# across SQLi / XSS / traversal rather than tuned to one class.
DEFAULT_EXPAND = ("urlencode", "randomcase", "space2comment", "htmlencode")

# Hard ceiling on the expanded list so a big wordlist crossed with several
# variants cannot blow up into something that takes all day to fuzz.
DEFAULT_CAP = 5000


def apply_chain(payload, names):
    """
        Fold an ordered list of tamper names over a single payload, returning
        the transformed string. Unknown names are skipped with a warning.
    """
    out = payload
    for name in (names or []):
        fn = tampers.get(name)
        if fn is None:
            log.warning("Unknown tamper %r, skipping", name)
            continue
        try:
            out = fn(out)
        except Exception as e:
            log.warning("Tamper %r failed on a payload (%s), skipping", name, e)
    return out


def expand_payload(payload, names=DEFAULT_EXPAND):
    """
        Return the original payload plus one variant per named tamper, order
        preserved and duplicates dropped.
    """
    out = [payload]
    for name in (names or []):
        fn = tampers.get(name)
        if fn is None:
            log.warning("Unknown tamper %r, skipping", name)
            continue
        try:
            variant = fn(payload)
        except Exception as e:
            log.warning("Tamper %r failed on a payload (%s), skipping", name, e)
            continue
        if variant not in out:
            out.append(variant)
    return out


def mutate_wordlist(words, tamper=None, expand=False,
                    expand_names=DEFAULT_EXPAND, cap=DEFAULT_CAP):
    """
        Transform a whole wordlist.

        expand  -> each seed becomes [seed, *variants] (DEFAULT_EXPAND unless
                   expand_names is given).
        tamper  -> the chain is then applied to every resulting payload,
                   replacing it.

        The output is de-duplicated (order preserved) and capped at `cap`.
        With neither expand nor tamper set the list is returned unchanged.
    """
    tamper = tamper or []
    if not expand and not tamper:
        return list(words)

    out = []
    seen = set()
    for w in words:
        variants = expand_payload(w, expand_names) if expand else [w]
        if tamper:
            variants = [apply_chain(v, tamper) for v in variants]
        for v in variants:
            if v in seen:
                continue
            seen.add(v)
            out.append(v)
            if cap and len(out) >= cap:
                log.debug("Mutation cap %d reached, truncating wordlist", cap)
                return out
    return out


def list_tampers():
    """Return (name, description) pairs for every registered tamper."""
    return [(name, desc) for name, (_, desc) in tampers.TAMPERS.items()]
