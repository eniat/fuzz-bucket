"""
    Resume a scan that was interrupted.

    As each request completes its key (URL, payload, parameter) is appended to a
    small state file. A later run started with the same --resume file skips every
    request already in it, so an interrupted scan picks up roughly where it left
    off instead of resending hours of traffic. Findings from the earlier run are
    in that run's report; the resumed run reports the remainder.
"""
import hashlib
import json
import os
import threading
from urllib.parse import parse_qsl

from . import runstate
from .private import open_private


def _others(pairs, names):
    """
        The fields next to the fuzzed one, with their values. An anti-CSRF token
        is new on every visit, so only its name counts.
    """
    from ..core.utility import token_fields
    if not isinstance(pairs, (dict, list)):
        return pairs
    pairs = list(pairs.items()) if isinstance(pairs, dict) else pairs
    tokens = set(token_fields(name for name, _value in pairs))
    return sorted([str(name), "" if name in tokens else str(value)] for name, value in pairs if name not in names)


def _digest(parts):
    return hashlib.sha1(json.dumps(parts, sort_keys=True, default=str).encode("utf-8", "ignore")).hexdigest()


class Resume:
    def __init__(self, path, who=None):
        self.path = path
        # Who the run is to the target: what was tested logged out, or as
        # another user, is still to do for this one
        self.who = who
        self.lock = threading.Lock()
        self.done = set()
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.done = {line.strip() for line in f if line.strip()}
        self.loaded = len(self.done)
        # Not readable or writable raises: the run would send everything again,
        # or record nothing, without a word
        self.fh = open_private(path, "a")

    @staticmethod
    def key(method, url, kwargs, meta=None):
        """
            A stable id for one request across runs, or None for one that must
            always be sent. Payloads carry a fresh random canary each run, so
            the raw wordlist entry and the point it hits identify the work, not
            the canaried URL. The rest of the request counts too: the same
            payload in another parameter, or on another page, is another test.
        """
        meta, kwargs = meta or {}, kwargs or {}
        # Judged by a later visit that looks for this run's canary, or against
        # the other half of a true/false pair, so an answer an earlier run got
        # proves nothing in this one
        if meta.get("kind") == "xss_stored_submit" or "pair_id" in meta:
            return None

        path, _, query = (url or "").partition("?")
        parts = [(method or "GET").upper(), path, str(meta.get("kind") or "")]
        if meta.get("payload") is None:
            parts += [query, kwargs.get("params"), kwargs.get("data"), kwargs.get("json")]
        else:
            point = next((meta[k] for k in ("template", "param", "target", "path", "fields") if meta.get(k)), "")
            parts += [point, str(meta["payload"])]
            if not meta.get("template"):
                names = {point} if isinstance(point, str) else set(point)
                parts += [_others(pairs, names) for pairs in
                          (parse_qsl(query, keep_blank_values=True), kwargs.get("params"), kwargs.get("data"))]
        return _digest(parts)

    @staticmethod
    def point_key(point, *test):
        """
            A stable id for one test of an injection point (an active check, or
            one payload), next to the other parameters of its URL
        """
        path, _, query = (point.url or "").partition("?")
        return _digest(["point", point.method.upper(), path, point.param,
                        _others(parse_qsl(query, keep_blank_values=True), {point.param}), *test])

    def _line(self, key):
        return _digest([self.who, key]) if self.who else key

    def is_done(self, key):
        with self.lock:
            return self._line(key) in self.done

    def mark(self, key):
        key = self._line(key)
        with self.lock:
            if key in self.done:
                return
            self.done.add(key)
            if self.fh is not None:
                try:
                    self.fh.write(key + "\n")
                    self.fh.flush()
                except OSError as e:
                    if runstate.once("resume-write"):
                        runstate.problem(f"the --resume file could not be written ({e.__class__.__name__}), "
                                         "so a resumed run will repeat requests")

    def close(self):
        with self.lock:
            if self.fh is not None:
                try:
                    self.fh.close()
                except OSError:
                    pass
                self.fh = None
