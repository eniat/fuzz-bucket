"""
    Graded self-benchmark harness.

    Starts the bundled four-tier vulnerable target, runs FuzzBucket against every
    documented endpoint (choosing the right transport per entry: query param,
    JSON body, path segment, or crawl-and-mine), scores the findings against the
    answer key, and prints precision / recall / F1 per class and per tier.

    Everything is local and reproducible, no Docker or external target:

        PYTHONPATH=../../src python run.py

    Optional per-class baselines on the same target (each flag is optional):

        PYTHONPATH=../../src python run.py \
            --sqlmap /path/to/sqlmap/sqlmap.py \
            --dalfox /path/to/dalfox \
            --ffuf /path/to/ffuf --ffuf-wordlist ../../src/fuzzbucket/resources/wordlists/lfi.txt
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import target as T  # noqa: E402

# FuzzBucket finding type -> vuln class.
TYPE_CLASS = {
    "xss_param": "xss", "xss_form": "xss", "xss_stored": "xss", "xss_dom": "xss",
    "sqli_inj": "sqli", "sqli_blind": "sqli", "sqli_potential": "sqli",
    "path": "traversal", "param": "traversal",
    "cmdi": "cmdi", "cmdi_time": "cmdi", "ssti": "ssti",
    "open_redirect": "redirect", "crlf": "crlf",
    "oob": "oob",
}
REPORTED_CONF = {"confirmed", "firm"}

_COMMON = ["--checks", "all", "--swordlist", "sqli", "--xwordlist", "xss",
           "--pwordlist", "lfi", "--no-banner", "--no-progress", "--no-color",
           "--max-rps", "0", "--report-all"]


def _norm_path(url):
    """Path with the /t4/files/<payload> family collapsed back to /t4/files."""
    p = urlparse(url).path or "/"
    if "/files/" in p:
        p = p.split("/files/", 1)[0] + "/files"
    return p


def _tier_of(path):
    if len(path) >= 3 and path[1] == "t" and path[2] in "1234":
        return int(path[2])
    return None


def _read_findings(out_dir):
    folders = sorted(p for p in (os.path.join(out_dir, d) for d in os.listdir(out_dir))
                     if os.path.isdir(p)) if os.path.isdir(out_dir) else []
    if not folders:
        return []
    fp = os.path.join(folders[-1], "findings.json")
    if not os.path.exists(fp):
        return []
    return json.load(open(fp)).get("findings", [])


def _collect(findings):
    """Reported findings -> set of (tier, path, class), confirmed/firm only."""
    out = set()
    for f in findings:
        if (f.get("confidence") or "") not in REPORTED_CONF:
            continue
        cls = TYPE_CLASS.get(f.get("type"))
        if not cls:
            continue
        path = _norm_path(f.get("url", ""))
        tier = _tier_of(path)
        if tier:
            out.add((tier, path, cls))
    return out


def _run_one(argv):
    from fuzzbucket.core.cli import buildParser
    from fuzzbucket.core import controller
    with tempfile.TemporaryDirectory() as out:
        args = buildParser().parse_args(argv + ["--out", out])
        try:
            controller.run(args)
        except SystemExit:
            pass
        except Exception as exc:
            print("  [fuzzbucket] crashed: %s" % exc, file=sys.stderr)
        return _collect(_read_findings(out))


def run_fuzzbucket(base):
    """Run FuzzBucket per answer-key entry and return a set of (tier,path,class)."""
    reported = set()

    # Directly-addressable true endpoints + every trap.
    for e in T.GROUND_TRUTH + T.TRAPS:
        access = e.get("access", "query")
        if access in ("query", "encoded"):
            reported |= _run_one(["%s%s?%s=1" % (base, e["path"], e["param"])] + _COMMON)
        elif access == "json":
            reported |= _run_one([base + e["path"], "--data", e["body"],
                                  "-X", "POST"] + _COMMON)
        elif access == "pathseg":
            reported |= _run_one([base + e["url"]] + _COMMON)
        # "stored" and "mine" are reached by the per-tier crawl below

    # One crawl+mine scan per tier. This reaches the stored-XSS form (submit
    # then revisit), the --mine-only param, and runs the active checks in
    # crawler mode, on top of the targeted per-endpoint sweep above.
    for t in T.TIERS:
        reported |= _run_one(["%s/t%d/" % (base, t), "--use-crawler", "--mine"] + _COMMON)

    return reported


# --- optional per-class baselines (same target, same answer key) -----------

def _urls_for_class(base, cls):
    out = []
    for e in T.GROUND_TRUTH:
        if e.get("class") == cls and e.get("access") in ("query", "encoded"):
            out.append((e["tier"], e["path"], "%s%s?%s=1" % (base, e["path"], e["param"])))
    for e in T.TRAPS:
        out.append((e["tier"], e["path"], "%s%s?%s=1" % (base, e["path"], e["param"])))
    return out


def run_sqlmap(sqlmap, base, timeout=180):
    rep = set()
    for tier, path, url in _urls_for_class(base, "sqli"):
        try:
            out = subprocess.run(
                [sys.executable, sqlmap, "-u", url, "--batch", "--level", "3",
                 "--risk", "2", "--threads", "4", "--flush-session", "-v", "0"],
                capture_output=True, text=True, timeout=timeout).stdout
        except Exception as exc:
            print("  [sqlmap] %s failed: %s" % (path, exc), file=sys.stderr)
            continue
        if ("is vulnerable" in out or "sqlmap identified" in out
                or "the back-end DBMS is" in out):
            rep.add((tier, path, "sqli"))
    return rep


def run_dalfox(dalfox, base, timeout=120):
    rep = set()
    for tier, path, url in _urls_for_class(base, "xss"):
        try:
            out = subprocess.run(
                [dalfox, "url", url, "--no-color", "--no-spinner", "--silence",
                 "--skip-bav", "--worker", "10"],
                capture_output=True, text=True, timeout=timeout)
            text = (out.stdout or "") + (out.stderr or "")
        except Exception as exc:
            print("  [dalfox] %s failed: %s" % (path, exc), file=sys.stderr)
            continue
        if "[POC]" in text or "[VULN]" in text or "Triggered XSS" in text:
            rep.add((tier, path, "xss"))
    return rep


def run_ffuf(ffuf, base, wordlist, timeout=120):
    rep = set()
    for tier, path, _ in _urls_for_class(base, "traversal"):
        url = "%s%s?file=FUZZ" % (base, path)
        try:
            out = subprocess.run(
                [ffuf, "-u", url, "-w", "%s:FUZZ" % wordlist, "-mr", "root:x:0:0",
                 "-s", "-t", "20"],
                capture_output=True, text=True, timeout=timeout)
            text = out.stdout or ""
        except Exception as exc:
            print("  [ffuf] %s failed: %s" % (path, exc), file=sys.stderr)
            continue
        if text.strip():
            rep.add((tier, path, "traversal"))
    return rep


# --- scoring ---------------------------------------------------------------

def prf(tp, fp, fn):
    p = tp / (tp + fp) if (tp + fp) else (1.0 if fn == 0 else 0.0)
    r = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * p * r / (p + r)) if (p + r) else 0.0
    return round(p, 2), round(r, 2), round(f1, 2)


def _truth_pairs(tiers=None, classes=None):
    out = set()
    for e in T.GROUND_TRUTH:
        if tiers and e["tier"] not in tiers:
            continue
        if classes and e["class"] not in classes:
            continue
        out.add((e["tier"], e["path"], e["class"]))
    return out


def _true_paths(tiers=None):
    """(tier, path) for every documented TRUE endpoint (any class)."""
    return {(e["tier"], e["path"]) for e in T.GROUND_TRUTH
            if not tiers or e["tier"] in tiers}


def score(reported, tiers=None, classes=None):
    """
        Score reported (tier,path,class) against the ground truth. A finding on
        a trap, or the wrong class on a true endpoint, is a false positive.
    """
    truth = _truth_pairs(tiers, classes)
    truth_paths = _true_paths(tiers)
    rep = {(t, p, c) for (t, p, c) in reported
           if (not tiers or t in tiers) and (not classes or c in classes)}
    tp = len(truth & rep)
    fn = len(truth - rep)
    # False positive: a reported pair that is not ground truth. (A correct class
    # on a true endpoint is a TP; anything else reported, trap or wrong class, is
    # an FP.)
    fp = len(rep - truth)
    return tp, fp, fn, prf(tp, fp, fn)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sqlmap", default=None)
    ap.add_argument("--dalfox", default=None)
    ap.add_argument("--ffuf", default=None)
    ap.add_argument("--ffuf-wordlist", default=None)
    ap.add_argument("--out", default=os.path.join(HERE, "results"))
    args = ap.parse_args()

    base, shutdown = T.serve()
    print("target:", base)
    classes = sorted({e["class"] for e in T.GROUND_TRUTH})
    results = {"tiers": list(T.TIERS), "classes": classes,
               "truths": len(T.GROUND_TRUTH), "traps": len(T.TRAPS), "tools": {}}
    try:
        print("running FuzzBucket across all tiers ...")
        fb = run_fuzzbucket(base)

        by_class = {}
        for c in classes:
            tp, fp, fn, (p, r, f1) = score(fb, classes={c})
            by_class[c] = dict(tp=tp, fp=fp, fn=fn, precision=p, recall=r, f1=f1)
        by_tier = {}
        for t in T.TIERS:
            tp, fp, fn, (p, r, f1) = score(fb, tiers={t})
            by_tier[t] = dict(tp=tp, fp=fp, fn=fn, precision=p, recall=r, f1=f1)
        tp, fp, fn, (p, r, f1) = score(fb)
        overall = dict(tp=tp, fp=fp, fn=fn, precision=p, recall=r, f1=f1)
        results["tools"]["fuzzbucket"] = {"by_class": by_class, "by_tier": by_tier,
                                          "overall": overall,
                                          "reported": sorted("%d %s %s" % x for x in fb)}

        if args.sqlmap:
            print("running sqlmap (SQLi, all tiers) ...")
            sm = run_sqlmap(args.sqlmap, base)
            tp, fp, fn, (p, r, f1) = score(sm, classes={"sqli"})
            results["tools"]["sqlmap"] = {"sqli": dict(tp=tp, fp=fp, fn=fn,
                                          precision=p, recall=r, f1=f1)}
        if args.dalfox:
            print("running dalfox (XSS, all tiers) ...")
            dx = run_dalfox(args.dalfox, base)
            tp, fp, fn, (p, r, f1) = score(dx, classes={"xss"})
            results["tools"]["dalfox"] = {"xss": dict(tp=tp, fp=fp, fn=fn,
                                          precision=p, recall=r, f1=f1)}
        if args.ffuf and args.ffuf_wordlist:
            print("running ffuf (traversal, all tiers) ...")
            ff = run_ffuf(args.ffuf, base, args.ffuf_wordlist)
            tp, fp, fn, (p, r, f1) = score(ff, classes={"traversal"})
            results["tools"]["ffuf"] = {"traversal": dict(tp=tp, fp=fp, fn=fn,
                                        precision=p, recall=r, f1=f1)}
    finally:
        shutdown()

    os.makedirs(args.out, exist_ok=True)
    json.dump(results, open(os.path.join(args.out, "results.json"), "w"), indent=2)
    _write_md(results, os.path.join(args.out, "results.md"))
    print(open(os.path.join(args.out, "results.md")).read())


def _row(name, d):
    return ("| %s | %d | %d | %d | %s | %s | %s |"
            % (name, d["tp"], d["fp"], d["fn"], d["precision"], d["recall"], d["f1"]))


def _write_md(results, path):
    fb = results["tools"]["fuzzbucket"]
    lines = ["# FuzzBucket graded self-benchmark", "",
             "A four-tier vulnerable target: %d documented vulnerabilities across "
             "%d classes, plus %d non-vulnerable trap parameters at every tier, "
             "scored against a documented answer key."
             % (results["truths"], len(results["classes"]), results["traps"]),
             "",
             "- Tier 1 is a plain lab (200 responses, raw reflection).",
             "- Tier 2 responds like real apps (5xx DB errors, per-request nonce, latency jitter).",
             "- Tier 3 filters/encodes input (WAF-style strip/transform).",
             "- Tier 4 uses alternative transports (JSON body, path segment, double-encoded param, a --mine-only param).",
             "", "## FuzzBucket by vulnerability class", "",
             "| Class | TP | FP | FN | Precision | Recall | F1 |",
             "|---|---|---|---|---|---|---|"]
    for c in results["classes"]:
        lines.append(_row(c, fb["by_class"][c]))
    lines += ["", "## FuzzBucket by tier", "",
              "| Tier | TP | FP | FN | Precision | Recall | F1 |",
              "|---|---|---|---|---|---|---|"]
    for t in results["tiers"]:
        lines.append(_row("tier %d" % t, fb["by_tier"][t]))
    lines += ["", _row("**overall**", fb["overall"]).replace("| ", "| ", 1)]

    baselines = [k for k in ("sqlmap", "dalfox", "ffuf") if k in results["tools"]]
    if baselines:
        lines += ["", "## Baselines (same target, all tiers, same answer key)", "",
                  "| Tool | Class | TP | FP | FN | Precision | Recall | F1 |",
                  "|---|---|---|---|---|---|---|---|"]
        for tool in baselines:
            for c, d in results["tools"][tool].items():
                lines.append("| %s | %s" % (tool, _row(c, d)[2:]))
                lines.append("| fuzzbucket | %s" % _row(c, fb["by_class"][c])[2:])
    lines += ["", "FuzzBucket is scored on every class; a baseline is scored only on "
              "the class it targets (sqlmap SQLi, dalfox XSS, ffuf traversal). This is "
              "not a claim of beating them at their class in general, but a reproducible "
              "check that the current engine confirms real bugs across tiers, keeps its "
              "hands off the traps, and covers more classes from one run."]
    open(path, "w").write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
