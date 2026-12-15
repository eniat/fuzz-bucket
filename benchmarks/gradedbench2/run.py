"""
    Scorer for the second graded self-benchmark (gradedbench2).

    Starts the bundled four-tier target, runs FuzzBucket against every documented
    endpoint (choosing the right transport per answer-key entry: query param,
    double-encoded param, JSON body leaf, form body, path segment, request
    header, cookie, an auth-gated param, or crawl-and-mine), scores the findings
    against the answer key, and prints precision / recall / F1 by class and tier.

    Local and reproducible, no Docker or external target:

        PYTHONPATH=../../src python run.py

    Optional per-class baselines (each flag optional):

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

TYPE_CLASS = {
    "xss_param": "xss", "xss_form": "xss", "xss_stored": "xss", "xss_dom": "xss",
    "sqli_inj": "sqli", "sqli_blind": "sqli", "sqli_potential": "sqli",
    "path": "traversal", "param": "traversal",
    "cmdi": "cmdi", "cmdi_time": "cmdi", "ssti": "ssti",
    "open_redirect": "redirect", "crlf": "crlf", "oob": "oob",
}
REPORTED_CONF = {"confirmed", "firm"}

_COMMON = ["--checks", "all", "--swordlist", "sqli", "--xwordlist", "xss",
           "--pwordlist", "lfi", "--no-banner", "--no-progress", "--no-color",
           "--max-rps", "0", "--report-all"]

# Path-segment endpoint roots: a finding under /root/<payload> is scored at /root.
_PATHSEG_ROOTS = ("/t4/files2", "/t4/assets", "/t4/static2")


def _norm_path(url):
    p = urlparse(url).path or "/"
    for root in _PATHSEG_ROOTS:
        if p.startswith(root + "/"):
            return root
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
    return json.load(open(fp)).get("findings", []) if os.path.exists(fp) else []


def _collect(findings):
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
    from fuzzbucket.core import controller
    from fuzzbucket.core.cli import build_parser
    with tempfile.TemporaryDirectory() as out:
        args = build_parser().parse_args(argv + ["--out", out])
        try:
            controller.run(args)
        except SystemExit:
            pass
        except Exception as exc:
            print("  [fuzzbucket] crashed: %s" % exc, file=sys.stderr)
        return _collect(_read_findings(out))


def _argv_for(base, e):
    """Build the FuzzBucket argv for one answer-key entry, or None for crawl-only."""
    access = e.get("access", "query")
    path, param = e["path"], e["param"]
    if access == "query":
        return ["%s%s?%s=1" % (base, path, param)] + _COMMON
    if access == "encoded":
        extra = ["--tamper", e["tamper"]] if e.get("tamper") else []
        return ["%s%s?%s=1" % (base, path, param)] + _COMMON + extra
    if access in ("json", "form"):
        return [base + path, "--data", e["body"], "-X", "POST"] + _COMMON
    if access == "pathseg":
        return None   # path-segment traversal is reached by the per-tier crawl
    if access == "header":
        return ["%s%s?x=1" % (base, path), "--inject-header", param] + _COMMON
    if access == "cookie":
        return ["%s%s?x=1" % (base, path), "--inject-cookie", param] + _COMMON
    if access == "auth":
        return ["%s%s?%s=1" % (base, path, param), "--auth",
                "-u", T.AUTH_USER, "--password", T.AUTH_PASS,
                "-k", base + "/t4/login"] + _COMMON
    return None   # stored / mine -> reached by the per-tier crawl


def run_fuzzbucket(base):
    reported = set()
    for e in T.GROUND_TRUTH + T.TRAPS:
        argv = _argv_for(base, e)
        if argv:
            reported |= _run_one(argv)
    # Crawl+mine the tiers that carry crawl-only entries (stored sinks, the
    # mine-only param and path-segment traversal); the targeted runs above
    # already cover every query/JSON/form/header/cookie/auth entry.
    crawl_tiers = sorted({e["tier"] for e in T.GROUND_TRUTH
                          if e.get("access") in ("stored", "mine", "pathseg")})
    for t in crawl_tiers:
        reported |= _run_one(["%s/t%d/" % (base, t), "--use-crawler", "--mine"] + _COMMON)
    return reported


# --- optional per-class baselines ------------------------------------------

def _query_urls_for_class(base, cls):
    out = []
    for e in T.GROUND_TRUTH:
        if e.get("class") == cls and e.get("access") in ("query", "encoded"):
            out.append((e["tier"], e["path"], "%s%s?%s=1" % (base, e["path"], e["param"])))
    for e in T.TRAPS:
        if e.get("access") == "query":
            out.append((e["tier"], e["path"], "%s%s?%s=1" % (base, e["path"], e["param"])))
    return out


def run_sqlmap(sqlmap, base, timeout=180):
    rep = set()
    for tier, path, url in _query_urls_for_class(base, "sqli"):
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
    for tier, path, url in _query_urls_for_class(base, "xss"):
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
    for e in T.GROUND_TRUTH:
        if e.get("class") != "traversal" or e.get("access") != "query":
            continue
        url = "%s%s?%s=FUZZ" % (base, e["path"], e["param"])
        try:
            out = subprocess.run(
                [ffuf, "-u", url, "-w", "%s:FUZZ" % wordlist, "-mr", "root:x:0:0",
                 "-s", "-t", "20"],
                capture_output=True, text=True, timeout=timeout)
            if (out.stdout or "").strip():
                rep.add((e["tier"], e["path"], "traversal"))
        except Exception as exc:
            print("  [ffuf] %s failed: %s" % (e["path"], exc), file=sys.stderr)
    return rep


# --- scoring ---------------------------------------------------------------

def prf(tp, fp, fn):
    p = tp / (tp + fp) if (tp + fp) else (1.0 if fn == 0 else 0.0)
    r = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * p * r / (p + r)) if (p + r) else 0.0
    return round(p, 2), round(r, 2), round(f1, 2)


def _truth(tiers=None, classes=None):
    out = set()
    for e in T.GROUND_TRUTH:
        if (not tiers or e["tier"] in tiers) and (not classes or e["class"] in classes):
            out.add((e["tier"], e["path"], e["class"]))
    return out


def score(reported, tiers=None, classes=None):
    truth = _truth(tiers, classes)
    rep = {(t, p, c) for (t, p, c) in reported
           if (not tiers or t in tiers) and (not classes or c in classes)}
    tp = len(truth & rep)
    fn = len(truth - rep)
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
        results["tools"]["fuzzbucket"] = {
            "by_class": by_class, "by_tier": by_tier,
            "overall": dict(tp=tp, fp=fp, fn=fn, precision=p, recall=r, f1=f1),
            "reported": sorted("%d %s %s" % x for x in fb),
        }
        if args.sqlmap:
            print("running sqlmap (SQLi) ...")
            tp, fp, fn, (p, r, f1) = score(run_sqlmap(args.sqlmap, base), classes={"sqli"})
            results["tools"]["sqlmap"] = {"sqli": dict(tp=tp, fp=fp, fn=fn, precision=p, recall=r, f1=f1)}
        if args.dalfox:
            print("running dalfox (XSS) ...")
            tp, fp, fn, (p, r, f1) = score(run_dalfox(args.dalfox, base), classes={"xss"})
            results["tools"]["dalfox"] = {"xss": dict(tp=tp, fp=fp, fn=fn, precision=p, recall=r, f1=f1)}
        if args.ffuf and args.ffuf_wordlist:
            print("running ffuf (traversal) ...")
            tp, fp, fn, (p, r, f1) = score(run_ffuf(args.ffuf, base, args.ffuf_wordlist), classes={"traversal"})
            results["tools"]["ffuf"] = {"traversal": dict(tp=tp, fp=fp, fn=fn, precision=p, recall=r, f1=f1)}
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
    lines = ["# FuzzBucket graded self-benchmark (set 2)", "",
             "A second, independently-shaped four-tier target: %d documented "
             "vulnerabilities across %d classes, plus %d non-vulnerable traps, "
             "weighted toward the harder tiers. New endpoint names, SQL query "
             "positions, SSTI engines, reflection contexts, traversal styles and "
             "transports vs set 1, so a tool tuned to set 1 cannot coast."
             % (results["truths"], len(results["classes"]), results["traps"]),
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
    lines += ["", _row("overall", fb["overall"])]
    bl = [k for k in ("sqlmap", "dalfox", "ffuf") if k in results["tools"]]
    if bl:
        lines += ["", "## Baselines (same target, same answer key)", "",
                  "| Tool | Class | TP | FP | FN | Precision | Recall | F1 |",
                  "|---|---|---|---|---|---|---|---|"]
        for tool in bl:
            for c, d in results["tools"][tool].items():
                lines.append("| %s | %s" % (tool, _row(c, d)[2:]))
                lines.append("| fuzzbucket | %s" % _row(c, fb["by_class"][c])[2:])
    open(path, "w").write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
