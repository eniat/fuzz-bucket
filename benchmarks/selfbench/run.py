"""
    Self-benchmark harness: run FuzzBucket (and, when available, sqlmap for SQLi
    and dalfox for XSS) against the bundled vulnerable target, score each tool
    against the documented ground truth, and print precision / recall / F1.

    Everything is local and reproducible:

        PYTHONPATH=../../src python run.py \
            --sqlmap /path/to/sqlmap/sqlmap.py \
            --dalfox /path/to/dalfox

    Baselines are optional; omit a flag to skip that tool.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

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
}
REPORTED_CONF = {"confirmed", "firm"}


def _norm_path(url):
    from urllib.parse import urlparse
    return urlparse(url).path or "/"


def run_fuzzbucket(base):
    """Targeted FuzzBucket run per endpoint. Returns a set of (path, class)."""
    from fuzzbucket.core.cli import buildParser
    from fuzzbucket.core import controller

    reported = set()
    endpoints = T.GROUND_TRUTH + T.TRAPS
    for e in endpoints:
        url = f"{base}{e['path']}?{e['param']}=1"
        with tempfile.TemporaryDirectory() as out:
            argv = [url, "--checks", "all", "--swordlist", "sqli",
                    "--xwordlist", "xss", "--pwordlist", "lfi",
                    "--out", out, "--no-banner", "--no-progress", "--no-color",
                    "--max-rps", "0", "--report-all"]
            args = buildParser().parse_args(argv)
            try:
                controller.run(args)
            except Exception as exc:
                print(f"  [fuzzbucket] {e['path']} crashed: {exc}", file=sys.stderr)
            folders = sorted(p for p in (os.path.join(out, d) for d in os.listdir(out))
                             if os.path.isdir(p)) if os.path.isdir(out) else []
            if not folders:
                continue
            data = json.load(open(os.path.join(folders[-1], "findings.json")))
            for f in data.get("findings", []):
                if (f.get("confidence") or "") not in REPORTED_CONF:
                    continue
                cls = TYPE_CLASS.get(f.get("type"))
                if cls:
                    reported.add((_norm_path(f.get("url", "")), cls))
    return reported


def _endpoints_for(cls):
    """A class's true endpoints plus every trap (to measure false positives)."""
    return [g for g in T.GROUND_TRUTH if g["class"] == cls] + T.TRAPS


def run_sqlmap(sqlmap, base, timeout=180):
    """sqlmap over the SQLi endpoints and traps. Returns (path, 'sqli') set."""
    reported = set()
    for e in _endpoints_for("sqli"):
        url = f"{base}{e['path']}?{e['param']}=1"
        try:
            out = subprocess.run(
                [sys.executable, sqlmap, "-u", url, "--batch", "--level", "3",
                 "--risk", "2", "--threads", "4", "--flush-session", "-v", "0"],
                capture_output=True, text=True, timeout=timeout).stdout
        except Exception as exc:
            print(f"  [sqlmap] {e['path']} failed: {exc}", file=sys.stderr)
            continue
        if ("is vulnerable" in out or "sqlmap identified" in out
                or "the back-end DBMS is" in out):
            reported.add((e["path"], "sqli"))
    return reported


def run_dalfox(dalfox, base, timeout=120):
    """dalfox over the XSS endpoints and traps. Returns (path, 'xss') set."""
    reported = set()
    for e in _endpoints_for("xss"):
        url = f"{base}{e['path']}?{e['param']}=1"
        try:
            out = subprocess.run(
                [dalfox, "url", url, "--no-color", "--no-spinner", "--silence",
                 "--skip-bav", "--worker", "10"],
                capture_output=True, text=True, timeout=timeout)
            text = (out.stdout or "") + (out.stderr or "")
        except Exception as exc:
            print(f"  [dalfox] {e['path']} failed: {exc}", file=sys.stderr)
            continue
        if "[POC]" in text or "[VULN]" in text or "Triggered XSS" in text:
            reported.add((e["path"], "xss"))
    return reported


def run_ffuf(ffuf, base, wordlist, timeout=120):
    """
        ffuf over every endpoint's parameter with a traversal wordlist, matching
        the leaked passwd marker. Returns a set of (path, 'traversal').
    """
    reported = set()
    for e in _endpoints_for("traversal"):
        url = f"{base}{e['path']}?{e['param']}=FUZZ"
        try:
            out = subprocess.run(
                [ffuf, "-u", url, "-w", f"{wordlist}:FUZZ", "-mr", "root:x:0:0",
                 "-s", "-t", "20"],
                capture_output=True, text=True, timeout=timeout)
            text = (out.stdout or "")
        except Exception as exc:
            print(f"  [ffuf] {e['path']} failed: {exc}", file=sys.stderr)
            continue
        if text.strip():   # -s (silent) prints only matching payloads
            reported.add((e["path"], "traversal"))
    return reported


def prf(tp, fp, fn):
    p = tp / (tp + fp) if (tp + fp) else (1.0 if tp == 0 and fp == 0 else 0.0)
    r = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * p * r / (p + r)) if (p + r) else 0.0
    return round(p, 2), round(r, 2), round(f1, 2)


def score(reported, classes, gt_subset=None):
    """Score a tool's (path,class) set against the ground truth for `classes`."""
    gt = [g for g in T.GROUND_TRUTH if g["class"] in classes]
    if gt_subset is not None:
        gt = [g for g in gt if g["path"] in gt_subset]
    gt_pairs = {(g["path"], g["class"]) for g in gt}
    rep = {(p, c) for (p, c) in reported if c in classes}
    tp = len(gt_pairs & rep)
    fn = len(gt_pairs - rep)
    fp = len(rep - gt_pairs)   # anything reported that is not a true vuln (incl traps)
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
    results = {"target_endpoints": len(T.GROUND_TRUTH), "traps": len(T.TRAPS), "tools": {}}
    try:
        print("running FuzzBucket ...")
        fb = run_fuzzbucket(base)
        all_classes = sorted({g["class"] for g in T.GROUND_TRUTH})
        fb_rows = {}
        for c in all_classes:
            tp, fp, fn, (p, r, f1) = score(fb, {c})
            fb_rows[c] = {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": f1}
        tp, fp, fn, (p, r, f1) = score(fb, set(all_classes))
        fb_rows["overall"] = {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": f1}
        results["tools"]["fuzzbucket"] = fb_rows

        if args.sqlmap:
            print("running sqlmap (SQLi) ...")
            sm = run_sqlmap(args.sqlmap, base)
            tp, fp, fn, (p, r, f1) = score(sm, {"sqli"})
            results["tools"]["sqlmap"] = {"sqli": {"tp": tp, "fp": fp, "fn": fn,
                                                   "precision": p, "recall": r, "f1": f1}}
        if args.dalfox:
            print("running dalfox (XSS) ...")
            dx = run_dalfox(args.dalfox, base)
            tp, fp, fn, (p, r, f1) = score(dx, {"xss"})
            results["tools"]["dalfox"] = {"xss": {"tp": tp, "fp": fp, "fn": fn,
                                                  "precision": p, "recall": r, "f1": f1}}
        if args.ffuf and args.ffuf_wordlist:
            print("running ffuf (traversal) ...")
            ff = run_ffuf(args.ffuf, base, args.ffuf_wordlist)
            tp, fp, fn, (p, r, f1) = score(ff, {"traversal"})
            results["tools"]["ffuf"] = {"traversal": {"tp": tp, "fp": fp, "fn": fn,
                                                      "precision": p, "recall": r, "f1": f1}}
    finally:
        shutdown()

    os.makedirs(args.out, exist_ok=True)
    json.dump(results, open(os.path.join(args.out, "results.json"), "w"), indent=2)
    _write_md(results, os.path.join(args.out, "results.md"))
    print(open(os.path.join(args.out, "results.md")).read())


def _write_md(results, path):
    fb = results["tools"]["fuzzbucket"]
    classes = [c for c in fb if c != "overall"]
    lines = ["# FuzzBucket self-benchmark", "",
             f"Bundled vulnerable target: {results['target_endpoints']} documented "
             f"vulnerabilities across {len(classes)} classes, plus {results['traps']} "
             "non-vulnerable trap parameters. Every tool scored against the same answer key.",
             "", "## FuzzBucket (all classes)", "",
             "| Class | TP | FP | FN | Precision | Recall | F1 |",
             "|---|---|---|---|---|---|---|"]
    for c in classes + ["overall"]:
        row = fb[c]
        lines.append(f"| {c} | {row['tp']} | {row['fp']} | {row['fn']} | "
                     f"{row['precision']} | {row['recall']} | {row['f1']} |")
    if "sqlmap" in results["tools"] or "dalfox" in results["tools"]:
        lines += ["", "## Baselines (same target, same answer key)", "",
                  "| Tool | Class | TP | FP | FN | Precision | Recall | F1 |",
                  "|---|---|---|---|---|---|---|---|"]
        for tool in ("sqlmap", "dalfox", "ffuf"):
            if tool in results["tools"]:
                for c, row in results["tools"][tool].items():
                    lines.append(f"| {tool} | {c} | {row['tp']} | {row['fp']} | {row['fn']} | "
                                 f"{row['precision']} | {row['recall']} | {row['f1']} |")
                    fbrow = fb.get(c)
                    if fbrow:
                        lines.append(f"| fuzzbucket | {c} | {fbrow['tp']} | {fbrow['fp']} | "
                                     f"{fbrow['fn']} | {fbrow['precision']} | {fbrow['recall']} | {fbrow['f1']} |")
    lines += ["", "Baselines not shown for a class either do not target it (sqlmap is "
              "SQLi-only, dalfox is XSS-only) or were not installed in this run; those "
              "classes are FuzzBucket-only here."]
    open(path, "w").write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
