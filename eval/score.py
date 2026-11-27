#!/usr/bin/env python3
"""heystackitsover eval scorer -- standard library only.

Scores a completed workspace against a case's ground truth:
  recall of the known bug, false-positive rate (confirmed that are not real),
  cost per confirmed finding (wall time + hypothesis count), and yield per framing
  and per mode. Runs against whatever cases/workspaces exist.

  python3 score.py --case eval/cases/case-001-cmdinject --workspace ~/hso-workspaces/foo
  python3 score.py --aggregate pairs.json      # [{"case":DIR,"workspace":DIR}, ...]
  python3 score.py --selfcheck
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import time


def _load(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def load_case(case_dir):
    c = _load(os.path.join(case_dir, "case.json"))
    if c is None:
        raise SystemExit("no case.json in %s" % case_dir)
    return c


def _hyp_files(ws, hid):
    files = set()
    hyp = _load(os.path.join(ws, "hypotheses", hid, "hypothesis.json"), {})
    for key in ("entry_point", "sink"):
        v = hyp.get(key, "")
        if ":" in v:
            files.add(v.split(":", 1)[0])
    trace = _load(os.path.join(ws, "hypotheses", hid, "trace.json"), {})
    for st in trace.get("steps", []):
        if st.get("file"):
            files.add(st["file"])
    return files, hyp


def _matches_truth(files, hyp, truth):
    expected = truth.get("identity", {})
    return bool(expected and all(hyp.get(key) == value for key, value in expected.items())
                and files.intersection(truth.get("files", []))
                and hyp.get("bug_class") == truth.get("bug_class"))


def _wall_seconds(ws):
    path = os.path.join(ws, "events.jsonl")
    if not os.path.exists(path):
        return 0
    ts = []
    for line in open(path):
        try:
            e = json.loads(line)
            ts.append(time.mktime(time.strptime(e["ts"], "%Y-%m-%dT%H:%M:%SZ")))
        except Exception:  # noqa
            pass
    return int(ts[-1] - ts[0]) if len(ts) >= 2 else 0


def metrics(case, ws):
    truth = case.get("ground_truth", {})
    findings = _load(os.path.join(ws, "findings.json"), {"findings": []})["findings"]
    state = _load(os.path.join(ws, ".hso", "state.json"), {"hypotheses": {}})
    counts = {"confirmed": 0, "needs_validation": 0, "rejected": 0}
    recall = 0
    candidate_recall = 0
    unadjudicated = 0
    false_positives = 0
    yield_framing, yield_mode = {}, {}
    for f in findings:
        v = f["verdict"]
        counts[v] = counts.get(v, 0) + 1
        hid = f["hypothesis_id"]
        files, hyp = _hyp_files(ws, hid)
        matched = _matches_truth(files, hyp, truth)
        if matched and v in ("confirmed", "needs_validation"):
            candidate_recall = 1
            if v == "confirmed":
                recall = 1
        if v == "confirmed":
            fr = hyp.get("framing_id", "?")
            md = hyp.get("mode", "?")
            yield_framing[fr] = yield_framing.get(fr, 0) + 1
            yield_mode[md] = yield_mode.get(md, 0) + 1
            if not matched:
                judgment = case.get("adjudications", {}).get(hid)
                if judgment == "false_positive":
                    false_positives += 1
                elif judgment != "valid":
                    unadjudicated += 1
    total_hyps = len(state.get("hypotheses", {}))
    confirmed = counts["confirmed"]
    wall = _wall_seconds(ws)
    return {
        "case": case.get("id"),
        "recall": recall,
        "candidate_recall": candidate_recall,
        "unadjudicated_confirmations": unadjudicated,
        "verdicts": counts,
        "hypotheses": total_hyps,
        "false_positives": false_positives,
        "fraction_of_adjudicated_confirmations_false": round(false_positives / (confirmed - unadjudicated), 3) if confirmed > unadjudicated else None,
        "wall_seconds": wall,
        "cost_per_confirmed": {
            "wall_seconds": round(wall / confirmed, 1) if confirmed else None,
            "hypotheses": round(total_hyps / confirmed, 2) if confirmed else None,
        },
        "yield_by_framing": yield_framing,
        "yield_by_mode": yield_mode,
    }


def aggregate(pairs):
    rows = [metrics(load_case(p["case"]), p["workspace"]) for p in pairs]
    n = len(rows) or 1
    agg = {
        "cases": len(rows),
        "mean_recall": round(sum(r["recall"] for r in rows) / n, 3),
        "total_confirmed": sum(r["verdicts"]["confirmed"] for r in rows),
        "total_false_positives": sum(r["false_positives"] for r in rows),
        "per_case": rows,
    }
    return agg


def selfcheck():
    import tempfile
    ws = tempfile.mkdtemp()
    os.makedirs(os.path.join(ws, "hypotheses", "H-001"))
    os.makedirs(os.path.join(ws, ".hso"))
    json.dump({"findings": [{"hypothesis_id": "H-001", "verdict": "confirmed", "unresolved_fact": None}]},
              open(os.path.join(ws, "findings.json"), "w"))
    json.dump({"id": "H-001", "entry_point": "src/app.py:handle", "sink": "src/app.py:run",
               "bug_class": "command-injection", "framing_id": "f1-assert", "mode": "invariant"},
              open(os.path.join(ws, "hypotheses", "H-001", "hypothesis.json"), "w"))
    json.dump({"hypotheses": {"H-001": {}}}, open(os.path.join(ws, ".hso", "state.json"), "w"))
    with open(os.path.join(ws, "events.jsonl"), "w") as f:
        f.write('{"ts":"2026-01-01T00:00:00Z","action":"a"}\n')
        f.write('{"ts":"2026-01-01T00:01:40Z","action":"b"}\n')
    case = {"id": "t", "ground_truth": {"files": ["src/app.py"], "bug_class": "command-injection", "identity": {"entry_point": "src/app.py:handle", "sink": "src/app.py:run"}}}
    m = metrics(case, ws)
    assert m["recall"] == 1, m
    assert m["false_positives"] == 0 and m["fraction_of_adjudicated_confirmations_false"] == 0.0, m
    assert m["cost_per_confirmed"]["wall_seconds"] == 100.0, m
    assert m["yield_by_framing"] == {"f1-assert": 1} and m["yield_by_mode"] == {"invariant": 1}, m
    # a confirmed finding NOT in ground truth -> false positive, recall stays per the real one
    case2 = {"id": "t2", "ground_truth": {"files": ["other.py"], "bug_class": "xss"}}
    m2 = metrics(case2, ws)
    assert m2["recall"] == 0 and m2["unadjudicated_confirmations"] == 1 and m2["fraction_of_adjudicated_confirmations_false"] is None, m2
    print("score.selfcheck OK")


def main(argv=None):
    p = argparse.ArgumentParser(description="heystackitsover eval scorer")
    p.add_argument("--case")
    p.add_argument("--workspace")
    p.add_argument("--aggregate", help="json file of [{case, workspace}]")
    p.add_argument("--selfcheck", action="store_true")
    a = p.parse_args(argv)
    if a.selfcheck:
        selfcheck()
        return 0
    if a.aggregate:
        print(json.dumps(aggregate(_load(a.aggregate, [])), indent=2))
        return 0
    if a.case and a.workspace:
        print(json.dumps(metrics(load_case(a.case), a.workspace), indent=2))
        return 0
    # default: list discoverable cases
    here = os.path.dirname(os.path.abspath(__file__))
    cases = sorted(glob.glob(os.path.join(here, "cases", "*", "case.json")))
    print("cases found:", len(cases))
    for c in cases:
        print("  ", os.path.dirname(c))
    print("usage: score.py --case DIR --workspace DIR | --aggregate pairs.json | --selfcheck")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
