"""The hso state machine: next / submit / approve / redo / status / refresh.

Control flow lives here, in code. The conductor only dispatches what `next` names.
State is a single JSON doc (.hso/state.json). Every transition is explicit, so a
missing submission stalls the pipeline loudly and `status` names the stuck step.
"""
from __future__ import annotations

import os
import time
from pathlib import Path

from . import agentsteps, stages, workspace
from .jsonschema import validate
from .workspace import read_json, write_json

# ---------------------------------------------------------------------------
# Setup pipeline (runs once, mostly unattended). kind: script | agent | gate.
# ---------------------------------------------------------------------------
SETUP = [
    ("S1_intake", "script", None),
    ("S2_cve", "script", None),
    ("S3_threat", "agent", "threat_modeler"),
    ("S4_attacker", "agent", "attacker_modeler"),
    ("GATE_A", "gate", None),
    ("S5a_map", "script", None),
    ("S5a_annotate", "agent", "annotator"),
    ("S5b_slices", "script", None),
    ("GATE_B", "gate", None),
]

GATE_QUESTION = {
    "A": "Is the threat model and attacker model right?",
    "B": "Are these the right slices?",
    "C": "Are the assumptions for this slice right?",
    "D": "What do these findings mean?",
}


def default_budgets():
    return {"max_rounds": 3, "max_hypotheses": 8, "max_wall_seconds": 3600}


def init_state(name, repo, commit):
    return {
        "name": name,
        "repo": repo,
        "commit": commit,
        "created": workspace.now_iso(),
        "autonomy": 2,
        "budgets": default_budgets(),
        "stages": {k: "pending" for (k, _kind, _a) in SETUP},
        "slices": {},
        "hypotheses": {},
        "gate_d": "pending",
        "dispatched": {},
        "counter": {"H": 0, "SL": 0},
    }


# ---------------------------------------------------------------------------
# next: compute the frontier
# ---------------------------------------------------------------------------

def _review_snapshot(ws, letter):
    if letter == "A":
        files = [agentsteps.canonical_output(ws, step) for step in ("S3_threat", "S4_attacker")]
    else:
        files = [ws.p("findings.json")]
        for pattern in ("*/hypothesis.json", "*/trace.json", "*/refutation.json",
                        "*/verdict.json", "*/poc/*"):
            files.extend(str(path) for path in Path(ws.p("hypotheses")).glob(pattern)
                         if path.is_file())
    return {os.path.relpath(p, ws.root): agentsteps._hash_file(p) for p in sorted(files)}


def compute_next(ws, state, batch=1):
    """Return {'kind': ..., 'tasks': [...], 'gate': {...}, 'detail': str}.

    kind is one of: script, agent, gate, waiting, blocked, done.
    """
    approvals = state.get("review_snapshots", {})
    if state["stages"]["GATE_A"] == "approved" and approvals.get("A") != _review_snapshot(ws, "A"):
        state["stages"]["GATE_A"] = "pending"
        state["gate_d"] = "pending"
    if state["gate_d"] == "approved" and approvals.get("D") != _review_snapshot(ws, "D"):
        state["gate_d"] = "pending"
    tasks = []

    # 1) Setup pipeline, in order.
    for step, kind, agent in SETUP:
        st = state["stages"][step]
        if st in ("done", "approved"):
            continue
        if kind == "script":
            if st == "pending":
                return _one({"kind": "script", "step": step,
                             "cmd": _script_cmd(step), "desc": _script_desc(step)})
            # script marked waiting should not happen; treat as blocked
            return _blocked("setup step %s is in state %r" % (step, st))
        if kind == "agent":
            if st == "waiting":
                return _waiting("%s dispatched to %s, awaiting submit" % (step, agent))
            return _one(agentsteps.agent_task(ws, state, step, agent))
        if kind == "gate":
            if st == "pending":
                return _gate(gate_letter(step), agentsteps.render_gate(ws, state, gate_letter(step)))
            return _blocked("gate %s in state %r" % (step, st))

    # 2) Per-slice work for every picked slice.
    #    Collect independent agent tasks up to `batch`; serialize the PoC lane.
    poc_in_flight = any(d.get("lane") == "poc" for d in state["dispatched"].values())
    for sid in _slice_order(state):
        sl = state["slices"][sid]
        r = _slice_next(ws, state, sid, sl, poc_in_flight)
        if r is None:
            continue
        if r["kind"] == "gate":
            return _gate(r["gate"]["letter"], r["gate"])
        if r["kind"] == "waiting":
            # keep scanning other slices for parallelizable work
            continue
        if r["kind"] == "script":
            return _one(r["task"])  # scripts run inline, one at a time
        if r["kind"] == "agent":
            t = r["task"]
            if t.get("lane") == "poc":
                if poc_in_flight:
                    continue
                poc_in_flight = True
            tasks.append(t)
            if len(tasks) >= batch:
                break

    if tasks:
        return {"kind": "agent", "tasks": tasks, "detail": "%d task(s)" % len(tasks)}

    # 3) Anything dispatched but unsubmitted -> WAITING (early resume is harmless).
    if state["dispatched"]:
        return _waiting("%d task(s) dispatched, awaiting submit" % len(state["dispatched"]))

    # 4) All slices resolved -> GATE D, then done.
    if state["slices"] and _all_slices_resolved(state):
        if state["gate_d"] == "pending":
            return _gate("D", agentsteps.render_gate(ws, state, "D"))
        return {"kind": "done", "tasks": [], "detail": "audit complete"}

    if not state["slices"]:
        # GATE_B approved but no slices picked yet (picks recorded at approve time)
        return _blocked("no slices picked; edit slices/proposals.json (picked:true) and approve GATE B")

    return {"kind": "done", "tasks": [], "detail": "nothing to do"}


def _slice_next(ws, state, sid, sl, poc_in_flight):
    status = sl["status"]
    # comprehension
    if status == "picked":
        if sl.get("dossier_status") == "waiting":
            return {"kind": "waiting"}
        return {"kind": "agent", "task": agentsteps.agent_task(ws, state, "comprehend:" + sid, "comprehender")}
    if status == "comprehended":  # dossier submitted -> route (script)
        return {"kind": "script", "task": {"kind": "script", "step": "route:" + sid,
                "cmd": "hso route " + sid, "desc": "mode routing for " + sid}}
    if status == "routed":
        if sl.get("gate_c") == "approved":
            sl["status"] = "hunting"
        else:
            return {"kind": "gate", "gate": dict(agentsteps.render_gate(ws, state, "C", sid), letter="C")}
    if sl["status"] == "hunting":
        return _hunt_next(ws, state, sid, sl)
    if status == "validating":
        return _validation_next(ws, state, sid, sl, poc_in_flight)
    return None


def _hunt_next(ws, state, sid, sl):
    # Check budget caps first (rounds + wall time).
    b = state["budgets"]
    if sl.get("started") and (time.time() - sl["started"]) > b["max_wall_seconds"]:
        return _cap_slice(state, sid, sl, "wall_time")
    if len(sl.get("hypotheses", [])) >= b["max_hypotheses"]:
        return _cap_slice(state, sid, sl, "max_hypotheses")
    rounds_done = sl.get("rounds_done", 0)
    if rounds_done >= b["max_rounds"]:
        # rounds exhausted -> move to validation of whatever was found
        sl["status"] = "validating"
        return {"kind": "waiting"}
    key = "hunt:%s:r%d" % (sid, rounds_done + 1)
    if sl.get("hunt_round_status") == "waiting":
        return {"kind": "waiting"}
    if not sl.get("started"):
        sl["started"] = time.time()
    return {"kind": "agent", "task": agentsteps.agent_task(ws, state, key, "hunter")}


def _cap_slice(state, sid, sl, reason):
    sl["status"] = "validating"
    sl["capped"] = True
    sl["cap_reason"] = reason
    budget_key = "max_wall_seconds" if reason == "wall_time" else reason
    sl["cap_limit"] = state["budgets"][budget_key]
    agentsteps.ledger_append(state, sid, sl.get("mode", ""), sl.get("rounds_done", 0),
                             outcome="capped", capped=True)
    return {"kind": "waiting"}


def _validation_next(ws, state, sid, sl, poc_in_flight):
    for hid in sl.get("hypotheses", []):
        h = state["hypotheses"][hid]
        if h.get("no_viable"):
            continue
        stg = h.get("stage", "trace")
        if h.get("status") == "done":
            continue
        if h.get("dispatched"):
            continue
        if stg == "trace":
            return {"kind": "agent", "task": agentsteps.agent_task(ws, state, "trace:" + hid, "tracer")}
        if stg == "refute":
            return {"kind": "agent", "task": agentsteps.agent_task(ws, state, "refute:" + hid, "refuter")}
        if stg == "poc":
            t = agentsteps.agent_task(ws, state, "poc:" + hid, "poc_builder")
            t["lane"] = "poc"
            return {"kind": "agent", "task": t}
        if stg == "verdict":
            return {"kind": "script", "task": {"kind": "script", "step": "verdict:" + hid,
                    "cmd": "hso verdict " + hid, "desc": "compute verdict for " + hid}}
    # all hypotheses resolved -> slice done
    if all(state["hypotheses"][h].get("status") == "done" or state["hypotheses"][h].get("no_viable")
           for h in sl.get("hypotheses", [])):
        sl["status"] = "done"
    return None


# ---------------------------------------------------------------------------
# result constructors
# ---------------------------------------------------------------------------

def _one(task):
    return {"kind": task["kind"], "tasks": [task], "detail": task.get("desc", "")}


def _gate(letter, gate):
    g = dict(gate)
    g["letter"] = letter
    g["question"] = GATE_QUESTION[letter]
    return {"kind": "gate", "tasks": [], "gate": g, "detail": "GATE %s" % letter}


def _waiting(detail):
    return {"kind": "waiting", "tasks": [], "detail": detail}


def _blocked(detail):
    return {"kind": "blocked", "tasks": [], "detail": detail}


def gate_letter(step):
    return step.split("_")[-1]


# ---------------------------------------------------------------------------
# script command / description text
# ---------------------------------------------------------------------------
_SCRIPT = {
    "S1_intake": ("hso intake", "clone, pin commit, detect languages, collect docs"),
    "S2_cve": ("hso cve", "fetch NVD/GHSA (OSV fallback), fix diffs, heatmap, silent-fix"),
    "S5a_map": ("hso map", "build tier-0 call graph"),
    "S5b_slices": ("hso slices", "score and propose slices"),
}


def _script_cmd(step):
    return _SCRIPT[step][0]


def _script_desc(step):
    return _SCRIPT[step][1]


# ---------------------------------------------------------------------------
# submit: validate a submitted artifact and advance state
# ---------------------------------------------------------------------------

def submit(ws, state, step, path):
    """Validate the artifact for `step` and advance the state machine.

    Returns (ok, message). A schema or semantic failure returns (False, msg) and
    does NOT advance -- the pipeline stays stalled on this step (loud failure).
    """
    if not os.path.exists(path):
        return False, "no such file: %s" % path
    try:
        data = read_json(path)
    except (ValueError, OSError) as exc:
        return False, "cannot read submission: " + str(exc)

    handler = _submit_handler(step)
    if handler is None:
        return False, "unknown step: %s" % step
    ok, msg = handler(ws, state, step, path, data)
    if ok:
        ws.append_event("submit", stage=step, detail=msg)
    return ok, msg


def _schema_check(name, data):
    errs = validate(data, workspace.load_schema(name))
    return errs


def _submit_setup_agent(ws, state, step, path, data):
    schema = {"S3_threat": "invariant", "S4_attacker": "attacker-model",
              "S5a_annotate": None}.get(step)
    if schema:
        errs = _schema_check(schema, data)
        if errs:
            return False, "schema errors: " + "; ".join(errs)
    sem = agentsteps.semantic_check(step, data, state)
    if sem:
        return False, "semantic errors: " + "; ".join(sem)
    # place artifact at its canonical path
    dest = agentsteps.canonical_output(ws, step)
    if os.path.abspath(path) != os.path.abspath(dest):
        write_json(dest, data)
    state["stages"][step] = "done"
    state["dispatched"].pop(step, None)
    return True, "%s accepted" % step


def _submit_handler(step):
    if step in ("S3_threat", "S4_attacker", "S5a_annotate"):
        return _submit_setup_agent
    if step.startswith("comprehend:"):
        return agentsteps.submit_dossier
    if step.startswith("hunt:"):
        return agentsteps.submit_hunt
    if step.startswith("trace:"):
        return agentsteps.submit_trace
    if step.startswith("refute:"):
        return agentsteps.submit_refutation
    if step.startswith("poc:"):
        return agentsteps.submit_poc
    return None


# ---------------------------------------------------------------------------
# approve / redo
# ---------------------------------------------------------------------------

def approve(ws, state, which, note=""):
    which = which.upper() if len(which) == 1 else which
    if which in ("A", "B", "D"):
        return _approve_gate(ws, state, which, note)
    if which == "C":
        return False, "GATE C is per-slice: approve C:<slice-id>"
    if which.startswith("C:"):
        return _approve_gate_c(ws, state, which[2:], note)
    return False, "unknown gate: %s" % which


def _approve_gate(ws, state, letter, note):
    if letter == "A":
        if state["stages"]["GATE_A"] != "pending":
            return False, "GATE A not pending"
        for step, schema in (("S3_threat", "invariant"), ("S4_attacker", "attacker-model")):
            if state["stages"][step] != "done":
                return False, "GATE A requires both submitted models"
            try:
                data = read_json(agentsteps.canonical_output(ws, step))
            except (ValueError, OSError) as exc:
                return False, "cannot read model: " + str(exc)
            errors = _schema_check(schema, data)
            if not errors:
                errors = agentsteps.semantic_check(step, data, state)
            if errors:
                return False, "; ".join(errors)
        state["stages"]["GATE_A"] = "approved"
    elif letter == "B":
        if state["stages"]["GATE_B"] != "pending":
            return False, "GATE B not pending"
        picked = agentsteps.record_slice_picks(ws, state)
        if not picked:
            return False, "no slices marked picked:true in slices/proposals.json"
        state["stages"]["GATE_B"] = "approved"
    elif letter == "D":
        if (state["gate_d"] != "pending" or not state["slices"]
                or not _all_slices_resolved(state) or state["dispatched"]
                or any(h.get("status") != "done" and not h.get("no_viable")
                       for h in state["hypotheses"].values())
                or any(state["stages"][step] not in ("done", "approved") for step, _, _ in SETUP)):
            return False, "GATE D requires completed setup and resolved slices"
        state["gate_d"] = "approved"
    if letter in ("A", "D"):
        state.setdefault("review_snapshots", {})[letter] = _review_snapshot(ws, letter)
    ws.append_event("approve", stage="GATE_" + letter, detail=note)
    return True, "GATE %s approved" % letter


def _approve_gate_c(ws, state, sid, note):
    sl = state["slices"].get(sid)
    if not sl:
        return False, "no such slice: %s" % sid
    if sl.get("gate_c") == "approved":
        return False, "GATE C already approved for " + sid
    ok, msg = agentsteps.approve_assumptions(ws, state, sid)
    if not ok:
        return False, msg
    sl["gate_c"] = "approved"
    ws.append_event("approve", stage="GATE_C", detail="%s %s" % (sid, note))
    return True, "GATE C approved for " + sid


def redo(ws, state, target, substep="", note=""):
    """Reset-and-redo with archiving. target is a gate letter, slice id, or H-id."""
    return agentsteps.redo(ws, state, target, substep, note)


def auto_gate(ws, state, gate):
    """Autonomy L3: auto-resolve gates B and C within budget caps (A and D still ask).

    Called only from the `hso next` path so `status` stays read-only.
    """
    letter = gate["letter"]
    if letter == "B":
        n = state.get("autopick", 3)
        agentsteps.autopick_top_slices(ws, n)
        ok, msg = _approve_gate(ws, state, "B", "auto (L3)")
        return ok, "L3 auto-picked top %d slices; %s" % (n, msg)
    if letter == "C":
        return _approve_gate_c(ws, state, gate["slice"], "auto (L3)")
    return False, "gate %s is not auto-approvable" % letter


# ---------------------------------------------------------------------------
# slice ordering / completion
# ---------------------------------------------------------------------------

def _slice_order(state):
    return sorted(state["slices"].keys())


def _all_slices_resolved(state):
    return all(sl["status"] in ("done", "capped") for sl in state["slices"].values())


# ---------------------------------------------------------------------------
# status: name the exact stuck step
# ---------------------------------------------------------------------------

def status(ws, state):
    lines = []
    lines.append("workspace: %s  (autonomy L%d)" % (state["name"], state["autonomy"]))
    lines.append("setup:")
    for step, kind, agent in SETUP:
        lines.append("  %-14s %-7s %s" % (step, kind, state["stages"][step]))
    if state["slices"]:
        lines.append("slices:")
        for sid in _slice_order(state):
            sl = state["slices"][sid]
            extra = " CAPPED(%s)" % sl.get("cap_reason") if sl.get("capped") else ""
            lines.append("  %-8s %-12s mode=%-8s rounds=%d hyps=%d%s" % (
                sid, sl["status"], sl.get("mode", "?"),
                sl.get("rounds_done", 0), len(sl.get("hypotheses", [])), extra))
    if state["hypotheses"]:
        lines.append("hypotheses:")
        for hid in sorted(state["hypotheses"]):
            h = state["hypotheses"][hid]
            v = h.get("verdict") or h.get("stage", "?")
            lines.append("  %-8s slice=%-8s %s" % (hid, h.get("slice", "?"), v))
    nxt = compute_next(ws, state, batch=1)
    detail = nxt.get("detail", "")
    if nxt["kind"] == "gate":
        detail = "GATE %s: %s" % (nxt["gate"]["letter"], nxt["gate"]["question"])
    lines.append("next: [%s] %s" % (nxt["kind"].upper(), detail))
    return "\n".join(lines)
