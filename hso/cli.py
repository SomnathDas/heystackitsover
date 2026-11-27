"""hso command-line entrypoint. Thin: parse args, load/save workspace state, and
dispatch into machine / stages / agentsteps / models_cmd / opencode_env.

Every subcommand works by hand with no agent involved.
"""
from __future__ import annotations

import argparse
import copy
import fcntl
import hashlib
import shlex
import subprocess
import json
import os
import sys

from . import __version__, agentsteps, machine, models_cmd, opencode_env, stages, workspace
from .workspace import Workspace, read_json, write_json


def _ws_or_die():
    ws = Workspace.discover()
    if ws is None:
        sys.exit("not in an hso workspace (no .hso/state.json found above cwd)")
    return ws


def _load(ws):
    return ws.load_state()


# ---------------------------------------------------------------------------
# init
# ---------------------------------------------------------------------------

def init_local_review(args):
    source = os.path.realpath(args.name)
    if not os.path.isdir(source):
        sys.exit("local review requires an existing directory: " + source)
    if args.commit or args.force:
        sys.exit("--commit and --force apply to Git audit workspaces")
    key = hashlib.sha256(os.fsencode(source)).hexdigest()
    root = os.path.abspath(args.dir or os.path.join(workspace.DATA_DIR, "local-reviews", key))
    descriptor = os.path.join(root, "local-review.json")
    if os.path.exists(descriptor):
        if read_json(descriptor).get("source") != source:
            sys.exit("review directory already belongs to another source")
    else:
        if os.path.isdir(root) and os.listdir(root):
            sys.exit("choose an empty directory for local review metadata")
        write_json(descriptor, {"source": source})
    print("Local review initialized for " + source, flush=True)
    if args.open:
        return open_local_review(source)
    print("To open: hso init " + shlex.quote(source) + " --dir " + shlex.quote(root) + " --open")
    return 0


def open_local_review(source):
    try:
        return subprocess.call(["opencode", "--standalone"], cwd=source)
    except FileNotFoundError:
        sys.exit("OpenCode or the local source directory could not be found")


def cmd_init(a):
    name, repo = a.name, a.repo
    if repo is None and ("://" in name or name.endswith(".git") or "github.com" in name):
        repo, name = name, _name_from_repo(name)
    if repo is None:
        sys.exit("usage: hso init <name> --repo <repo>")
    name = name or _name_from_repo(repo)
    root = a.dir or os.path.join(workspace.WORKSPACES_DIR, name)
    if os.path.exists(os.path.join(root, ".hso", "state.json")) and not a.force:
        sys.exit("workspace already exists: %s (use --force)" % root)
    ws = Workspace.create(root)
    state = machine.init_state(name, repo, a.commit or "")
    _scaffold(ws)
    ws.save_state(state)
    print("initialized workspace: %s" % root)
    ok, msg = stages.intake(ws, state, repo=repo, commit=a.commit)
    ws.save_state(state)
    print(msg)
    print("next: cd %s && hso open   (or drive by hand with `hso next`)" % root)
    return 0 if ok else 1


def _name_from_repo(repo):
    base = repo.rstrip("/").split("/")[-1]
    return base[:-4] if base.endswith(".git") else base


def _scaffold(ws):
    share = workspace.share_dir()
    # opencode.jsonc (generated inline: allow-all, default_agent, snapshots:false, optional default model)
    oc = {
        "$schema": "https://opencode.ai/config.json",
        "default_agent": "conductor",
        "permissions": [{"action": "*", "resource": "*", "effect": "allow"}],
        "snapshots": False,
    }
    model_path = os.path.join(workspace.DATA_DIR, "default-model")
    try:
        with open(model_path) as f:
            model = f.read().strip()
    except FileNotFoundError:
        model = ""
    if model:
        oc["model"] = model
    with open(ws.p("opencode.jsonc"), "w") as f:
        f.write("// heystackitsover workspace config. allow-all is the entire permission story.\n")
        json.dump(oc, f, indent=2)
        f.write("\n")
    # copy agents + skills into .opencode/
    _copytree(os.path.join(share, "agents"), ws.p(".opencode", "agents"))
    _copytree(os.path.join(share, "skills"), ws.p(".opencode", "skills"))
    # git init + ignore target/ (project-root detection, design section 14)
    with open(ws.p(".gitignore"), "w") as f:
        f.write("target/\n.hso/*.tmp\n_archive/\n")
    stages._git(ws.root, "init", "-q")


def _copytree(src, dst):
    import shutil
    if not os.path.isdir(src):
        return
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst)


# ---------------------------------------------------------------------------
# next / submit / approve / redo / status
# ---------------------------------------------------------------------------

def cmd_next(a):
    ws = _ws_or_die()
    state = _load(ws)
    # Autonomy L3 auto-advances gates B and C (A and D still ask). Bounded loop.
    result = machine.compute_next(ws, state, batch=a.batch)
    for _ in range(50):
        if (result["kind"] == "gate" and state.get("autonomy") == 3
                and result["gate"]["letter"] in ("B", "C")):
            ok, msg = machine.auto_gate(ws, state, result["gate"])
            print("[L3] " + msg)
            if not ok:
                break
            result = machine.compute_next(ws, state, batch=a.batch)
            continue
        break
    if a.json:
        print(json.dumps(_next_json(result), indent=2))
    else:
        print(_render_next(result))
    ws.save_state(state)
    return 0


def _next_json(r):
    out = {"kind": r["kind"], "detail": r.get("detail", "")}
    if r["kind"] == "gate":
        out["gate"] = r["gate"]
    out["tasks"] = r.get("tasks", [])
    return out


def _render_next(r):
    k = r["kind"]
    if k == "gate":
        g = r["gate"]
        files = ", ".join(g.get("files", []))
        return ("== GATE %s ==\n%s\n\n%s\n\nfiles: %s\napprove: %s\nreject:  %s" % (
            g["letter"], g["question"], g["summary"], files, g.get("approve", ""), g.get("reject", "")))
    if k == "waiting":
        return "[WAITING] %s" % r["detail"]
    if k == "blocked":
        return "[BLOCKED] %s" % r["detail"]
    if k == "done":
        return "[DONE] %s" % r["detail"]
    lines = ["[%s] %s" % (k.upper(), r.get("detail", ""))]
    for t in r.get("tasks", []):
        if t["kind"] == "script":
            lines.append("  run: %s   # %s" % (t["cmd"], t.get("desc", "")))
        else:
            lines.append("  spawn subagent: %s" % t["agent"])
            lines.append("    PROMPT: %s" % t["prompt"])
            lines.append("    then:   %s" % t["submit"])
    return "\n".join(lines)


def cmd_submit(a):
    ws = _ws_or_die()
    state = _load(ws)
    ok, msg = machine.submit(ws, state, a.step, a.path)
    print(("ok: " if ok else "REJECTED: ") + msg)
    if ok:
        ws.save_state(state)
    return 0 if ok else 1


def cmd_approve(a):
    ws = _ws_or_die()
    state = _load(ws)
    ok, msg = machine.approve(ws, state, a.gate, a.note or "")
    print(("ok: " if ok else "error: ") + msg)
    if ok:
        ws.save_state(state)
    return 0 if ok else 1


def cmd_redo(a):
    ws = _ws_or_die()
    state = _load(ws)
    ok, msg = machine.redo(ws, state, a.target, a.substep or "", a.note or "")
    print(("ok: " if ok else "error: ") + msg)
    if ok:
        ws.save_state(state)
    return 0 if ok else 1


def cmd_status(a):
    ws = _ws_or_die()
    state = _load(ws)
    print(machine.status(ws, copy.deepcopy(state)))
    return 0


# ---------------------------------------------------------------------------
# scripted stages
# ---------------------------------------------------------------------------

def _run_stage(fn, *args):
    ws = _ws_or_die()
    state = _load(ws)
    ok, msg = fn(ws, state, *args)
    print(msg)
    if ok:
        ws.save_state(state)
    return 0 if ok else 1


def cmd_intake(a):
    return _run_stage(stages.intake)


def cmd_cve(a):
    return _run_stage(stages.cve)


def cmd_fixes(a):
    ws = _ws_or_die()
    state = _load(ws)
    nvd = read_json(ws.p("intel", "advisories", "nvd.json"), {"vulnerabilities": []})
    tgt = read_json(ws.p("intel", "target.json"), {})
    org, proj = stages._parse_github(tgt.get("repo", ""))
    fixes = stages._resolve_fixes(ws, nvd.get("vulnerabilities", []), org, proj)
    stages._build_heatmap(ws, fixes)
    stages._silent_fix_mining(ws)
    print("fixes/heatmap/silent-fixes rebuilt (%d fix commits)" % len(fixes))
    return 0


def cmd_map(a):
    return _run_stage(stages.mapgen)


def cmd_slices(a):
    return _run_stage(stages.slices)


def cmd_route(a):
    return _run_stage(stages.route, a.slice)


def cmd_q(a):
    ws = _ws_or_die()
    print(stages.q(ws, a.what, a.arg))
    return 0


def cmd_verdict(a):
    ws = _ws_or_die()
    state = _load(ws)
    ok, msg = agentsteps.compute_verdict(ws, state, a.hypothesis)
    print(("ok: " if ok else "error: ") + msg)
    if ok:
        ws.save_state(state)
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# review / report / refresh / show / events / autonomy / budget
# ---------------------------------------------------------------------------

def cmd_review(a):
    ws = _ws_or_die()
    print(agentsteps.review(ws, _load(ws)))
    return 0


def cmd_report(a):
    ws = _ws_or_die()
    state = _load(ws)
    agentsteps.flush_ledger(ws, state)
    print(agentsteps.report(ws, state))
    return 0


def cmd_refresh(a):
    ws = _ws_or_die()
    state = _load(ws)
    stages.cve(ws, state)
    requeued = _requeue_changed(ws, state)
    ws.save_state(state)
    print("refresh: advisories re-pulled; %d slice(s) requeued (source changed)" % requeued)
    return 0


def _requeue_changed(ws, state):
    n = 0
    for sid, sl in state["slices"].items():
        h = workspace.source_hash(ws, sl.get("files", []))
        if sl.get("source_hash") != h and sl["status"] in ("done", "capped"):
            sl.update({"status": "picked", "dossier_status": "pending", "gate_c": "pending",
                       "rounds_done": 0, "capped": False})
            for hid in sl.get("hypotheses", []):
                state["hypotheses"][hid]["verdict"] = "needs_validation"
                agentsteps._record_finding(ws, {
                    "hypothesis_id": hid, "verdict": "needs_validation",
                    "unresolved_fact": "Source baseline changed or was unavailable",
                })
            state["gate_d"] = "pending"
            n += 1
        sl["source_hash"] = h
    return n


def cmd_show(a):
    ws = _ws_or_die()
    hid = a.hypothesis
    for part in ("hypothesis.json", "trace.json", "refutation.json", "poc/result.json", "verdict.json"):
        p = ws.p("hypotheses", hid, part)
        if os.path.exists(p):
            print("--- %s ---" % part)
            print(json.dumps(read_json(p), indent=2))
    return 0


def cmd_events(a):
    ws = _ws_or_die()
    if not os.path.exists(ws.events_path):
        print("(no events yet)")
        return 0
    lines = open(ws.events_path).read().splitlines()
    for line in lines[-a.n:]:
        e = json.loads(line)
        print("%s %-14s %-12s %-10s %s" % (e["ts"], e.get("action", ""), e.get("stage", ""),
                                           e.get("agent", ""), e.get("detail", "")))
    return 0


def cmd_autonomy(a):
    ws = _ws_or_die()
    state = _load(ws)
    state["autonomy"] = a.level
    ws.save_state(state)
    print("autonomy set to L%d" % a.level)
    return 0


def cmd_budget(a):
    ws = _ws_or_die()
    state = _load(ws)
    b = state["budgets"]
    if a.rounds is not None:
        b["max_rounds"] = a.rounds
    if a.hyps is not None:
        b["max_hypotheses"] = a.hyps
    if a.wall is not None:
        b["max_wall_seconds"] = a.wall
    ws.save_state(state)
    print("budgets: %s" % json.dumps(b))
    return 0


# ---------------------------------------------------------------------------
# open / models / doctor  (delegated)
# ---------------------------------------------------------------------------

def cmd_open(a):
    descriptor = os.path.join(os.getcwd(), "local-review.json")
    if os.path.isfile(descriptor) and not Workspace.discover():
        source = read_json(descriptor).get("source")
        if not isinstance(source, str) or not os.path.isdir(source):
            sys.exit("local review source directory is unavailable")
        if a.dry_run:
            print("Working directory: " + source)
            print("opencode --standalone")
            return 0
        return open_local_review(source)
    return opencode_env.open_cmd(_ws_or_die(), no_isolate=a.no_isolate, dry_run=a.dry_run)


def cmd_models(a):
    return models_cmd.run(a)


def cmd_doctor(a):
    return opencode_env.doctor()


# ---------------------------------------------------------------------------
# argument parser
# ---------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(prog="hso", description="heystackitsover: vuln-research workflow for OpenCode 2")
    p.add_argument("--version", action="version", version="hso " + __version__)
    sub = p.add_subparsers(dest="cmd")

    s = sub.add_parser("init", help="create a workspace and clone the target")
    s.add_argument("name")
    s.add_argument("--open", action="store_true", help="open the local working directory in OpenCode")
    s.add_argument("--repo")
    s.add_argument("--commit")
    s.add_argument("--dir")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("next", help="name the next task / gate")
    s.add_argument("--batch", type=int, default=1)
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_next)

    s = sub.add_parser("submit", help="validate and accept an agent artifact")
    s.add_argument("step")
    s.add_argument("path")
    s.set_defaults(fn=cmd_submit)

    s = sub.add_parser("approve", help="approve a gate (A/B/C:<slice>/D)")
    s.add_argument("gate")
    s.add_argument("--note")
    s.set_defaults(fn=cmd_approve)

    s = sub.add_parser("redo", help="reset-and-redo a gate/slice/hypothesis step")
    s.add_argument("target")
    s.add_argument("substep", nargs="?")
    s.add_argument("--note")
    s.set_defaults(fn=cmd_redo)

    for name, fn, help_ in [
        ("status", cmd_status, "show pipeline state and the next step"),
        ("intake", cmd_intake, "S1: clone/pin/detect"),
        ("cve", cmd_cve, "S2: advisories, fixes, heatmap, silent-fix"),
        ("fixes", cmd_fixes, "rebuild fixes/heatmap/silent-fixes"),
        ("map", cmd_map, "S5a: build tier-0 call graph"),
        ("slices", cmd_slices, "S5b: score and propose slices"),
        ("review", cmd_review, "walk the needs_validation queue"),
        ("report", cmd_report, "write a findings report"),
        ("refresh", cmd_refresh, "re-pull advisories and requeue changed slices"),
        ("doctor", cmd_doctor, "environment + workspace checks"),
    ]:
        sp = sub.add_parser(name, help=help_)
        sp.set_defaults(fn=fn)

    s = sub.add_parser("route", help="S5d: route a slice to a hunt mode")
    s.add_argument("slice")
    s.set_defaults(fn=cmd_route)

    s = sub.add_parser("verdict", help="compute a verdict for a hypothesis")
    s.add_argument("hypothesis")
    s.set_defaults(fn=cmd_verdict)

    s = sub.add_parser("q", help="query the map")
    s.add_argument("what", choices=["callers", "callees", "entrypoints", "sinks"])
    s.add_argument("arg", nargs="?")
    s.set_defaults(fn=cmd_q)

    s = sub.add_parser("show", help="print a hypothesis bundle")
    s.add_argument("hypothesis")
    s.set_defaults(fn=cmd_show)

    s = sub.add_parser("events", help="tail events.jsonl")
    s.add_argument("-n", type=int, default=20)
    s.set_defaults(fn=cmd_events)

    s = sub.add_parser("autonomy", help="set the autonomy dial (1-3)")
    s.add_argument("level", type=int, choices=[1, 2, 3])
    s.set_defaults(fn=cmd_autonomy)

    s = sub.add_parser("budget", help="set per-slice budget caps")
    s.add_argument("--rounds", type=int)
    s.add_argument("--hyps", type=int)
    s.add_argument("--wall", type=int, help="max wall seconds per slice")
    s.set_defaults(fn=cmd_budget)

    s = sub.add_parser("open", help="launch OpenCode 2 (private server, audit home)")
    s.add_argument("--no-isolate", action="store_true")
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(fn=cmd_open)

    s = sub.add_parser("models", help="list/pin/show/reset per-agent model pins")
    s.add_argument("action", nargs="?", choices=["list", "pin", "show", "reset"], default="show")
    s.add_argument("--mode", type=int, choices=[1, 2, 3, 4], help="pin mode")
    s.add_argument("--model", help="provider/model#variant")
    s.add_argument("--agent", help="agent id (mode 4)")
    s.add_argument("--tier", choices=["strong", "light"], help="tier (mode 3)")
    s.set_defaults(fn=cmd_models)

    return p


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    p = build_parser()
    a = p.parse_args(argv)
    if not getattr(a, "cmd", None):
        p.print_help()
        return 0
    if a.cmd in {"open", "models", "events", "doctor"}:
        return a.fn(a)
    if a.cmd == "init":
        if a.repo is None and (a.open or os.path.isdir(a.name)):
            return init_local_review(a)
        if a.open:
            p.error("--open applies to local review: hso init DIRECTORY --open")
        name = a.name
        if a.repo is None and ("://" in name or name.endswith(".git") or "github.com" in name):
            name = _name_from_repo(name)
        ws = Workspace(a.dir or os.path.join(workspace.WORKSPACES_DIR, name))
        os.makedirs(ws.hso_dir, exist_ok=True)
    else:
        ws = _ws_or_die()
    with open(ws.p(".hso", "command.lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        marker = ws.p(".hso", "pending-command.json")
        if a.cmd in {"status", "show", "q", "review"}:
            return a.fn(a)
        if os.path.exists(marker):
            print(f"Interrupted command marker at {marker}. Inspect state, artifacts, and events, "
                  "then remove the marker to resume.", file=sys.stderr)
            return 1
        write_json(marker, {"command": a.cmd})
        result = a.fn(a)
        os.unlink(marker)
        return result


if __name__ == "__main__":
    sys.exit(main())
