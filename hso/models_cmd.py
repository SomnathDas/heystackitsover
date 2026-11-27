"""hso models -- optional per-agent model pins. The default is no pins: everything
runs on the model you pick in the TUI. The conductor is never pinned (it runs on the
TUI model). Pins are written into workspace agent files and saved as the default for
new workspaces in ~/.local/share/heystackitsover/models.json.
"""
from __future__ import annotations

import os
import subprocess

from . import workspace
from .workspace import Workspace, read_json, write_json

SUBAGENTS = ["threat_modeler", "attacker_modeler", "annotator", "comprehender",
             "hunter", "tracer", "refuter", "poc_builder"]
STRONG = ["threat_modeler", "attacker_modeler", "hunter", "tracer", "refuter", "poc_builder"]
LIGHT = ["annotator", "comprehender"]
SUGGEST = {a: ("strong" if a in STRONG else "light") for a in SUBAGENTS}


def run(a):
    action = a.action or "show"
    if action == "list":
        return _list()
    if action == "show":
        return _show()
    if action == "reset":
        return _reset()
    if action == "pin":
        return _pin(a)
    print("usage: hso models {list|show|pin|reset}")
    return 1


def _opencode_models():
    # Run under the audit HOME so the list matches the TUI audit env and avoids the
    # shared background service's "port already in use" error (verified on 2.2.6).
    env = dict(os.environ)
    os.makedirs(workspace.AUDIT_HOME, exist_ok=True)
    env["HOME"] = workspace.AUDIT_HOME
    try:
        r = subprocess.run(["opencode", "models"], capture_output=True, text=True,
                           timeout=30, env=env)
        return r.stdout.strip(), r.stderr.strip()
    except Exception as e:  # noqa
        return "", str(e)


def _list():
    out, err = _opencode_models()
    if not out:
        print("no models reported by `opencode models`.")
        print("connect a provider: `hso open`, then `/connect` in the audit home, then retry.")
        print("(you can also copy a provider/model#variant from the TUI /models picker into"
              " `hso models pin`.)")
        if err:
            print("(stderr: %s)" % err)
        return 0
    # opencode's free tier (opencode/*) lists even with no provider; connecting one adds more.
    print(out)
    return 0


def _ws_agents_dir():
    ws = Workspace.discover()
    return ws.p(".opencode", "agents") if ws else None


def _show():
    pins = read_json(workspace.MODELS_JSON, {}) or {}
    agents_dir = _ws_agents_dir()
    print("conductor: inherits the TUI model (cannot be pinned)")
    for ag in SUBAGENTS:
        model = None
        if agents_dir:
            model = _get_model_line(os.path.join(agents_dir, ag + ".md"))
        model = model or pins.get(ag)
        tag = "pinned: %s" % model if model else "inherits the TUI model"
        print("%-16s %-8s %s" % (ag, "[%s]" % SUGGEST[ag], tag))
    return 0


def _reset():
    agents_dir = _ws_agents_dir()
    if agents_dir:
        for ag in SUBAGENTS:
            _set_model_line(os.path.join(agents_dir, ag + ".md"), None)
    write_json(workspace.MODELS_JSON, {})
    print("all pins removed; everything inherits the TUI model.")
    return 0


def _pin(a):
    mode = a.mode
    if mode is None or (mode in (2, 4) and not a.model) or (mode == 3 and (not a.model or not a.tier)):
        print("pin usage:")
        print("  --mode 2 --model P/M#v                 one model for all 8 subagents")
        print("  --mode 3 --tier strong --model P/M#v   per tier (run once per tier)")
        print("  --mode 4 --agent hunter --model P/M#v   one agent")
        return 1
    targets = []
    if mode == 2:
        targets = SUBAGENTS
    elif mode == 3:
        targets = STRONG if a.tier == "strong" else LIGHT
    elif mode == 4:
        if a.agent not in SUBAGENTS:
            print("unknown agent: %s (choices: %s)" % (a.agent, ", ".join(SUBAGENTS)))
            return 1
        targets = [a.agent]
    pins = read_json(workspace.MODELS_JSON, {}) or {}
    agents_dir = _ws_agents_dir()
    for ag in targets:
        pins[ag] = a.model
        if agents_dir:
            _set_model_line(os.path.join(agents_dir, ag + ".md"), a.model)
    write_json(workspace.MODELS_JSON, pins)
    print("pinned %s -> %s" % (", ".join(targets), a.model))
    if not agents_dir:
        print("(not in a workspace; saved as default for new workspaces only)")
    return 0


# --- frontmatter model: line editing -------------------------------------------

def _get_model_line(path):
    if not os.path.exists(path):
        return None
    for line in open(path):
        if line.startswith("model:"):
            return line.split(":", 1)[1].strip()
    return None


def _set_model_line(path, model):
    if not os.path.exists(path):
        return False
    lines = open(path).read().split("\n")
    if not lines or lines[0].strip() != "---":
        return False
    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end = i
            break
    if end is None:
        return False
    fm = [l for l in lines[1:end] if not l.startswith("model:")]
    if model:
        insert_at = len(fm)
        for i, l in enumerate(fm):
            if l.startswith("mode:"):
                insert_at = i + 1
                break
        fm.insert(insert_at, "model: " + model)
    new = ["---"] + fm + ["---"] + lines[end + 1:]
    with open(path, "w") as f:
        f.write("\n".join(new))
    return True
