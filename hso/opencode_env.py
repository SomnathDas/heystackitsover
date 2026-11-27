"""hso open and hso doctor.

`hso open` launches a private `--standalone` OpenCode server under a dedicated audit
HOME so audit sessions, saved approvals, and global config stay apart from your normal
OpenCode use. `hso doctor` checks the environment, the workspace, and audit-home
isolation.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

from . import workspace
from .models_cmd import SUBAGENTS
from .workspace import Workspace


def _opencode_version():
    # v1 prints "1.18.30"; v2 prints "opencode v2.2.6" -> take the last token, drop a leading 'v'
    try:
        r = subprocess.run(["opencode", "--version"], capture_output=True, text=True, timeout=10)
        out = (r.stdout or r.stderr).strip()
        return out.split()[-1].lstrip("v") if out else ""
    except Exception:  # noqa
        return ""


def _opencode_json(args, home=None, cwd=None, timeout=30):
    """Run an opencode command that emits JSON, under an optional HOME/cwd. Returns
    (obj, err). Read-only debug commands only (paths/agents/config)."""
    env = dict(os.environ)
    if home:
        env["HOME"] = home
    try:
        r = subprocess.run(["opencode"] + args, capture_output=True, text=True,
                           timeout=timeout, env=env, cwd=cwd)
        try:
            return json.loads(r.stdout), None
        except ValueError:
            return None, (r.stderr or r.stdout or "no output").strip().splitlines()[0]
    except Exception as e:  # noqa
        return None, str(e)


def _debug_paths(home):
    """opencode debug paths -> dict of path labels (text output 'label  value')."""
    env = dict(os.environ)
    if home:
        env["HOME"] = home
    try:
        r = subprocess.run(["opencode", "debug", "paths"], capture_output=True, text=True,
                           timeout=20, env=env)
        out = {}
        for line in r.stdout.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                out[parts[0]] = parts[1].strip()
        return out
    except Exception:  # noqa
        return {}


def _ensure_audit_home():
    cfg_dir = os.path.join(workspace.AUDIT_HOME, ".config", "opencode")
    os.makedirs(cfg_dir, exist_ok=True)
    cfg = os.path.join(cfg_dir, "opencode.jsonc")
    if not os.path.exists(cfg):
        with open(cfg, "w") as f:
            f.write("// minimal audit-home global config: no model, no AGENTS.md\n")
            json.dump({"$schema": "https://opencode.ai/config.json", "snapshots": False}, f, indent=2)
            f.write("\n")
    # make sure no global AGENTS.md leaks into agents
    stray = os.path.join(workspace.AUDIT_HOME, ".config", "opencode", "AGENTS.md")
    if os.path.exists(stray):
        os.remove(stray)
    return cfg_dir


def open_cmd(ws, no_isolate=False, dry_run=False):
    ver = _opencode_version()
    if ver.startswith("1."):
        print("WARNING: opencode %s is V1. heystackitsover requires OpenCode 2.x. "
              "The TUI dispatch loop will not work on V1." % ver)
    env = dict(os.environ)
    if not no_isolate:
        _ensure_audit_home()
        env["HOME"] = workspace.AUDIT_HOME
    # verified on 2.2.6: bare `opencode` starts the TUI and `--standalone` is a valid global
    # flag (private server instead of the shared background service).
    cmd = ["opencode", "--standalone"]
    if dry_run:
        print("cd %s" % ws.root)
        print("HOME=%s %s" % (env.get("HOME"), " ".join(cmd)))
        print("(fallback if the full TUI will not start: `opencode mini --standalone`)")
        print("conductor is the default agent; connect a provider once with /connect, pick a model")
        print("with /models, then say 'start the audit'.")
        return 0
    os.chdir(ws.root)
    try:
        os.execvpe(cmd[0], cmd, env)
    except FileNotFoundError:
        sys.exit("opencode not found on PATH")
    return 0


def doctor():
    ok = True
    print("== hso doctor ==")

    # python
    v = sys.version_info
    good = (v.major, v.minor) >= (3, 9)
    print("[%s] python %d.%d.%d (need >=3.9)" % ("ok" if good else "!!", v.major, v.minor, v.micro))
    ok = ok and good

    # git
    git = shutil.which("git")
    print("[%s] git: %s" % ("ok" if git else "!!", git or "MISSING"))
    ok = ok and bool(git)

    # opencode (2.x required; warn on 1.x)
    oc = shutil.which("opencode")
    ver = _opencode_version()
    if not oc:
        print("[!!] opencode: MISSING (install OpenCode 2.x)")
        ok = False
    elif ver.startswith("1."):
        print("[warn] opencode %s is V1; OpenCode 2.x is required for the dispatch loop" % ver)
    elif ver.startswith("2."):
        print("[ok] opencode %s" % ver)
    else:
        print("[warn] opencode version unclear: %r" % ver)

    # templates present in share
    share = workspace.share_dir()
    need = [os.path.join("agents", "conductor.md"),
            os.path.join("skills", "hso-hunt", "SKILL.md"),
            os.path.join("schemas", "hypothesis.schema.json")]
    for rel in need:
        p = os.path.join(share, rel)
        exists = os.path.exists(p)
        print("[%s] template: %s" % ("ok" if exists else "!!", rel))
        ok = ok and exists

    # workspace checks
    ws = Workspace.discover()
    if ws is None:
        print("[--] not in a workspace (skipping workspace checks)")
    else:
        agents_dir = ws.p(".opencode", "agents")
        for ag in ["conductor"] + SUBAGENTS:
            p = os.path.join(agents_dir, ag + ".md")
            e = os.path.exists(p)
            print("[%s] workspace agent: %s" % ("ok" if e else "!!", ag))
            ok = ok and e
        skill = ws.p(".opencode", "skills", "hso-hunt", "SKILL.md")
        print("[%s] workspace skill: hso-hunt" % ("ok" if os.path.exists(skill) else "!!"))
        oc_cfg = ws.p("opencode.jsonc")
        da = False
        if os.path.exists(oc_cfg):
            da = '"default_agent": "conductor"' in open(oc_cfg).read()
        print("[%s] opencode.jsonc default_agent=conductor" % ("ok" if da else "!!"))
        ok = ok and da

    # audit-home isolation: `opencode debug paths` under HOME override must relocate config
    if oc and ver.startswith("2."):
        _ensure_audit_home()
        paths = _debug_paths(workspace.AUDIT_HOME)
        cfg = paths.get("config", "")
        isolated = cfg.startswith(workspace.AUDIT_HOME)
        print("[%s] audit-home isolation: opencode config -> %s" % ("ok" if isolated else "!!", cfg or "?"))
        ok = ok and isolated
        # agents actually load (conductor primary + subagents) via `opencode debug agents`
        if ws is not None:
            agents, err = _opencode_json(["debug", "agents"], home=workspace.AUDIT_HOME, cwd=ws.root)
            if agents:
                by_id = {a.get("id"): a for a in agents}
                cond = by_id.get("conductor", {})
                cok = cond.get("mode") == "primary"
                print("[%s] opencode loads conductor (mode=%s)" % ("ok" if cok else "!!", cond.get("mode")))
                ok = ok and cok
                missing = [s for s in SUBAGENTS if by_id.get(s, {}).get("mode") != "subagent"]
                print("[%s] opencode loads 8 subagents%s" % (
                    "ok" if not missing else "!!", "" if not missing else " (missing/bad: %s)" % ",".join(missing)))
                ok = ok and not missing
            else:
                print("[warn] `opencode debug agents` returned nothing (%s)" % (err or "?"))
    else:
        print("[..] audit home: %s (isolation check needs opencode 2.x)" % workspace.AUDIT_HOME)

    print("== %s ==" % ("doctor OK" if ok else "doctor found problems"))
    return 0 if ok else 1
