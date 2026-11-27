"""Workspace discovery, state.json, events.jsonl, and share/template resolution.

A workspace is any directory tree whose root holds `.hso/state.json`. All hso state
lives in files so any step can be rerun by hand.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
import os
import time

HOME = os.path.expanduser("~")
DATA_DIR = os.environ.get("HSO_DATA_DIR", os.path.join(HOME, ".local", "share", "heystackitsover"))
WORKSPACES_DIR = os.environ.get("HSO_WORKSPACES", os.path.join(HOME, "hso-workspaces"))
AUDIT_HOME = os.path.join(DATA_DIR, "home")
MODELS_JSON = os.path.join(DATA_DIR, "models.json")


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# --- share dir: where schema/agent/skill templates live -------------------------

def _repo_root():
    """The project root when running from source (parent of this package)."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def share_dir():
    """Directory holding schemas/, agents/, skills/ templates.

    Resolution order: $HSO_SHARE, installed share, source checkout root.
    """
    env = os.environ.get("HSO_SHARE")
    if env and os.path.isdir(env):
        return env
    installed = os.path.join(DATA_DIR, "share")
    if os.path.isdir(os.path.join(installed, "schemas")):
        return installed
    return _repo_root()


def schema_path(name):
    """name like 'hypothesis' -> schemas/hypothesis.schema.json path (or None)."""
    p = os.path.join(share_dir(), "schemas", name + ".schema.json")
    return p if os.path.exists(p) else None


def load_schema(name):
    p = schema_path(name)
    if not p:
        raise FileNotFoundError("no schema named %r under %s/schemas" % (name, share_dir()))
    with open(p) as f:
        return json.load(f)


# --- json file helpers (atomic) --------------------------------------------------

def read_json(path, default=None):
    if not os.path.exists(path):
        return default
    with open(path) as f:
        return json.load(f)


def write_json(path, obj):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=os.path.dirname(os.path.abspath(path)),
                                     delete=False) as f:
        tmp = f.name
        try:
            json.dump(obj, f, indent=2, sort_keys=False)
            f.write("\n")
            f.flush()
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)


def source_hash(ws, files):
    entries = []
    for name in sorted(files):
        try:
            digest = hashlib.sha256(Path(ws.p("target", name)).read_bytes()).hexdigest()
        except OSError:
            digest = None
        entries.append([name, digest])
    return hashlib.sha256(json.dumps(entries).encode()).hexdigest()


# --- workspace discovery ---------------------------------------------------------

def find_root(start=None):
    """Walk up from `start` (default cwd) until a dir containing .hso/state.json."""
    cur = os.path.abspath(start or os.getcwd())
    while True:
        if os.path.exists(os.path.join(cur, ".hso", "state.json")):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            return None
        cur = parent


class Workspace:
    def __init__(self, root):
        self.root = os.path.abspath(root)

    # paths
    @property
    def hso_dir(self):
        return os.path.join(self.root, ".hso")

    @property
    def state_path(self):
        return os.path.join(self.hso_dir, "state.json")

    @property
    def events_path(self):
        return os.path.join(self.root, "events.jsonl")

    def p(self, *parts):
        return os.path.join(self.root, *parts)

    # state
    def load_state(self):
        return read_json(self.state_path, default={})

    def save_state(self, state):
        write_json(self.state_path, state)

    # events.jsonl -- append one line per hso action
    def append_event(self, action, stage="", agent="", hypothesis="", detail=""):
        ev = {"ts": now_iso(), "action": action, "stage": stage,
              "agent": agent, "hypothesis": hypothesis, "detail": detail}
        os.makedirs(self.root, exist_ok=True)
        with open(self.events_path, "a") as f:
            f.write(json.dumps(ev) + "\n")
        return ev

    @classmethod
    def discover(cls, start=None):
        root = find_root(start)
        return cls(root) if root else None

    @classmethod
    def create(cls, root):
        ws = cls(root)
        os.makedirs(ws.hso_dir, exist_ok=True)
        return ws


def demo():
    import tempfile
    d = tempfile.mkdtemp()
    ws = Workspace.create(d)
    ws.save_state({"phase": "init"})
    assert ws.load_state()["phase"] == "init"
    ws.append_event("test", stage="S0", detail="hello")
    assert find_root(d) == os.path.abspath(d)
    assert os.path.exists(ws.events_path)
    print("workspace.demo OK ->", d)


if __name__ == "__main__":
    demo()
