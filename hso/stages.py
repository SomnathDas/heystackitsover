"""Scripted stages (no agent): S1 intake, S2 CVE research, S5a map, S5b slices,
S5d mode routing, and the `hso q` map queries.

All network and git work is best-effort with short timeouts; failure degrades to an
empty artifact plus a recorded note, never a crash. The pipeline stalls loudly only
when a *submission* is missing, not when the network is down.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import urllib.error
import urllib.request

from . import workspace
from .workspace import read_json, write_json

HTTP_TIMEOUT = 12
UA = {"User-Agent": "heystackitsover/0.1 (+local audit tool)"}

LANG_EXT = {
    ".py": "python", ".js": "javascript", ".ts": "typescript", ".jsx": "javascript",
    ".tsx": "typescript", ".go": "go", ".rs": "rust", ".c": "c", ".h": "c",
    ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp", ".java": "java", ".rb": "ruby",
    ".php": "php", ".cs": "csharp",
}
SINK_NAMES = ("exec", "system", "popen", "eval", "compile", "pickle", "loads",
              "query", "execute", "open", "subprocess", "os.system", "deserialize",
              "yaml.load", "marshal", "unserialize", "fopen", "sprintf", "strcpy")
ENTRY_HINTS = ("main", "handler", "handle", "route", "serve", "dispatch", "parse",
               "read", "recv", "process", "run", "listen", "accept")
SEC_WORDS = ("security", "vuln", "cve", "overflow", "injection", "xss", "csrf",
             "auth", "bypass", "sanitize", "escape", "traversal", "ssrf", "rce",
             "disclosure", "dos ", "crash", "oob", "use-after-free", "double free")


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def _git(cwd, *args):
    try:
        r = subprocess.run(["git", "-C", cwd] + list(args), capture_output=True,
                           text=True, timeout=120)
        return r.returncode, r.stdout, r.stderr
    except Exception as e:  # noqa
        return 1, "", str(e)


def _http_json(url, data=None, headers=None):
    hdr = dict(UA)
    if headers:
        hdr.update(headers)
    body = json.dumps(data).encode() if data is not None else None
    if body is not None:
        hdr["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=hdr)
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:
            return json.loads(r.read().decode()), None
    except Exception as e:  # noqa
        return None, str(e)


def _parse_github(repo):
    m = re.search(r"github\.com[/:]([^/]+)/([^/.]+)", repo or "")
    return (m.group(1), m.group(2)) if m else (None, None)


# ---------------------------------------------------------------------------
# S1 intake
# ---------------------------------------------------------------------------

def intake(ws, state, repo=None, commit=None):
    repo = repo or state.get("repo")
    target = ws.p("target")
    if not os.path.isdir(os.path.join(target, ".git")):
        os.makedirs(ws.root, exist_ok=True)
        rc, out, err = _git(ws.root, "clone", repo, "target")
        if rc != 0:
            return False, "git clone failed: %s" % err.strip()
    requested = commit or state.get("requested_commit") or state.get("commit")
    state["requested_commit"] = requested
    if requested:
        rc, resolved, err = _git(target, "rev-parse", "--verify", "--end-of-options", requested + "^{commit}")
        if rc:
            return False, "cannot resolve requested revision: " + err.strip()
        rc, _, err = _git(target, "checkout", "--detach", resolved.strip())
        if rc:
            return False, "checkout failed: " + err.strip()
    rc, head, err = _git(target, "rev-parse", "--verify", "HEAD")
    commit = head.strip()
    if rc or not commit or (requested and commit != resolved.strip()):
        return False, "could not verify checkout: " + err.strip()

    languages, readme, security_md, docs = _scan_tree(target)
    tgt = {"name": state["name"], "repo": repo, "commit": commit,
           "requested_commit": requested, "languages": sorted(languages), "readme": readme,
           "security_md": security_md, "docs": docs}
    write_json(ws.p("intel", "target.json"), tgt)
    state["commit"] = commit
    state["stages"]["S1_intake"] = "done"
    ws.append_event("intake", stage="S1_intake", detail="commit=%s langs=%s" % (commit[:10], ",".join(sorted(languages))))
    return True, "intake done: %s @ %s (%s)" % (state["name"], commit[:10], ",".join(sorted(languages)) or "no langs")


def _scan_tree(target):
    languages, docs = set(), []
    readme = security_md = None
    for root, dirs, files in os.walk(target):
        if ".git" in dirs:
            dirs.remove(".git")
        for fn in files:
            rel = os.path.relpath(os.path.join(root, fn), target)
            ext = os.path.splitext(fn)[1].lower()
            if ext in LANG_EXT:
                languages.add(LANG_EXT[ext])
            low = fn.lower()
            if low.startswith("readme") and readme is None:
                readme = rel
            if low in ("security.md", "security"):
                security_md = rel
            if rel.split(os.sep)[0] in ("docs", "doc") and ext in (".md", ".rst", ".txt"):
                docs.append(rel)
    return languages, readme, security_md, docs[:200]


# ---------------------------------------------------------------------------
# S2 CVE research
# ---------------------------------------------------------------------------

def cve(ws, state):
    tgt = read_json(ws.p("intel", "target.json"), {})
    name = state.get("name") or tgt.get("name", "")
    repo = tgt.get("repo", state.get("repo", ""))
    adv_dir = ws.p("intel", "advisories")
    os.makedirs(adv_dir, exist_ok=True)
    notes = []

    nvd, err = _http_json(
        "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=%s&resultsPerPage=20"
        % urllib.request.quote(name))
    nvd_items = (nvd or {}).get("vulnerabilities", []) if nvd else []
    if err:
        notes.append("NVD: " + err)
    write_json(os.path.join(adv_dir, "nvd.json"), nvd or {"note": err, "vulnerabilities": []})

    org, proj = _parse_github(repo)
    ghsa_items = []
    if org:
        ghsa, gerr = _http_json("https://api.github.com/repos/%s/%s/security-advisories?per_page=20" % (org, proj))
        if isinstance(ghsa, list):
            ghsa_items = ghsa
        if gerr:
            notes.append("GHSA: " + gerr)
        write_json(os.path.join(adv_dir, "ghsa.json"), ghsa if isinstance(ghsa, list) else {"note": gerr})

    # OSV fallback ONLY when both NVD and GHSA are empty. Query by the pinned commit
    # (robust: needs no ecosystem), falling back to package name.
    osv_items = []
    if not nvd_items and not ghsa_items:
        commit = state.get("commit", "")
        query = {"commit": commit} if commit else {"package": {"name": proj or name}}
        osv, oerr = _http_json("https://api.osv.dev/v1/query", data=query)
        osv_items = (osv or {}).get("vulns", []) if osv else []
        notes.append("OSV fallback used" + ((" (" + oerr + ")") if oerr else ""))
        write_json(os.path.join(adv_dir, "osv.json"), osv or {"note": oerr, "vulns": []})

    fixes = _resolve_fixes(ws, nvd_items, org, proj)
    heatmap = _build_heatmap(ws, fixes)
    silent = _silent_fix_mining(ws)

    summary = {"nvd": len(nvd_items), "ghsa": len(ghsa_items), "osv": len(osv_items),
               "fix_commits": len(fixes), "silent_fixes": len(silent.get("commits", [])),
               "notes": notes}
    write_json(ws.p("intel", "advisories", "summary.json"), summary)
    state["stages"]["S2_cve"] = "done"
    ws.append_event("cve", stage="S2_cve", detail=json.dumps(summary))
    return True, "cve research: NVD=%d GHSA=%d OSV=%d fixes=%d silent=%d %s" % (
        len(nvd_items), len(ghsa_items), len(osv_items), len(fixes),
        len(silent.get("commits", [])), ("| " + "; ".join(notes)) if notes else "")


def _resolve_fixes(ws, nvd_items, org, proj):
    """Pull fix-commit SHAs from NVD references; store diffs from the local clone."""
    fixes = {}
    target = ws.p("target")
    fx_dir = ws.p("intel", "fixes")
    os.makedirs(fx_dir, exist_ok=True)
    for item in nvd_items:
        cveid = item.get("cve", {}).get("id", "")
        for ref in item.get("cve", {}).get("references", []):
            url = ref.get("url", "")
            m = re.search(r"/commit/([0-9a-f]{7,40})", url)
            if not m:
                continue
            sha = m.group(1)
            rc, diff, _ = _git(target, "show", "--format=%H", sha)
            if rc == 0 and diff:
                with open(os.path.join(fx_dir, "%s-%s.diff" % (cveid, sha[:10])), "w") as f:
                    f.write(diff)
                fixes.setdefault(cveid, []).append(sha)
    return fixes


def _build_heatmap(ws, fixes):
    fx_dir = ws.p("intel", "fixes")
    files, funcs = {}, {}
    if os.path.isdir(fx_dir):
        for fn in os.listdir(fx_dir):
            if not fn.endswith(".diff"):
                continue
            for line in open(os.path.join(fx_dir, fn), errors="ignore"):
                m = re.match(r"\+\+\+ b/(.+)", line)
                if m:
                    files[m.group(1)] = files.get(m.group(1), 0) + 1
                m2 = re.match(r"@@.*@@\s*(?:def|func|function)?\s*([A-Za-z_][A-Za-z0-9_]*)", line)
                if m2:
                    funcs[m2.group(1)] = funcs.get(m2.group(1), 0) + 1
    hm = {"files": files, "functions": funcs}
    write_json(os.path.join(fx_dir, "heatmap.json"), hm)
    return hm


def _silent_fix_mining(ws):
    target = ws.p("target")
    rc, log, _ = _git(target, "log", "--no-merges", "--format=%H%x09%s", "-n", "800")
    commits = []
    if rc == 0:
        for line in log.splitlines():
            if "\t" not in line:
                continue
            sha, subj = line.split("\t", 1)
            low = subj.lower()
            if any(w in low for w in SEC_WORDS) and "cve" not in low:
                commits.append({"sha": sha, "subject": subj})
    out = {"commits": commits[:100]}
    write_json(ws.p("intel", "fixes", "silent-fixes.json"), out)
    return out


# ---------------------------------------------------------------------------
# S5a map (tier-0: stdlib regex and file-level name matching)
# ---------------------------------------------------------------------------

def mapgen(ws, state):
    target = ws.p("target")
    db_path = ws.p("map", "map.db")
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    if os.path.exists(db_path):
        os.remove(db_path)
    con = sqlite3.connect(db_path)
    con.executescript(
        "CREATE TABLE files(path TEXT PRIMARY KEY, lang TEXT, loc INTEGER, summary TEXT,"
        " git_commits INTEGER, git_last TEXT);"
        "CREATE TABLE symbols(file TEXT, name TEXT, kind TEXT, line INTEGER);"
        "CREATE TABLE edges(caller TEXT, callee TEXT, confidence TEXT);")
    tier = "regex-fallback"
    files_list = []
    for root, dirs, files in os.walk(target):
        if ".git" in dirs:
            dirs.remove(".git")
        for fn in files:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in LANG_EXT:
                continue
            path = os.path.join(root, fn)
            rel = os.path.relpath(path, target)
            lang = LANG_EXT[ext]
            try:
                src = open(path, errors="ignore").read()
            except OSError:
                continue
            loc = src.count("\n") + 1
            commits, last = _git_stats(target, rel)
            con.execute("INSERT OR REPLACE INTO files VALUES(?,?,?,?,?,?)",
                        (rel, lang, loc, "", commits, last))
            defs = _extract_defs(src, lang)
            for name, line in defs:
                con.execute("INSERT INTO symbols VALUES(?,?,?,?)", (rel, name, "function", line))
            files_list.append({"path": rel, "lang": lang, "functions": [d[0] for d in defs]})
    con.commit()
    con.close()
    write_json(ws.p("map", "files.json"), {"tier": tier, "files": files_list})
    state["stages"]["S5a_map"] = "done"
    state["_map_tier"] = tier
    ws.append_event("map", stage="S5a_map", detail="tier=%s files=%d" % (tier, len(files_list)))
    return True, "map built (%s): %d files" % (tier, len(files_list))


def _git_stats(target, rel):
    rc, out, _ = _git(target, "log", "--format=%aI", "--", rel)
    lines = out.splitlines() if rc == 0 else []
    return (len(lines), lines[0] if lines else "")


_DEF_PATTERNS = {
    "python": re.compile(r"^\s*def\s+([A-Za-z_]\w*)", re.M),
    "go": re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)", re.M),
    "javascript": re.compile(r"(?:function\s+([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*=\s*(?:async\s*)?\()", re.M),
    "typescript": re.compile(r"(?:function\s+([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*=\s*(?:async\s*)?\()", re.M),
    "c": re.compile(r"^[A-Za-z_][\w\s\*]+?\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*\{", re.M),
    "cpp": re.compile(r"^[A-Za-z_][\w\s\*:<>]+?\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*\{", re.M),
    "java": re.compile(r"(?:public|private|protected|static|\s)+[\w<>\[\]]+\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*\{", re.M),
    "ruby": re.compile(r"^\s*def\s+([A-Za-z_]\w*)", re.M),
    "php": re.compile(r"function\s+([A-Za-z_]\w*)\s*\(", re.M),
    "rust": re.compile(r"\bfn\s+([A-Za-z_]\w*)", re.M),
}


def _extract_defs(src, lang):
    pat = _DEF_PATTERNS.get(lang)
    if not pat:
        return []
    out = []
    for m in pat.finditer(src):
        name = next((g for g in m.groups() if g), None)
        if name:
            out.append((name, src.count("\n", 0, m.start()) + 1))
    return out


# ---------------------------------------------------------------------------
# S5b slice proposals
# ---------------------------------------------------------------------------

def slices(ws, state):
    db_path = ws.p("map", "map.db")
    if not os.path.exists(db_path):
        return False, "no map; run `hso map` first"
    am = read_json(ws.p("models", "attacker-model.json"), {"personas": []})
    heatmap = read_json(ws.p("intel", "fixes", "heatmap.json"), {"files": {}, "functions": {}})
    con = sqlite3.connect(db_path)
    files = {r[0]: {"lang": r[1], "loc": r[2], "commits": r[4], "last": r[5]}
             for r in con.execute("SELECT path,lang,loc,summary,git_commits,git_last FROM files")}
    sinks_by_file = _sinks_by_file(ws, files)
    entry_syms = [(r[0], r[1]) for r in con.execute("SELECT file,name FROM symbols")
                  if any(h in r[1].lower() for h in ENTRY_HINTS)]
    con.close()

    personas = am.get("personas") or [{"id": "P-default", "name": "default", "entry_points": []}]
    proposals, seen = [], set()
    n = 0
    for p in personas:
        for fpath, sym in entry_syms:
            fileset = _one_hop_fileset(ws, fpath)
            key = (p["id"], tuple(sorted(fileset)))
            if key in seen:
                continue
            seen.add(key)
            n += 1
            score, signals = _score_slice(fileset, files, heatmap, sinks_by_file)
            proposals.append({
                "id": "SL-%02d" % n, "persona_id": p["id"],
                "rationale": "%s -> %s (entry %s); sinks=%d heat=%.1f youth=%.1f" % (
                    p.get("name"), fpath, sym, signals["sinks"], signals["heat"], signals["youth"]),
                "score": round(score, 3), "signals": signals,
                "entry_points": ["%s:%s" % (fpath, sym)], "files": sorted(fileset), "picked": False,
            })
    proposals.sort(key=lambda x: -x["score"])
    for p in proposals:
        p["id"] = "SL-%02d" % (proposals.index(p) + 1)
    write_json(ws.p("slices", "proposals.json"), {"proposals": proposals[:40]})
    state["stages"]["S5b_slices"] = "done"
    ws.append_event("slices", stage="S5b_slices", detail="%d proposals" % len(proposals))
    return True, "slice proposals: %d (top score %.2f)" % (
        len(proposals), proposals[0]["score"] if proposals else 0.0)


def _sinks_by_file(ws, files):
    out = {}
    for rel in files:
        try:
            src = open(ws.p("target", rel), errors="ignore").read()
        except OSError:
            continue
        c = sum(src.count(s) for s in SINK_NAMES)
        if c:
            out[rel] = c
    return out


def _one_hop_fileset(ws, fpath):
    """Files in the same directory as the entry file (cheap 1-hop proxy)."""
    d = os.path.dirname(fpath)
    fileset = {fpath}
    full = ws.p("target", d)
    if os.path.isdir(full):
        for fn in os.listdir(full):
            rel = os.path.join(d, fn) if d else fn
            if os.path.splitext(fn)[1].lower() in LANG_EXT:
                fileset.add(rel)
    return fileset


def _score_slice(fileset, files, heatmap, sinks_by_file):
    heat = sum(heatmap["files"].get(f, 0) for f in fileset)
    sinks = sum(sinks_by_file.get(f, 0) for f in fileset)
    youth = 0.0
    for f in fileset:
        info = files.get(f, {})
        if info.get("commits", 0) and info["commits"] <= 3:
            youth += 1.0  # few commits = unscrutinized
    reach = len(fileset)
    score = 3.0 * heat + 1.5 * sinks + 1.0 * youth + 0.2 * reach
    return score, {"heat": float(heat), "sinks": float(sinks), "youth": youth,
                   "reach": reach}


# ---------------------------------------------------------------------------
# S5d mode routing (evidence -> variant / invariant / novel)
# ---------------------------------------------------------------------------

def route(ws, state, sid):
    sl = state["slices"].get(sid)
    if not sl:
        return False, "no such slice: %s" % sid
    dossier = read_json(ws.p("slices", "dossiers", sid + ".json"), {})
    heatmap = read_json(ws.p("intel", "fixes", "heatmap.json"), {"files": {}})
    files = sl.get("files", [])
    touched = [f for f in files if f in heatmap.get("files", {})]
    promises = dossier.get("promises", [])
    con = sqlite3.connect(ws.p("map", "map.db"))
    young = any((r[0] or 0) <= 3 for r in con.execute(
        "SELECT git_commits FROM files WHERE path IN (%s)" % ",".join("?" * len(files)), files)) if files else False
    con.close()

    if touched:
        mode, ev = "variant", "fix commits touch %s" % ", ".join(touched[:3])
    elif promises:
        mode, ev = "invariant", "docs make %d security promise(s)" % len(promises)
    else:
        mode, ev = "novel", "young/unreviewed code" if young else "no CVE/promise evidence; novel focus"
    sl["mode"] = mode
    sl["mode_evidence"] = ev
    sl["status"] = "routed"
    ws.append_event("route", stage="S5d", detail="%s -> %s (%s)" % (sid, mode, ev))
    return True, "%s mode=%s (%s)" % (sid, mode, ev)


# ---------------------------------------------------------------------------
# hso q: map queries (agents use these; never load the whole map)
# ---------------------------------------------------------------------------

def q(ws, what, arg=None):
    db_path = ws.p("map", "map.db")
    if not os.path.exists(db_path):
        return "no map; run `hso map` first"
    con = sqlite3.connect(db_path)
    out = []
    if what in ("callers", "callees") and arg:
        # Legacy maps also contain file-wide guesses that lack caller evidence.
        con.close()
        return "Unknown: the regex map does not establish function-level call relationships."
    elif what == "entrypoints":
        rows = con.execute("SELECT file,name FROM symbols").fetchall()
        out = ["%s:%s" % (r[0], r[1]) for r in rows if any(h in r[1].lower() for h in ENTRY_HINTS)]
    elif what == "sinks":
        for rel in [r[0] for r in con.execute("SELECT path FROM files")]:
            try:
                src = open(ws.p("target", rel), errors="ignore").read()
            except OSError:
                continue
            for s in SINK_NAMES:
                if s in src:
                    out.append("%s: %s" % (rel, s))
    else:
        out = ["usage: hso q {callers <name>|callees <name>|entrypoints|sinks}"]
    con.close()
    return "\n".join(out) if out else "(none)"
