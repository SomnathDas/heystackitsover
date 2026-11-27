# heystackitsover

A Python CLI for human-reviewed code audits in OpenCode. Each audit has a pinned
revision, a queue of work, and a record of the evidence behind each verdict.
Reviewers decide which assumptions to accept and can reopen a finding. A separate
local mode opens an ordinary working tree for code walkthroughs and test runs.

**Project status.** This is a research prototype. The CLI and scoring logic can
be exercised locally. End-to-end TUI behavior and detection accuracy still need
published measurements. Start with the [design](docs/design-plan.md),
[implementation review](docs/implementation-review.md), or [evaluation guide](eval/README.md).

## Credits

The project's approach to threat modeling and reviewing one narrowly scoped slice
at a time draws on Devansh Batham's [Needle in the haystack: LLMs for vulnerability research](https://devansh.bearblog.dev/needle-in-the-haystack/).

## Requirements

Use a Unix-like environment with Bash and Python 3.9 or newer. The Python CLI uses
the standard library. Pinned audits require Git. Interactive sessions require
OpenCode 2.x. Run pinned audits only on authorized projects in a disposable
environment. The audit configuration grants agents broad tool permissions.

## Try the CLI before installing

From the repository root, these commands print the CLI help and exercise the
scorer on synthetic records. Both run offline without a model account.

```bash
python3 -m hso --help
python3 eval/score.py --selfcheck
```

A successful scorer check prints `score.selfcheck OK`. It checks the metrics
calculation. Detection quality needs separate evaluation against reviewed cases.

## Install

```bash
./install.sh            # install or upgrade (interactive asks before PATH edits)
./install.sh --yes      # unattended
./install.sh status
./install.sh uninstall  # [--purge-workspaces] to also delete audit workspaces
```
Installer options include `--model provider/model`, `--yes`, `--dry-run`, `--prefix DIR`, `--bin-dir DIR`, `--no-path`,
`--purge-workspaces`. It copies files and writes a launcher — no network. It creates
`~/.local/share/heystackitsover/` (`lib`, `share`, `home` audit home, `bin`) and a
`~/.local/bin/hso` symlink, and records `install-manifest.json`. It **never touches
`~/.config/opencode`**. Uninstall removes the installed code, templates, launcher, and owned link. It
preserves the audit home, saved model pins, and unrelated prefix contents.
Workspace purge only considers directories containing `.hso/state.json`.

## Local source review

Run `hso init /path/to/source --open` to start a standalone OpenCode TUI in the
current working tree. Git is optional. Uncommitted and untracked files are visible.
Use the chat to request a code walkthrough, review a change, or run existing tests.
This mode uses the project's ordinary OpenCode configuration and permissions.
Edits and test commands operate directly on the source directory.

Omit `--open` to register the directory and print the launch command. Review
metadata defaults to the installation's `local-reviews/` directory. Use
`--dir DIR` to choose a separate empty directory for that metadata.

## Review a pinned Git revision
```
hso init myaudit --repo https://github.com/org/project   # clone, pin commit, scaffold
cd ~/hso-workspaces/myaudit
hso open                                                  # private OpenCode server, audit home
> /models            # pick any model; nothing is forced
> start the audit
```
The conductor loops on `hso next`, runs scripts or spawns the named subagent, and stops
at each decision gate. You can also drive the whole thing by hand (see below).

## Human review gates
| Gate | Question | You see | Approve |
|---|---|---|---|
| A | threat + attacker model right? | invariant records by class (+ wildcard slot), personas with provenance | `hso approve A` |
| B | right slices? | top slices with rationale + signals | edit `picked:true` in `slices/proposals.json`, `hso approve B` |
| C | assumptions right? | persona, mode + evidence, numbered assumptions | `hso approve C:<slice>` |
| D | what do findings mean? | verdicts per slice with evidence + unresolved facts | `hso approve D` |
At any gate: approve, edit the shown file then approve, or `hso redo <target> --note "..."`.

## Model selection
The interactive installer accepts an optional default OpenCode model ID. Enter an
exact `provider/model` ID from `opencode models`, or press Enter to skip. For
unattended installs, use `./install.sh --yes --model provider/model`. The installer
checks the format. OpenCode checks model availability for your connected provider.
The default applies to newly initialized workspaces, and you can override it in
the TUI with `/models`. Optional agent pins:
```
hso models show                                   # effective model per agent
hso models list                                   # what `opencode models` reports
hso models pin --mode 2 --model anthropic/claude-sonnet-5-5#high      # all subagents
hso models pin --mode 3 --tier strong --model ...  # per tier (run once per tier)
hso models pin --mode 4 --agent hunter --model ...  # one agent
hso models reset
```
Pins are written into the workspace agent files and saved as the default for new
workspaces in `~/.local/share/heystackitsover/models.json`. The **conductor is never
pinned** (it runs on the TUI model). Suggested strengths are shown by `hso models show`;
they are suggestions, not requirements.

## Full session walkthrough (by hand — every step also works with no agent)
```
hso init myaudit --repo <repo>     # S1 intake: clone, pin, detect languages, collect docs
hso next                           # -> run: hso cve
hso cve                            # S2: NVD+GHSA (OSV fallback), fix diffs, heatmap, silent-fix
hso next                           # -> spawn subagent: threat_modeler  (PROMPT printed)
#   ... agent writes models/threat-model.json ...
hso submit S3_threat models/threat-model.json
hso next                           # -> spawn subagent: attacker_modeler
hso submit S4_attacker models/attacker-model.json
hso next                           # == GATE A ==   -> hso approve A
hso next                           # -> run: hso map   (tier-0 call graph)
hso map
hso next                           # -> spawn subagent: annotator
hso submit S5a_annotate map/annotations.json
hso next                           # -> run: hso slices
hso slices
hso next                           # == GATE B ==   edit slices/proposals.json picked:true
hso approve B
hso next                           # -> spawn subagent: comprehender  (per picked slice)
hso submit comprehend:SL-01 slices/dossiers/SL-01.json
hso next                           # -> run: hso route SL-01
hso route SL-01                    # S5d: variant / invariant / novel from evidence
hso next                           # == GATE C ==   -> hso approve C:SL-01
hso next                           # -> spawn subagent: hunter  (one framing per round)
hso submit hunt:SL-01:r1 hypotheses/_incoming/SL-01-r1.json
#   validation runs per hypothesis, unattended:
hso next                           # -> tracer   -> hso submit trace:H-001 ...
hso next                           # -> refuter  -> hso submit refute:H-001 ...
hso next                           # -> poc_builder -> hso submit poc:H-001 ...
hso next                           # -> run: hso verdict H-001
hso verdict H-001
hso next                           # == GATE D ==   -> hso approve D
hso report                         # readable findings report in reports/
hso review                         # walk the needs_validation queue
```
Use `hso next --batch 3` to let the conductor fan out independent agent tasks (the PoC
lane stays serial). `hso status` always names the exact stuck step. `tail -f events.jsonl`
shows the pipeline.

## Watching and fixing subagents (TUI)
Subagents run in child sessions. **Down** opens the subagent picker (**Enter** jumps in,
**Ctrl+D** interrupts), **Left/Right** cycle children, **Up** returns to the parent. The
agent list is `<leader>a` (leader defaults to Ctrl+X). `hso redo H-017 refuter` reruns one
step (artifacts are archived under `_archive/`). `hso refresh` re-pulls advisories and
requeues slices whose source hash changed.

## Autonomy, budgets, review
```
hso autonomy 2            # L1 ask every gate | L2 (default) all four ask | L3 auto B+C within budget
hso budget --rounds 3 --hyps 8 --wall 3600    # per-slice caps enforced by `hso next`
```
A capped slice is recorded in the ledger as capped, not covered. Nothing is reported or
published automatically — disclosure is always your decision.

## All subcommands
`init open models cve fixes map slices route next submit approve redo verdict status show
events review report refresh doctor q autonomy budget`. Run `hso <cmd> --help`.

## Security model
OpenCode runs with **every tool permission allowed** (one allow-all rule; this also
overrides V2's `ask` on `.env` reads so unattended runs never stall). The safeguard is the
environment: run the whole audit inside a **disposable VM or container** with no personal
files and no credentials except the model API key. Advisory/README/doc text is untrusted
and is handed to agents only as quoted DATA files; blinding (validators never see hunter
reasoning) and the conductor's "never read artifacts" rule rest on instructions and
structure, not on OpenCode enforcement. See the design plan §8 for what this gives up.

## OpenCode 2 behavior — verified vs. remaining

**Verified live on OpenCode 2.2.6:**
- `opencode --standalone` is the TUI launch (private server; a documented global flag).
- Audit-home isolation works: a `HOME` override relocates every OpenCode path
  (config/data/cache/state). `hso doctor` checks it live via `opencode debug paths`.
- OpenCode parses our templates: `opencode debug agents` shows `conductor` (primary) and all
  8 subagents (`mode: subagent`, `hidden: false`); the markdown body becomes `system`.
- The allow-all rule merges **last**, so a `read` of a target `.env` resolves to **allow** —
  no prompt (unattended-safe). Confirmed from the merged permission policy.
- `opencode debug config` picks up the workspace `opencode.jsonc` (`default_agent: conductor`,
  allow-all, `snapshots:false`); the audit-home global config is the minimal one — no personal
  `~/.config/opencode` leaks in.
- `opencode models` lists OpenCode's **free tier** (`opencode/*-free`) even with no provider and
  does **not** need `--standalone`. `hso models list` runs it under the audit home (which also
  sidesteps the shared service's "port already in use" error).
- `opencode debug agents` is the agent-list command (the design's `opencode agent list`).
- `opencode session export` exists — the path to record the live session model in `verdict.json`.

**Still needs interactive run** (the `question` gate is interactive; a sandbox blocked
autonomous auto-approved runs during the build):
- **Live dispatch loop**: a free model runs as the conductor via `opencode run`; confirm the
  conductor spawns a subagent with the `subagent` tool (`background:true`), resumes on
  completion, and that the `question` gate blocks the loop (TUI only).
- **Reasoning-effort (variant) inheritance** by child sessions is undocumented. If subagents do
  not inherit the session's effort, pin `#high` on `hunter`, `tracer`, `refuter` via `hso models`.
  `provider/model#variant` in a pin always works; the TUI variant key is unconfirmed.
- **Shell scanner**: prefer writing PoC scripts to files; confirm a heredoc `hso submit` passes
  V2's agent-shell scanner on your install (plain-shell heredocs/pipes work).
- **Model provenance**: `verdict.json` records the pin, or `inherits-TUI (unresolved)` when
  unpinned; wire it to `opencode session export` once you have a live session id.

Tip: the `opencode/*-free` models let you smoke-test the whole flow without a paid provider.

`hso doctor` checks Python, git, opencode 2.x, templates, the workspace agents (live, via
`opencode debug agents`), and audit-home isolation (live, via `opencode debug paths`).


Workspace commands serialize state changes on Unix. An interrupted mutation leaves
`.hso/pending-command.json`. Inspect the workspace state, artifacts, and event log
before removing that marker and retrying. Gate A and D approvals are bound to
snapshots of their review files. Rerun `hso next` to see whether a decision has reopened.

A claimed execution match requires a supporting log to qualify for confirmation.
The optional `execution_log` result field names a file in the finding's local
evidence directory. Without it, the finding remains provisional.