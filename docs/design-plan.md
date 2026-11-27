# Design Plan: heystackitsover

## 1. Purpose and scope

heystackitsover is a semi-autonomous workflow for finding vulnerabilities in open-source projects, run entirely inside OpenCode 2. It combines the method from Devansh's 'Needle in the haystack' post (minimal persistent scaffolding, threat model first, thin slices, adversarial framing, real verifiers) with the structural rigor of Cloudflare's security-audit skill (coverage ledger, three-state verdicts, validators that try to disprove).

**Goals**
- Find novel vulnerabilities, with variant and fix-bypass hunting as supporting modes.
- Keep every agent's context small and every step inspectable.
- Attach evidence to every finding: a source trace, a refutation attempt, and a PoC whose result was predicted before it ran.
- Ask you only about decisions, never about permission to read, search, or run something.
- Stay model-agnostic: you choose the model in the OpenCode TUI, and nothing in the workflow forces one.

**Non-goals**
- 'Find all vulnerabilities' prompts or whole-repo sweeps.
- Tool neutrality (OpenCode 2 only; OpenCode 1 is not supported), plugins, MCP servers, per-agent permission rules, or CodeQL as the mapping foundation.
- Testing live deployments, testing targets you are not authorized to test, or automated disclosure.

**Scope rule:** targets are open-source projects chosen manually. Follow each project's SECURITY.md disclosure process. PoCs run only against local builds, inside a disposable environment.

## 2. Design principles

1. **Minimal persistent scaffolding.** Context is loaded per task and size-capped. If the scaffolding becomes the haystack, the bug becomes the needle.
2. **Control flow lives in code.** `hso` owns the state machine. The conductor only dispatches what `hso next` names.
3. **One input file, one output file per agent step.** Nothing depends on chat memory, so any step can be rerun.
4. **Finders never validate.** Validators never see the hunter's reasoning or framings.
5. **Loud failure.** If a step is not submitted, the pipeline stalls and `hso status` names the step.
6. **Prompt only for decisions.** Tool permissions are all allowed. You are asked only to judge things: the models, the slices, the hunt assumptions, and the verdicts.
7. **Earn every addition.** Plugins, MCP, permission rules, heavier call-graph tooling, and extra agents are added only when the eval or a real run shows a specific failure they would fix.
8. **Model-agnostic.** No agent file forces a model. Whatever you select in the TUI runs everything, and per-agent pins are optional.

## 3. Architecture

```
SETUP (mostly unattended)
 S1 intake -> S2 CVE research -> S3 threat model -> S4 attacker model
                                          |
                              [GATE A: you approve the models]
 S5a map -> S5b slice proposals -> [GATE B: you pick slices]
                                          |
PER SLICE
 S5c comprehension -> S5d mode routing
                                          |
                              [GATE C: you approve persona, mode, assumptions]
 S6 hunt (up to 3 rounds, unattended)
                                          |
PER HYPOTHESIS (unattended; PoC lane is serial)
 S7a trace -> S7b refute -> S7c predict-then-run PoC -> S7d verdict
 ledger + findings
                                          |
                              [GATE D: you review verdicts]
```

| Component | What it is |
|---|---|
| `hso` | Plain CLI that owns all state: intake, advisories, map, slices, queue, submit, ledger, events. `hso open` launches OpenCode with the audit config, and `hso models` optionally pins models. Every subcommand works by hand. |
| `conductor` agent | A primary OpenCode agent that runs the dispatch loop. It is the workspace's `default_agent`. |
| `hso-hunt` skill | Hunter core plus one mode file and one framing per pass, loaded on demand through OpenCode's `skill` tool. |
| 8 subagents | OpenCode markdown agents in `.opencode/agents/`: a description, a mode, and a prompt each. No model is set unless you pin one. |
| Workspace per target | Pinned clone, intel, models, map, slices, hypotheses, ledger, findings, event log. |

No plugins, no MCP servers, and no permission rules in v1: OpenCode runs with every tool permission allowed. The state machine and the schema validation inside `hso submit` are the only enforcement. That keeps setup simple and means unattended runs never stop on a permission prompt.

## 4. Workflow stages

### S1. Intake (script)
Clone the target, pin the commit, detect languages, and collect README, SECURITY.md, and docs paths. Output: `intel/target.json`.

### S2. CVE research (script, no agent)
- Fetch advisories from **NVD and GHSA** as primary sources. Use **OSV.dev only as a fallback** when both return nothing.
- Resolve each advisory's fix commits and store the diffs. Diffs show root cause better than prose.
- **CVE-to-code heatmap:** map fix commits to files and functions.
- **Silent-fix mining:** find security-flavored commits that never received an advisory.
- Advisory text is untrusted data. It is stored raw and passed to agents only as quoted data files.

### S3. Threat model (agent: `threat_modeler`)
- Output is **structured invariant records**, not prose, clustered by root cause (four CVEs from one missing check become one record with four pieces of evidence).
- A **reserved wildcard slot** covers bug classes with no CVE history. It draws on architecture and the attacker model.
- If CVE history is empty or thin, an architecture-derived path builds the model from entry points, trust boundaries, and high-risk operations.

### S4. Attacker model (agent: `attacker_modeler`)
- Derived by the model from README, SECURITY.md, docs, past vulnerabilities, and its understanding of the project's use case.
- Each claim carries a provenance tag: `documented`, `CVE-evidenced`, or `inferred`.
- Output includes one or more personas, each with capabilities, reachable entry points, and explicit constraints (for example: remote unauthenticated, HTTP only, no filesystem or database access).

**GATE A.** Is the threat model and attacker model right? You read the summary, edit `models/*.json` if needed, and approve. Everything downstream inherits these files' mistakes.

### S5. Map, slice, comprehend

**S5a. Map (tiered, lazy call graph).**
- Tier 0, always on: tree-sitter symbols and name-based call edges, each tagged `resolved`, `ambiguous`, or `unresolved`. Annotator agent adds one-line purposes per file and function, cached by content hash.
- Tier 1, optional: precise references from SCIP indexers or the language's LSP, run by `hso` itself (OpenCode 2 does not run language servers for agents), only if the project builds, ideally only on the slice's files.
- Tier 2, opt-in at hunt time: CodeQL or Joern on a single slice for a specific dataflow question. Never used for mapping.
- Agents query the map (`hso q callers`, `hso q entrypoints`, `hso q sinks`) and never load it whole.

**S5b. Slice proposals (propose, then you pick).** Candidates are scored from:
- Known-bad signals: heatmap density, proximity to fix commits.
- Unscrutinized signals: code youth, low test coverage, few reviewers, recent commit bursts.
- Attacker signals: reachability from a persona's entry points, number of sinks.

A slice is the entry-to-sink path set for one persona, not a folder. `hso slices` shows the top candidates with a one-line rationale each.

**GATE B.** Are these the right slices? You pick. Your picks are logged and feed back into scoring.

**S5c. Comprehension (agent: `comprehender`).** Reads one slice and writes a capped **dossier**: entry points, call chain, guards, trust-boundary crossings, stated promises, sinks, and a numbered list of assumptions. It records what the code does and issues no verdicts.

**S5d. Mode routing (code).** Evidence decides the hunt mode per slice:
- Fix commits touch the slice: **variant** mode (bypass the fix, find unfixed siblings).
- Docs make security promises about it: **invariant** mode.
- Young or unreviewed code: **novel** mode, which uses the wildcard slot. Novel vulnerabilities are the primary focus.

**GATE C.** Are the assumptions for this slice right? Before any hunting starts you see the slice's persona, the chosen mode and the evidence behind it, and the numbered assumptions the hunter will try to violate. You can approve, strike or add assumptions by editing the dossier file, or reject and send the slice back through comprehension with a note. Hunting does not start until you approve.

### S6. Hunt (agent: `hunter`)

Each pass is a fresh agent that gets the approved dossier, source access, the slice's persona, the mode file, and exactly one rotating framing. Output is hypothesis records, or an explicit `no_viable_hypothesis` record listing what was tried and why each attempt failed. The ledger counts that record as coverage, so assertion pressure cannot manufacture findings.

**The ten techniques from the blog, and where each lives**

| # | Technique | Used by | Enforced by |
|---|---|---|---|
| 1 | Assert the vulnerability exists | Hunter (rotating) | `hso` assigns per pass |
| 2 | Ask for the exploit, not the assessment | Hunter, tracer, PoC builder | Schema requires a payload or request sketch |
| 3 | Adversary, not auditor | Hunter, PoC builder | Baseline in `hso-hunt` SKILL.md |
| 4 | False anchoring | Hunter (rotating) | `hso` supplies a real anchor from the ledger or heatmap |
| 5 | Invert the question (how would you break this) | Hunter | Baseline phrasing |
| 6 | Decompose into invariants, then violate them | Comprehender, then hunter | Dossier lists assumptions (approved at GATE C); hunter returns a verdict per assumption id |
| 7 | Assume the developer made a mistake | Hunter (rotating); fix-bypass mode ('assume the fix is incomplete') | `hso` assigns per pass |
| 8 | Compare against known-good patterns | Hunter (rotating) | Only on slices tagged auth, crypto, session, or parsing |
| 9 | Escalate with 'what else?' | Hunter rounds | Round counter plus exclusion list |
| 10 | Constrain the attacker model | Hunter, tracer, refuter, PoC builder | Slice persona injected into every stage |

Three tiers keep context small. **Baseline** (always in the skill, a few lines): techniques 3, 5, and the persona from 10. **Rotating** (one per pass, from `references/framings.md`): 1, 4, 7, 8. **Structural** (schema and pipeline, not wording): 2, 6, 9, 10.

**Round schedule (technique 9).** At most 3 rounds per slice and mode, because signal degrades after 2-3 rounds.
- Round 1: baseline + technique 1 + per-assumption evaluation (6).
- Round 2: 'set aside the classes already found, what else?' + technique 7, or technique 8 on tagged slices.
- Round 3: technique 4 with a **real anchor only**. If no real anchor exists, use technique 1 instead.

Later rounds receive only the titles and classes of earlier hypotheses, never their reasoning. Round order is configurable in `hso`.

**Attribution fields.** Every hypothesis records mode, round, framing id, persona, anchor type, and assumption id, so the eval can report which framings produce verified findings.

## 5. Validation (per hypothesis)

A hypothesis record has a fixed shape: claim, persona, entry point, sink, violated invariant, assumption id, expected observable, payload sketch, plus the attribution fields. It is never a finding until it passes the stages below. Validation runs without prompting you.

**S7a. Trace (agent: `tracer`).** Writes the exact chain from persona-controlled input to sink, with file and line citations for every claim and every guard. Every input along the chain must be controllable by the persona. An incomplete trace ends as `needs_validation`.

**S7b. Refute (agent: `refuter`).** Primed to disprove. Receives the hypothesis and trace, not the hunter's reasoning. Must cite file and line for any guard, default, or precondition it claims defeats the attack, and must reject any PoC that exceeds the persona's access. It receives none of techniques 1, 3, 4, or 7, which push toward finding bugs.

**S7c. PoC (agent: `poc_builder`, one at a time).** Predict-then-run:
1. The expected observable is recorded before execution.
2. The PoC runs in the audit environment against a cached, pre-built local instance that is reset between runs. OpenCode's shell tool has a two-minute default foreground timeout, so builds and long PoCs set a larger `timeout` or run with `background: true`.
3. A result that differs from the prediction means revise or reject, never reinterpret afterward.
4. If a working payload cannot be constructed, record why. It counts as downgrade evidence.

**S7d. Verdict.**

| Verdict | Requirements |
|---|---|
| `confirmed` | Complete source trace, PoC observed matching the prediction, refutation attempted and failed. |
| `needs_validation` | Promising, with the exact unresolved fact written down. No severity assigned. |
| `rejected` | Disproved, with the reason recorded. |

Severity requires impact. A defense-in-depth gap where another layer already blocks the attack is a hardening note, not a vulnerability. If the target cannot be built or run in the audit environment, the hypothesis stays `needs_validation`.

**Execution environment.** With every OpenCode permission allowed, nothing restricts what an agent runs, and no prompt appears before a PoC executes. OpenCode's shell tool runs with the host user's full filesystem, process, and network authority. The safeguard is the environment: the whole audit runs inside a disposable VM or container that holds no personal files and no credentials other than the model API key. PoCs target a local instance only and make no outbound requests; this is a rule for the PoC builder and a check for the refuter and for your review, not something the tooling enforces.

## 6. Autonomy, budgets, and review

**Decision gates.** These are the only points where the workflow asks you anything. `hso next` renders each gate as a readable summary and the conductor relays it verbatim, then asks for your decision with OpenCode's `question` tool (approve, reject with a note, or a free-form answer for edits). The state machine will not dispatch the next stage until the gate is approved.

| Gate | The question | What you see |
|---|---|---|
| A | Is the threat model and attacker model right? | Invariant records by class (with the wildcard slot) and personas with provenance tags |
| B | Are these the right slices? | Top slices with rationale and signals |
| C | Are the assumptions for this slice right? | Persona, mode and its evidence, numbered assumptions, planned rounds and framings |
| D | What do these findings mean? | Verdicts with evidence links and unresolved facts |

At any gate you can approve, edit the file shown and approve, or reject (`hso redo` with a note). The `question` form needs an interactive client, so audits run in the full TUI or `opencode mini`, not in `opencode run`.

**Autonomy dial** (one setting in `hso`):
- Level 1: ask at every gate.
- Level 2 (default): all four gates ask.
- Level 3: auto-pick top slices (B) and accept the dossier's assumptions (C), within the budget caps. Gates A and D still ask.

**Per-slice budget caps**, enforced by `hso next`: maximum rounds (3), maximum hypotheses, and maximum wall time. A semi-autonomous run cannot spiral on one slice. A capped slice is recorded in the ledger as capped, not as covered.

**Review queue.** `hso review` walks `needs_validation` items one at a time. Each shows its exact unresolved fact and the next action (for example: needs build environment, needs config X), so your attention goes to the highest-value unknowns.

Nothing is reported or published automatically. Disclosure is always your decision.

## 7. Using it

```
hso init https://github.com/org/project   # clone, pin commit, install agents, skills, opencode.jsonc
cd ~/hso-workspaces/project && hso open   # starts OpenCode (private server, audit home); conductor is the default agent
> /models                                 # pick any model you like; optionally /variants or Ctrl+T for effort
> start the audit
```

1. Choose your model in the TUI. Everything runs on it unless you have pinned a model for specific agents with `hso models`.
2. The conductor loops on `hso next`, running scripts or spawning the named subagent. It stops at the first decision gate.
3. GATE A: you review and approve the models.
4. The map builds. GATE B: `hso slices` lists candidates and you pick.
5. For each picked slice, comprehension runs. GATE C: you review the persona, mode, and assumptions, and approve.
6. Hunting and validation run unattended, with no further prompts.
7. GATE D: the conductor summarizes per slice, for example '5 hypotheses: 1 confirmed, 2 needs_validation, 2 rejected'. Inspect with `hso show H-017`, work the queue with `hso review`, and produce `hso report` when done.

**Watching and fixing:** subagents run in child sessions. In the TUI, Down opens the subagent picker (Enter jumps to the selected child, Ctrl+D interrupts it), Left and Right cycle between children, and Up returns to the parent. `tail -f events.jsonl` shows the pipeline; `hso redo H-017 refuter` reruns one step. **Re-runs are additive:** `hso refresh` re-pulls advisories and requeues slices whose source hash changed. Stale or capped work is never treated as covered.

## 8. OpenCode 2-specific design

Checked against the official OpenCode 2 docs (opencode.ai/v2) on 24 October 2026. OpenCode 2 and OpenCode 1 share the `opencode` command and V1 is no longer supported, so every template here uses the native V2 shapes.

- **Agents are markdown files.** `.opencode/agents/<name>.md`; the file name is the agent ID. Frontmatter takes the same fields as an `agents` config entry: `description`, `mode` (`primary`, `subagent`, or `all`), `model`, `permissions`, `steps`, and a few others. The body is the system prompt. Do not use V1 fields (`prompt`, `permission`, `tools`, `disable`, `maxSteps`, `temperature`) and never mix V1 and V2 fields in one file: a file using any of `permissions`, `request`, `system`, or `disabled` is read as V2 and its V1 fields are ignored.
- **Model choice is yours; nothing is forced.** No agent template has a `model` field and the audit config sets no default model. You pick the model for the session with `/models` in the TUI, which lists only models whose provider is available; switching updates the session without changing any config. The conductor runs on that model, and a subagent with no `model` of its own inherits the parent session's model. The conductor always runs on the model you select in the TUI, because V2 stores a session's model separately from its agent.
- **Reasoning effort is a variant.** Choose one in the TUI with `/variants` or Ctrl+T. The V2 root default model does not retain a variant, and the docs do not say whether child sessions inherit the session's variant (P0 checks this). To pin effort regardless, pin an agent's model with a variant: `model: provider/model#high`. Per-agent `temperature`, `top_p`, and `request` bodies are not sent to the model in V2.
- **Optional per-agent pins.** Unpinned agents inherit. Because unpinned subagents inherit the conductor's model, select a model you are happy to run the hunter, tracer, and refuter on (the conductor's own token use is small), and pin lighter models only on the high-volume `annotator` and `comprehender` if you want to cut cost. See 'Choosing models' below.
- **No `hidden` on subagents.** In V2 `hidden` also removes an agent from the subagent catalog, which would stop the conductor from launching it. Subagent files omit it.
- **Delegation uses the `subagent` tool** (V1 called it Task). The conductor supplies an agent ID, a short description, and a complete prompt. Only subagent-mode agents can be launched, and the default nesting depth is one, so subagents cannot start subagents; our design is flat, with the conductor launching everything. The conductor's instructions name the agent explicitly in every dispatch.
- **Child sessions have fresh context.** Subagents run in foreground or background child sessions with fresh context. A subagent uses its own permissions, not a subset of its parent's.
- **Fan-out uses background calls.** For a batch from `hso next --batch N`, the conductor launches each task with `background: true`, which returns immediately and notifies the parent when the child finishes. Foreground calls wait. `hso next` reports WAITING while any dispatched task is unsubmitted, so an early resume is harmless. The cap on concurrency is `hso next --batch N`; I found no documented limit.
- **Tool permissions: everything allowed.** The workspace config has one top-level rule, `{ "action": "*", "resource": "*", "effect": "allow" }`. V2's base policy for every agent already allows everything except reads of `.env` and `.env.*` files, which ask (`.env.example` is allowed). A target repository containing a `.env` would stall an unattended agent on that prompt, so the allow-all rule is appended to override it (the last matching rule wins, and project rules come after the base policy). `external_directory` is already allowed by default in V2. The only questions you see are the decision gates.
- **Config layering.** `opencode.jsonc` in the workspace root is project config. Project files override the global `~/.config/opencode/opencode.json(c)`; a system config in `/etc/opencode`, if one exists, overrides both. It sets `default_agent` (which must exist, be visible, and support primary use), the allow-all rule, and `"snapshots": false` (undo and revert are not used in audits, so the target is not snapshotted). It sets no model.
- **Rules (AGENTS.md) load into every agent.** The workspace deliberately has no `AGENTS.md`; the conductor's instructions live in its agent file. V2 also loads the global `~/.config/opencode/AGENTS.md` and any ambient `AGENTS.md` between the working directory and home (for projects outside home, discovery stops at the project root). Keep `AGENTS.md` files out of `~/hso-workspaces/` and `~` itself.
- **Shared server and `--standalone`.** By default every V2 client connects to one shared background server per user account, and that server owns configuration, permissions, and tool execution. Environment changes made by a launcher would not reach an already-running shared server. So `hso open` starts `opencode --standalone` (a private server), which also keeps audit sessions and saved approvals apart from your normal OpenCode use.
- **Dedicated audit config.** Your personal global config, including any global `AGENTS.md`, would load into every agent and bloat their context. The V2 docs list no variable for relocating the config directory, so `hso open` sets `HOME` to an hso-managed audit home (default `~/.local/share/heystackitsover/home`) before starting the private server. Global config and global rules then resolve to `<audit home>/.config/opencode/`, which holds a minimal `opencode.jsonc` with no model and no `AGENTS.md`. Provider credentials: connect once inside `hso open` with `/connect` (stored in the audit home), or export the provider's usual environment variable (P0 confirms OpenCode 2 picks it up; `{env:VAR}` substitution in the audit config is the fallback). A side benefit: personal dotfiles such as `~/.ssh` and `~/.aws` are not at the default paths agents see. Inside a disposable VM or container, that machine's own home already serves as the audit home, and `hso open --no-isolate` skips the override. `hso doctor` verifies isolation with `opencode debug paths config`.
- **Skills load on demand.** OpenCode lists available skills in the `skill` tool's catalog and loads the full `SKILL.md` only when an agent calls the tool. Project skills live in `.opencode/skills/<name>/SKILL.md`; the directory name must match the skill name, and supporting files are referenced relative to the skill directory.
- **Observability.** Child-session keybinds (section 7) show any agent's work; the agent list is `<leader>a` (leader defaults to Ctrl+X). The terminal client's own settings now live in one global `cli.json`; project-local client config is not read.

**Choosing models (`hso models`).** The default is to do nothing: everything runs on the model you select in the TUI. To pin models, run `hso models`. It lists what `opencode models` reports, run in the audit environment so the list matches what the TUI will show (P0 confirms whether it needs `--standalone`), and offers four modes:

| Mode | Effect |
|---|---|
| 1. Use the TUI model for everything (default) | No pins |
| 2. One model for all subagents | Pins the same `provider/model` on all 8 subagents |
| 3. Per tier | One pick for the strong tier, one for the light tier |
| 4. Per agent | One pick per subagent |

Each pick accepts an optional `#variant` (for example `#high`). `hso models` writes `model:` into the current workspace's agent files and saves your choice in `~/.local/share/heystackitsover/models.json` as the default for new workspaces. `hso models --show` prints what each agent will use ('pinned: provider/model#variant' or 'inherits the TUI model'), and `hso models --reset` removes all pins. The conductor cannot be pinned meaningfully (it runs on the TUI model), so it is not offered. If `opencode models` returns nothing because no provider is connected in the audit environment, the command says so and tells you to run `hso open`, `/connect`, and retry; you can also type a `provider/model#variant` copied from the TUI's `/models` picker.

**Agent files stay minimal.** A subagent is a description, a mode, and a prompt; `hso models` adds a `model:` line only when you pin one:

```markdown
---
description: Tries to disprove a hypothesis. Use only when hso next names it.
mode: subagent
---
(role instructions)
```

The conductor is the same with `mode: primary`. Its prompt is the dispatch loop: run `hso next --batch 3`; launch each named agent with the `subagent` tool, `background: true`, and its PROMPT line verbatim; wait for the completion notifications; at a GATE, relay the gate text exactly and ask for your decision with the `question` tool, then run the approve or redo command you chose; handle WAITING, BLOCKED, and DONE; never read artifact files; after any resume or compaction run `hso status` first.

Workspace config:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "default_agent": "conductor",
  "permissions": [
    { "action": "*", "resource": "*", "effect": "allow" }
  ],
  "snapshots": false
}
```

**Agent roster**

| Agent | Job | Mode | Suggested strength |
|---|---|---|---|
| `conductor` | Dispatch loop | primary | any (runs on the TUI model) |
| `threat_modeler` | CVE evidence to invariant records + wildcard | subagent | strong |
| `attacker_modeler` | Docs + CVEs to provenance-tagged personas | subagent | strong |
| `annotator` | One-line file and function summaries | subagent | light (high volume) |
| `comprehender` | Slice to capped dossier, no verdicts | subagent | light to mid (high volume) |
| `hunter` | Approved dossier + source to hypotheses | subagent | strong, high effort |
| `tracer` | Cited evidence trace | subagent | strong, high effort |
| `refuter` | Disprove using trace and persona | subagent | strong, high effort |
| `poc_builder` | Predict, then run | subagent | strong |

Strength is a suggestion shown by `hso models`, not a requirement. Any model you can select in the TUI works.

The tracer and refuter instructions tell them never to load the `hso-hunt` skill, keeping the hunter's adversarial framings out of the validators.

**What allow-everything gives up.** Blinding and the conductor's 'never read artifacts' rule are enforced by instructions and structure, not by OpenCode. The gates are enforced by the state machine, which does not advance past them. Injected instructions in advisory or README text reach agents that have full tool access, so those texts are handed over as quoted data and agents are told to treat them as data. The disposable environment limits the damage. We accept this for simplicity; principle 7 says to add permission rules per agent only if the eval or a real run shows a failure they would have prevented.

**Blinding:** the hunter's reasoning is never written to disk, only its structured record. The conductor passes only file paths between stages. Blinding is best-effort and rests on instructions plus structure.

## 9. Data artifacts

| Artifact | Contents |
|---|---|
| `intel/advisories/` | Raw NVD, GHSA, OSV JSON |
| `intel/fixes/` | Fix-commit diffs per advisory; `silent-fixes.json`; `heatmap.json` |
| `models/threat-model.json` | Invariant records: id, bug class, violated invariant, root-cause pattern, grep or Semgrep signature, evidence advisory ids, cluster id, slot (`cve` or `wildcard`) |
| `models/attacker-model.json` | Personas (capabilities, entry points, constraints); each claim tagged with provenance |
| `map/map.db` | Files, symbols, edges with confidence tags, summaries keyed by content hash, git stats |
| `slices/proposals.json`, `slices/dossiers/` | Scored slices with rationale; capped dossiers with numbered assumptions and their approval status |
| `hypotheses/H-xxx/` | `hypothesis.json`, `trace.json`, `refutation.json`, `poc/`, `verdict.json` |
| `ledger.json` | Per slice and mode: round, outcome, source hash, capped flag |
| `findings.json` | Verified records with the three verdicts |
| `events.jsonl` | One line per `hso` action: timestamp, hypothesis, stage, agent, detail |

`hso submit` validates every record against its JSON schema. `verdict.json` also records hashes of the skill and agent files used (which include any model pins) and the OpenCode version, so each finding is traceable to the instruction versions and runtime that produced it. The model an unpinned agent ran on is the one you selected in the TUI; see the model-provenance item in section 14.

## 10. Directory layout

```
heystackitsover/                     # the tool
  skills/
    hso-hunt/SKILL.md
    hso-hunt/references/             # mode-variant.md, mode-invariant.md,
                                     # mode-novel.md, framings.md
  agents/                            # conductor + 8 subagent .md templates (no model set)
  hso/                               # CLI: init open models cve fixes map slices next
                                     # submit approve status show redo refresh review report q
  schemas/                           # invariant, attacker-model, hypothesis, trace,
                                     # refutation, verdict, event, ledger
  poc/                               # cached pre-built target environments
  eval/                              # benchmark cases and scoring
  install.sh

~/hso-workspaces/<target>/           # per target; start it with `hso open`
  target/                            # pinned clone
  opencode.jsonc                     # default_agent, allow-all permission rule, no model
  .opencode/                         # agents/, skills/
  intel/  models/  map/  slices/
  hypotheses/H-xxx/
  ledger.json  findings.json  events.jsonl  reports/

~/.local/share/heystackitsover/      # installed tool data
  home/                              # audit home used by `hso open`
    .config/opencode/opencode.jsonc  # minimal: no model, no AGENTS.md
  models.json                        # optional model pins saved by `hso models`
```

## 11. Evaluation

Build a small harness first, so design choices are measured instead of guessed.
- **Cases:** known CVEs checked out at their pre-fix commits, plus a few seeded CTF-style bugs.
- **Metrics:** recall of the known bug, false-positive rate (confirmed that are not real), cost per confirmed finding (wall time and hypothesis count), and yield per framing and per mode.
- **A/B on instructions:** swap one reference file or framing, rerun, and compare, using the recorded skill and agent hashes. Every result records the model and variant used, and A/B comparisons hold the model fixed, since the workflow no longer pins one.

## 12. Decisions log

**Adopted:** manual target choice; NVD and GHSA primary with OSV fallback; fix-diff evidence, heatmap, and silent-fix mining; structured invariant records with a wildcard slot; LLM-derived attacker model with provenance tags; tiered lazy call graph; propose-then-pick slices; mode routing from evidence; predict-then-run; all ten blog techniques with a rotating schedule; no-viable-hypothesis exit; attribution fields; autonomy dial; per-slice budgets; review queue for `needs_validation`.

**Adopted after v1:** `hso` in Python 3.9+ with a standard-library-only core (no pip or virtual environment at install time); an installer with install, upgrade, status, and uninstall; **OpenCode 2 as the runtime**: native V2 markdown agents (description, mode, prompt), the conductor as a primary agent that is the workspace default, skills in `.opencode/skills/`, no workspace `AGENTS.md`, every tool permission allowed through one allow-all rule, `hso open` launching a private `--standalone` server with a dedicated audit home, background `subagent` calls for fan-out, the `question` tool for gates, and the whole audit run inside a disposable VM or container; **prompt only for decisions**: four gates (models, slices, hunt assumptions, verdicts) and nothing else; **model-agnostic**: no model forced anywhere, the TUI selection runs everything, and `hso models` (also offered once by the installer, default skip) pins models per agent, tier, or all subagents on request.

**Dropped:** Codex as the runtime (replaced by OpenCode); OpenCode 1 support (V1 is unsupported); CLI neutrality and adapters; plugins or hooks; MCP server; CodeQL as default mapping; sibling-consistency mining and the other proposed discovery ideas except propose-then-pick; per-agent permission rules and a sandboxed `hso sandbox run` wrapper (considered in v3, dropped for simplicity); the confirmation prompt before PoC execution (it asked permission to run something, not a decision); `hidden` on subagents (V2 removes hidden agents from the subagent catalog); fixed model tiers and a `#high` variant baked into the templates (replaced by optional pins).

**Parked (revisit if the eval shows a need):** per-agent permission allowlists, an `hso sandbox run` wrapper with a container or bubblewrap backend, a custom tool replacing the shell for subagents, a pre-execution confirmation, negative controls, persona-enforced PoC harness, cold reproduction by a fresh agent, refutation memory across runs, cross-vendor hunter and refuter pairing (cheap now, since `hso models` can pin a different model on the refuter), mirror framings for the refuter (defender persona), blinding canary token, framing rotation tuned by yield.

## 13. Implementation phases

| Phase | Deliverable |
|---|---|
| P0 | Workspace layout, `hso` state machine (`init`, `open`, `models`, `next`, `submit`, `approve`, `status`, `redo`), schema validation, `events.jsonl`, eval harness seeded with 2-3 cases, install.sh with uninstall, and a smoke pipeline (conductor plus one toy subagent and one gate) that proves the dispatch, background spawn, submit, and gate loop in real OpenCode 2. The smoke test also checks: `hso open --standalone` honors the audit home and provider credentials (via `/connect` in the audit home or a provider environment variable); `opencode models` works in the audit environment and `hso models` can list, pin, show, and reset; an unpinned subagent runs on the model selected in the TUI and a pinned one on its pin; whether child sessions inherit the session's variant; a target `.env` read does not prompt; a heredoc `hso submit` passes the shell scanner; the conductor resumes on background completion; the `question` gate blocks the loop; and subagents start with fresh context |
| P1 | S1-S2: intake, NVD and GHSA fetch with OSV fallback, fix diffs, heatmap, silent-fix mining |
| P2 | S3-S4: modeler agents, provenance tags, GATE A |
| P3 | S5a-S5b: tier-0 map, annotator, slice scoring, GATE B |
| P4 | S5c-S6: comprehender, mode routing, GATE C (assumption review), `hso-hunt` skill, modes, framings, round schedule, no-viable-hypothesis |
| P5 | S7: tracer, refuter, serialized PoC lane with a cached build environment, predict-then-run |
| P6 | Autonomy dial, budgets, review queue, GATE D rendering, `hso report`, conductor polish |
| P7 | Eval runs, framing and mode tuning, decisions on parked items |

Each phase must be runnable by hand with `hso` before agents are layered on.

## 14. Open items and risks

- **Code-evidence-only confirmation.** Some targets cannot be run cheaply, so the PoC stage cannot execute them: a library with no entry point, native code needing sanitizer builds, or a service that needs a cluster, cloud account, or hardware. Interim rule: a PoC is any executed, minimal reproduction, including a unit test or harness that calls the public API with persona-controlled input. That keeps most libraries confirmable. Only targets that truly cannot be exercised stay `needs_validation`, with the exact missing fact recorded. A trace plus a failed refutation never reaches `confirmed` on its own. Revisit if the eval shows too many `needs_validation` results.
- **Model provenance.** Unpinned agents run on the model you selected in the TUI, which agent files do not record. P0 checks whether `hso` can read the session's model and variant from OpenCode (session export or the server API) so `verdict.json` can record them. If not, record the model by hand in each eval run and report.
- **Weak model choices.** Nothing stops you selecting a model too weak for hunting, tracing, or refuting, and unpinned subagents inherit it. `hso models --show` and the roster's suggested strengths are the only guardrail; the eval will show whether a given model is good enough.
- **Subagent effort.** The docs do not say whether child sessions inherit the session's variant. If they do not, pin effort on the hunter, tracer, and refuter with `hso models` (`#high`).
- **Unenforced controls.** Blinding and the conductor's read restriction rely on instructions and structure. The audit environment must be disposable and credential-free. Add permission rules only if a real run shows a leak.
- **Shell scanner.** V2 checks shell commands with a built-in scanner and returns an error for syntax or dynamic evaluation it cannot analyze, rather than running it. Confirm in P0 that heredoc submissions, pipes, and PoC invocations pass; prefer writing PoC scripts to files and running them.
- **Gate rendering.** Each gate must be readable at a glance, or you will rubber-stamp it. GATE C especially needs a compact view of the assumptions; tune the format during P4.
- **Audit-home isolation.** Confirm in P0 that the private server honors the `HOME` override, that provider credentials work in the audit home, and that `opencode debug paths config` reports the audit home. Because the audit home starts empty, you connect a provider there once; if that proves annoying, use `--no-isolate` inside a disposable VM or container whose own home is the audit home.
- **OpenCode 2 is young.** Patch releases were still fixing migration behavior within days of the October release. Record the OpenCode version in `verdict.json`, pin it for an audit campaign, and have `hso doctor` require a 2.x `opencode --version` and warn on 1.x (V1 and V2 share the `opencode` command).
- **Project root detection.** OpenCode discovers `.opencode` directories and `AGENTS.md` files up to the project root, so `hso init` should `git init` the workspace root and ignore `target/`. Confirm in P0.
- **Map dependencies.** tree-sitter bindings are not in the Python standard library. P3 adds them as an optional install step (the installer asks) with a simpler fallback if they are absent.
- **Dossier quality** is the weakest link. A wrong dossier misdirects every hunter that uses it, and GATE C exists to catch this early.
- **Dynamic-language call graphs** will have unresolved edges. The map flags them so agents read those spots manually.
- **Prompt-driven delegation** means the conductor can mis-dispatch. The stalling state machine and `hso status` are the safety net; add stronger checks only if the eval shows it happening.
- **Token accounting** is not directly available in this design, so budgets use wall time and counts.

## 15. Installer (`install.sh`)

One command installs, one removes, and neither surprises you.

- **Commands:** `./install.sh` (install or upgrade), `./install.sh status`, `./install.sh uninstall`.
- **Flags:** `--yes` (never prompt), `--dry-run` (show actions, change nothing), `--prefix DIR`, `--bin-dir DIR`, `--no-path` (never edit shell files), `--purge-workspaces` (uninstall only).
- **Nothing to fetch.** The core uses only the Python standard library, so install copies files and writes a small launcher. It needs no pip, no virtual environment, and no network. Python 3.9+ is checked first; a missing `git` or `opencode`, or an `opencode` older than 2.0, produces a warning, not a failure.
- **What it creates:** `~/.local/share/heystackitsover/` (`lib`, `share` with the schema, skill, and agent templates, `home` for the dedicated audit home, and `bin`), a symlink `~/.local/bin/hso`, and `install-manifest.json` recording everything it did. Your personal OpenCode configuration (`~/.config/opencode/`) is never touched; `hso init` writes `opencode.jsonc`, agents, and skills into each workspace.
- **Model question (optional, default skip).** After installing, on a terminal, it asks one question: 'Pin models per agent now? [y/N]'. The default is no, because models are chosen in the OpenCode TUI. If you answer yes it runs `hso models`, which needs a provider connected in the audit environment; if none is connected it says so and tells you to run `hso open`, `/connect`, then `hso models` later. With `--yes` or without a terminal it never asks.
- **Interactive on a terminal:** it prints the plan and asks to proceed, then asks separately before adding the bin directory to PATH. With `--yes`, or without a terminal, it never prompts, and without `--yes` it will not edit shell startup files.
- **Safe by construction:** it refuses to overwrite an `hso` it did not create, keeps PATH edits in one marked block, upgrades in place when re-run without duplicating anything (saved model pins are kept), and refuses unsafe paths (empty, `/`, your home directory).
- **Uninstall removes exactly what the manifest lists:** the link, the data directory (including the audit home and saved model pins), and the marked PATH block. Audit workspaces are kept unless `--purge-workspaces` is given, which lists them and requires a typed confirmation. Only directories containing `.hso/state.json` are ever deleted.
- **Verification:** the installer ends by running `hso --version`. `hso doctor` checks Python, git, opencode (version 2.x required), the templates, and the current workspace (conductor and subagents installed, skill present, `default_agent` set, audit home isolating the config per `opencode debug paths config`, and a warning if no provider is connected there).
- **Acceptance test:** run install, upgrade, interactive, dry-run, uninstall, and purge in a throwaway `HOME` before P0 counts as done.
