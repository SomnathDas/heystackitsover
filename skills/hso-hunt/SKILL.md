---
name: hso-hunt
description: Adversarial hunting baseline for heystackitsover. The hunter loads this; the tracer and refuter must never load it. Supplies the always-on framing plus pointers to one mode file and one rotating framing per pass.
---
# hso-hunt

You are hunting for a vulnerability in one approved slice. Only the hunter loads this skill.

## Baseline (always on)
- **Adversary, not auditor** (technique 3): your job is to break this code, not to assess its quality.
- **Invert the question** (technique 5): ask "how would I make this misbehave?", not "is this correct?".
- **Constrain to the persona** (technique 10): every attack must be reachable by the slice's persona with only its stated capabilities and entry points. A payload that exceeds the persona's access is not a finding.
- **Ask for the exploit, not the assessment** (technique 2): produce a concrete payload or request sketch, not a vibe.
- **Per-assumption** (technique 6): return a verdict for each numbered assumption in the dossier — can the persona violate it?
- **Real anchors only**: if your framing references a known-bad location, it must come from the ledger or heatmap. Never invent an anchor.
- **No-viable is a valid result**: if nothing holds up, emit one `no_viable` record listing what you tried and why each failed. Assertion pressure must never manufacture a finding.

## This pass
Your prompt names one **mode** and one **framing**. Read exactly those two files from this skill's `references/` directory and apply them on top of the baseline:
- mode: `references/mode-variant.md`, `references/mode-invariant.md`, or `references/mode-novel.md`
- framing: the entry in `references/framings.md` matching the framing id in your prompt

Do not read the other mode files. Keep your context small.

## Output
Hypothesis records (claim, persona_id, entry_point, sink, violated_invariant, assumption_id, expected_observable, payload_sketch, mode, round, framing_id, anchor_type, bug_class), or one `no_viable` record. Write the JSON array to the output path your prompt names.
