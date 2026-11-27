# heystackitsover eval harness

Measures the workflow instead of guessing. Each case has a `ground_truth`; the scorer
compares a completed audit workspace against it.

## Case format
`cases/<id>/case.json`:
- `id`, `kind` (`seeded-ctf` | `real-cve`)
- `repo`, `commit` (checkout point; for real CVEs use the PRE-FIX commit)
- `ground_truth`: `files` (the vulnerable files), `bug_class`, `cve` (or null), `note`

## Metrics (per case)
- **recall** — 1 if a confirmed/needs_validation finding touches a ground-truth file or matches the bug class.
- **false_positive_rate** — confirmed findings that do NOT match ground truth, over all confirmed.
- **cost_per_confirmed** — wall seconds (from `events.jsonl`) and hypothesis count per confirmed finding.
- **yield_by_framing / yield_by_mode** — confirmed findings attributed to each framing id and mode.

## Running
```
# score one finished workspace against a case
python3 score.py --case cases/case-001-cmdinject --workspace ~/hso-workspaces/<target>

# aggregate several (case, workspace) pairs
echo '[{"case":"cases/case-001-cmdinject","workspace":"/path/ws1"}]' > pairs.json
python3 score.py --aggregate pairs.json

# math self-check (no workspace needed)
python3 score.py --selfcheck
```

## A/B on instructions
Swap one `references/framing` or mode file in the workspace's `.opencode/skills/hso-hunt/`,
re-run the audit, and compare metrics. Every `verdict.json` records the skill and agent
file hashes and the OpenCode version, so you can tie each result to the exact instructions.
Hold the model fixed across A/B (the workflow no longer pins one).

The two seeded CTF cases describe local synthetic targets; build one like the
command-injection example in the project README's walkthrough, run an audit, then score.
`case-003-cve-template` is a stub to fill with a real CVE at its pre-fix commit.


The scorer reports candidate recall and confirmed recall separately. Populate
`ground_truth.identity` with case-specific hypothesis fields to match exactly,
such as `entry_point` and `sink`, alongside the existing file and class fields.
Case records without an identity cannot award recall. In the case's
`adjudications` object, key reviewed incidental confirmations by hypothesis ID
and label them `valid` or `false_positive`. Other incidental confirmations are
unadjudicated. The reported false fraction uses adjudicated confirmations as its
denominator.
