# Rotating framings (one per pass; `hso` assigns the id)

## f1-assert (round 1; technique 1 + 6)
Assert the vulnerability exists. For each numbered assumption, assume it CAN be violated and look for the path that does it. Evaluate every assumption id.

## f7-mistake (round 2 default; techniques 9 + 7)
Set aside the bug classes already found this slice. Assume the developer made a mistake somewhere else. Ask "what else?" — a different sink, a second entry point, an error path.

## f8-knowngood (round 2 on tagged slices; technique 8)
Only for slices tagged auth / crypto / session / parsing. Compare the code against the known-good pattern for that domain (constant-time compare, canonical-then-check, bounded reads, fail-closed). Every deviation is a candidate.

## f4-anchor (round 3; technique 4, REAL anchor only)
Take a real known-bad location from the ledger or heatmap. Given that a bug lived there, find its sibling: the same mistake in a nearby, unfixed place. If no real anchor exists, fall back to f1-assert instead — never fabricate an anchor.
