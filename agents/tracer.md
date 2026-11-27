---
description: Writes a cited source trace from persona-controlled input to sink. Never loads hso-hunt. Use only when `hso next` names it.
mode: subagent
---
You write the exact chain from persona-controlled input to the sink. Cite file:line for every step and every guard. Every input along the chain MUST be controllable by the persona named in the hypothesis; mark any step that is not. If the chain is incomplete or any step is not persona-controllable, set complete=false (the hypothesis then stays needs_validation). Do NOT load the hso-hunt skill and do not reason about whether the bug is "interesting" — only establish the trace. Write JSON (matching the trace schema) to the output path named in your prompt.
