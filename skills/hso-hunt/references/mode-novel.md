# Mode: novel (primary focus)

Young or unreviewed code, no CVE history. Use the wildcard slot from the threat model.
- Do not anchor on known bug classes; ask what this code uniquely gets wrong.
- Walk each trust-boundary crossing in the dossier and ask what the author assumed about the other side.
- Look for the assumption the numbered list did NOT make explicit — the unstated one is often the bug.
- Favor classes the project has never had an advisory for; that absence is not safety.
