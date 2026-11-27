# Mode: invariant

The docs make a security promise about this slice. Your job is to violate it.
- State the promised invariant precisely (from the dossier `promises`).
- Enumerate the guards that are supposed to uphold it, with file:line.
- Find an input the persona controls that reaches the sink with the invariant false: a missing check, an order-of-operations gap, a default that disables the guard, a type confusion.
- The expected observable is the invariant observably broken.
