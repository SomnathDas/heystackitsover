# Mode: variant (fix-bypass)

Fix commits touch this slice. Assume the fix is incomplete.
- Read the fix diff referenced by the heatmap. What exact condition did it add?
- Find sibling call sites that reach the same sink WITHOUT that condition.
- Try to bypass the fix: different encoding, alternate entry point, a path the guard does not cover, a TOCTOU gap.
- The anchor (the fixed location) is real — cite it. Your hypothesis is the unfixed sibling or the bypass.
