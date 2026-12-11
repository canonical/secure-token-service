---
description: Enforce >=80% ASD-STE100 (AST-100) Simplified Technical English and strict OpenSpec invariants on openspec/ Markdown edits
scope: "tool:write(openspec/**/*.md), tool:edit(openspec/**/*.md)"
question: "Does the written or edited OpenSpec Markdown fall below roughly 80% ASD-STE100 (Simplified Technical English) compliance—for example by overusing passive voice, packing multiple requirements into compound sentences, using vague modals or idioms ('might', 'etc.'), leaving TBD/TODO placeholders, or exceeding 500 characters in a '### Requirement:' paragraph before its first '#### Scenario:'?"
repeatMode: always
---
OpenSpec artifacts (`openspec/**/*.md`) MUST maintain at least 80% ASD-STE100 (`AST-100`) compliance and pass strict OpenSpec validation:
- Write short, active-voice sentences (`<= 25` words target) with one requirement or instruction per sentence.
- Use consistent domain terminology and `SHALL` / `MUST`; eliminate passive voice, idioms, and ambiguous modals (`might`, `should probably`, `etc.`).
- Keep every `### Requirement:` paragraph `<= 500` characters before the first `#### Scenario:` (`- **WHEN**` / `- **THEN**`).
- Replace all `TBD` / `TODO` placeholders in `## Purpose` and `## Implementation Notes`, keep relative Markdown links valid, and run `python3 scripts/validate_openspec.py` and `python3 scripts/check_openspec_drift.py`.
