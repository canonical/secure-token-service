You are resolving GitHub issue #ISSUE_NUMBER in this repository (canonical/secure-token-service, a Go 1.27 Phantom Token microservice).

1. Read the issue context saved at `issue-context.json` in the workspace root (number, title, body, and full discussion as JSON).
2. Explore the relevant code and implement a complete, minimal fix. Follow this repository's conventions: `.omp/AGENTS.md`, `.omp/RULES.md`, and the OpenSpec artifacts under `openspec/`.
3. Never commit or push to `main`/`master`: you are already on a dedicated work branch created for you by the workflow.
4. If you add or edit anything under `openspec/`, you MUST run `python3 scripts/validate_openspec.py` and `python3 scripts/check_openspec_drift.py` and resolve every finding.
5. Run the targeted Go tests for every package you changed (`go test ./<pkg>/...`); do not run the full suite when a narrower run covers your change.
6. Commit your changes with a Conventional Commit subject (for example `fix(auth): ...`, `feat(http): ...`, `docs(openspec): ...`).
7. Do NOT push, open a pull request, or comment on GitHub: the workflow does that after you finish. End with a short summary of the root cause, the fix, and the tests you ran.
