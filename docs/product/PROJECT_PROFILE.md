# Project profile (`alharazin-security profile`): Round 7, slice 1

Status: IMPLEMENTED on local branch `round7/project-profiling`, unit-tested only. It is not wired into the skills or `fix` yet. Release stays NO-GO.

## Why
R6-07: users should not have to write `fix` arguments by hand. A profile proposes them. A person still approves.

## What it does
`alharazin-security profile [--repo PATH] [--json]` reads the project and prints:
- languages (file extensions; vendored and output dirs skipped; capped at 20,000 files and says so when it hits the cap)
- package managers (root marker files; a lock file wins over the generic manifest)
- frameworks (names found in `package.json`, `pyproject.toml`, `requirements.txt`, `Pipfile`)
- installed scanners (the same list `doctor` uses)
- candidate test commands, each with the reason it was chosen (pytest declared or configured → `python3 -m pytest -q`; otherwise `tests/test*.py` → unittest discover; `npm test` only when `scripts.test` is not the npm placeholder; `go test ./...`; `cargo test`)
- Git state (repo or not, branch, HEAD, dirty, ignoring `sdi-drift-out/`)
- whether Docker answers

It then proposes a `fix` config: `scan_cmd`, `test_cmd`, `sandbox=docker`, `sandbox_scope=all`, `agent_network=none`, `max_rounds=1`, `agent_cmd=null`. The output also lists `assumptions`, `blockers`, `ready` and `approval_required: true`.

## Safety choices
- **Read-only.** It never runs project code or installs anything, never uses the network and never writes a file. It only reads files and runs `git rev-parse`, `git status`, `git symbolic-ref` and `docker info`. A test asserts the project tree is byte-identical afterwards.
- **Fail closed.** If Docker is not usable it still proposes `sandbox=docker` and adds a blocker. It never silently downgrades to unsandboxed.
- **No invented scanner config.** Semgrep is proposed only with a project-local ruleset (`.semgrep.yml`, `.semgrep.yaml`, `.semgrep/`), with `--metrics=off --disable-version-check`. Registry configs (`auto`, `p/…`, `r/…`, URLs) need the network and are never proposed. With no local ruleset, `scan_cmd` is `null` and the profile says why.
- **No guessed agent.** `agent_cmd` is always `null`: the repair agent is the owner's choice.

## Known limits (deliberate, first slice)
- Root-level markers only. Monorepo sub-projects are not profiled separately.
- Names are matched from manifest text with no version resolution. A word that happens to equal a framework name in a comment can produce a false positive.
- Bandit, gitleaks, OSV-Scanner and pip-audit are reported as installed but not yet turned into proposed commands (their SARIF/output contracts differ; next slice).
- Nothing consumes the proposal yet. `fix --profile` and the skill flow ("I'll run this, OK?") are the next slices.

## Tests
`tests/test_round7_profile.py` has 11 tests. Fail-before: ImportError on c2b286d (module absent). Pass-after: OK under `-X dev -W always::ResourceWarning` with zero warnings. Evidence: `~/alharazin-security-src-r6/acceptance/round7/`.
