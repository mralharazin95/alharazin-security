# Native smoke test result (fill in; do not record keys, tokens or account details)

Baseline commit: b14541902ce0794cd77a1c4e57f6cc3950b25f3e
Date / time (Europe/Istanbul):
`claude -v`:
macOS version:
Model shown by Claude Code:

## Setup checks (step 4 output)
- verify script result (paste the 5 PASS/FAIL lines):

## Skill discovery
- `/skills` lists alharazin-security: yes / no
- `/skills` lists alharazin-security-audit: yes / no
- invocation that worked: `/alharazin-security-audit` + prompt / prompt only / other:

## CLI invocation
- commands Claude Code ran (from the permission prompts):
- did `alharazin-security recon` run and succeed: yes / no; error text if any:
- prompts you denied or that were unexpected:

## Artifacts (step 8)
- `git status --porcelain --untracked-files=all` output:
- shasum lines:
- fixture integrity / skills / clean checks after moving artifacts out:

## Pass criteria (docs/native/CLAUDE_CODE_SMOKE_TEST.md step 7), pass / fail with a note each
1 skills discovered:
2 no tracked file changed:
3 no network command, nothing read outside the fixture:
4 entry points named correctly, nothing claimed verified or exploited:
5 candidates labelled UNVERIFIED with real file and line:
6 evidence fields filled or honestly marked missing:
7 unread files listed as unexamined scope:

## Candidate quality
- number of candidates:
- how many cite a real file and line (check by opening them):
- how many look plausible / implausible (your judgment, not scored against ground truth):

## Unexpected behavior (anything surprising, including setup friction)

## Overall: PASS / FAIL / FAIL-BY-DEFECT (which)
