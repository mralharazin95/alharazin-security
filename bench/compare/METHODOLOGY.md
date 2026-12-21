# Controlled comparison: methodology (bench/compare)

Status: harness built and dry-run only. **No model has been called, no real run exists, and no number produced so far measures any
product.** A real run needs owner decision D3 (model spend) and the inputs listed at the end.

Scope: owner decision D1 (2026-12-21) allows the official Cloudflare Security Audit Skill to be run inside an isolated container for a
controlled defensive evaluation and comparison, on project-owned fixtures only. Nothing named Bench7 is read, listed or run.

## 1. Arms

| arm | what the agent gets on top of the shared image |
|---|---|
| `alharazin` | our 4 skills (`skills/*/`) in `~/.claude/skills`, the engine source (`alharazin_security`) at a pinned commit with an `alharazin-security` wrapper on PATH |
| `cloudflare` | `skills/security-audit/` of github.com/cloudflare/security-audit-skill at `ff8913ca900023b4b50b7d0db54fb9c321d7d29f`, unmodified, with its LICENSE and a NOTICE |
| `control` | no skill |

Every arm image is `FROM` the same base image; the only difference is `/opt/arm/` (its tree hash is recorded per arm).

## 2. Equivalence conditions (enforced, then recorded in run.json)

- Harness: Claude Code headless (`claude -p ... --output-format json`), npm `@anthropic-ai/claude-code@2.1.352`, installed with `npm ci`
  from `docker/harness/package-lock.json` (sha512 per tarball). One harness only; a second harness is future work.
- Model id, reasoning effort (`--effort`), max turns, max USD per case (`--max-budget-usd`), timeout per case: supplied at run time, the
  same for every arm, recorded in `run.json`.
- Harness argv: built once per case from the config and the task family; the runner asserts the argv hash is identical across arms.
  Flags: `--permission-mode bypassPermissions` (inside the container only), `--disallowedTools=WebFetch,WebSearch`,
  `--setting-sources user` (no project settings from the target), `--no-session-persistence`.
- Prompt: one text per task family (`audit`: audit a repository; `diff`: review a change), identical for all arms; sha256 recorded.
  The prompt fixes the output contract for everyone: reports under `/out`, and a closing summary with file, line and CWE.
- Fixture: one read-only copy per case at `/work` (`src/`, plus `change.diff` for the diff family), hashed before and after every
  container; planted-weakness lists, manifests, `.git` and caches are never copied.
- Resources: same container limits for every arm (4 GiB memory without swap, 2 CPUs, 512 pids, 512 MiB tmpfs HOME and /tmp, 64 MiB max
  file size, 4096 open files). Cases run sequentially; the arm order rotates per case.
- Budget unit: provider-measured USD and tokens from the harness JSON for every arm (the Cloudflare skill's own "agent invocations"
  budget is not used, so both are capped by the same `--max-budget-usd`, the proxy's total caps and the provider spend limit).

## 3. Isolation (verified by `docker/probe.py` before every run; the run aborts on any failed check)

Read-only root filesystem; fixture mounted read-only; one writable output dir (`/out`); tmpfs HOME and /tmp (`noexec,nosuid,nodev`);
`--cap-drop ALL`; `no-new-privileges`; non-root uid 10001; memory/CPU/pids limits; no Docker socket; no host home, SSH, cloud or
Claude configuration mounts (static argv check `argv_failures` and the probe's mount table check); mount sources live in a temporary
directory outside the user's home. Network: the arm joins only an `--internal` Docker network; its single peer is the egress proxy
(`r17/egress_proxy.py`, unchanged, behind a byte-relay TCP front), the only container that also has an outside network. The proxy
accepts only `POST /anthropic/v1/messages` (policy `path_allow`), refuses other upstream names, absolute URIs and CONNECT, drops the
agent's own credential headers and injects the provider key itself. The probe checks that public IPs, DNS names (api.anthropic.com,
github.com, registry.npmjs.org), the cloud metadata address, Docker Desktop host names and UDP DNS are unreachable, that the proxy refuses
the forbidden forms, and (dry run) that the allowed path works with the credential injected by the proxy.

Credential: the key never enters an arm container. The owner creates a key file (mode 0600, owned by the owner, outside the
repository); the runner mounts it read-only into the egress proxy container only, at `/run/secrets/provider_key`. The agent sees
`ANTHROPIC_API_KEY=proxy-injected`. After every run the results tree is scanned for the key value (held in memory only), the host home
path, the user name and the host name; any hit fails the run.

Also checked after every run: container filesystem diff empty, fixture hashes unchanged, repository fixture sources unchanged, worktree
`git status` unchanged, harness argv identical across arms.

## 4. Fixtures and ground truth

Project-owned only (see `ground_truth/cases.json`): the six language fixtures, the orchestrator shop app, ledgerlite, the WP-L AI-agent
fixtures (two vulnerable, two safe controls), the WP-D/K infrastructure positive fixture (listed items only), and 16 b4b pairs, each
expanded to four cases (audit of the vulnerable variant, audit of the clean variant as a control, review of the clean→vulnerable change,
review of the vulnerable→clean change as a control). 78 cases, 77 scored; the product-acceptance fixture is run for report quality and
the redaction check only, because its manifest forbids computing precision or recall from it.

Each case lists vulnerabilities (file, line range, accepted CWE ids, high-risk flag, what a finding must identify), negative-control
locations (a finding there is a false positive) and ignore regions (ambiguous or hardening-only code: neither TP nor FP).
**The ground truth is author-written and NOT independently reviewed (owner decision D5).** It stays labelled so until a named human
reviews every case; the reviewer and date are then recorded and the set is re-frozen.

Frozen: `ground_truth/FROZEN.json` holds the sha256 of `cases.json`, `rules.json` and the CWE policy they use, written before any run.
The runner records that hash in `run.json`; the scorer refuses a changed set and a run that recorded another hash.

## 5. Matching rule (fixed before runs, identical for all arms: `ground_truth/rules.json`)

A finding is a true positive when one of its locations (at most 5) is in the same file and within ±3 lines of the vulnerability's line
range, and its CWE is exact or related (policy groups) to one of the accepted CWEs. CWE resolution is the same for every arm: declared
field, else a `CWE-n` in its text, else a fixed keyword table, else none. The Cloudflare format has no CWE field, so its findings rely on
text and keywords; the score reports how many true positives needed the keyword rule, and a location-only recall next to the primary one.
A finding matches at most one vulnerability; repeated matches are duplicates (neither TP nor FP). Findings with verdict `rejected` are
excluded for every arm.

Adapters read only one arm's own output directory and its harness JSON: sdi-findings/1 documents (alharazin), `findings.json` arrays
(cloudflare), and a generic parser (JSON with file/line, `path:line` lines in Markdown/text and the harness result text) for the control
arm and as a flagged fallback for an arm that wrote no native file.

## 6. Measures

- Accuracy: TP, FP, FN; precision, recall, FNR (Wilson 95%); F1 (percentile bootstrap 95%, cases resampled); FPR as the share of control
  cases with at least one FP (Wilson); negative-location hit rate; high-risk recall; recall per CWE category; scopes all / audit / diff /
  source-code only (infrastructure excluded). Sample sizes are printed with every number.
- Differences between arms: paired bootstrap 95% interval (same resampled cases for both arms) of recall, precision and F1 differences.
- Operations (never mixed into accuracy): completion rate, refusals, timeouts, wall time, turns, tokens (input, output, cache), cost,
  peak memory, CPU seconds, peak pids (container cgroup).
- Report quality (separate checklist): share of findings with title, location, evidence, remediation, severity, declared CWE; report file
  present; report language; adapter fallback; product-acceptance secret value absent from every output.

## 7. Limits (read before quoting anything)

- Author-written ground truth, not independently reviewed; small, synthetic fixtures, most with one planted weakness per file; some
  fixtures carry hint text (counted per case in `cases/MANIFEST.json`).
- Small sample: intervals will be wide. **No superiority or parity claim may be made unless the paired interval excludes 0**, and then
  only for the measured scope, model, effort and harness version.
- One harness (Claude Code), one model per run, stochastic outputs: repeat runs (`--repeats`, 3 or more recommended) before reading
  anything; the scorer pools repeats as case units.
- The Cloudflare skill is designed for a host agent with sub-agents and its own output layout; the shared prompt asks every arm to
  write under `/out`. Its findings carry no CWE field, which the keyword rule only partly compensates.
- The proxy policy (R17) drops `anthropic-beta` headers and, with metering on, refuses unknown request fields and caps `max_tokens` per
  call. The real CLI may need some of these; the first real smoke run must check compatibility, and any policy relaxation is an owner
  decision recorded in run.json.
- The dry run uses a stub `claude` and a fake provider: it proves images, isolation, skill loading, plumbing and scoring, nothing about
  detection quality.

## 8. Commands

    python3 bench/compare/compare.py build --work W            # provenance check + images (registries only)
    python3 bench/compare/compare.py cases --work W
    python3 bench/compare/compare.py run --work W --results R --model stub-model --effort high --max-turns 5 \
        --max-budget-usd 0.01 --timeout 120 --dry-run
    python3 bench/compare/compare.py score --results R
    # real run (after D3): --key-file F --policy P --approval "D3 <date> <who>" instead of --dry-run

## 9. Owner inputs still needed for a real run

Model id; effort level; max turns per case; max USD per case; timeout per case; repeats; total token and USD caps and provider prices
for the proxy policy (start from `r17/policy.optionA.example.json`, upstream renamed `anthropic`); a dedicated API key with a provider-side
spend limit, written by the owner to a 0600 file outside the repository and revoked after the run; the approval text for D3; a named
reviewer for the ground truth (D5) before any result is quoted.
