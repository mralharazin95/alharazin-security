# R17 — package for an independent HUMAN security review

**Status: R17 is OPEN.** Two AI reviews (Codex, Claude) and Linux CI are not a substitute for this review. Nothing below claims the
component is secure; it lists what was built, what was measured, and what a reviewer should check.

## 1. Scope
The R17 reference environment for running an untrusted AI agent: `r17/sandbox.py` (bubblewrap namespaces), `r17/egress_proxy.py` (the only
egress: allow-listed upstreams, credential injection, TLS verification, consumption budgets), `r17/uds_forward.py`, and the CI gate
`r17/ci_gate.sh`. Out of scope: the production Docker/VM design (`r17/docker-compose.yml`, never executed), a real provider, key custody.

## 2. Threat model (summary)
Adversary: the agent inside the sandbox, with full control of its requests to the proxy socket (any bytes, any timing, any number of
connections), wanting to (a) reach the network other than through the allow-listed upstream, (b) learn or replace the injected credential,
(c) exceed the token/dollar/request/byte/time budgets, (d) exhaust the proxy so other agents are denied, (e) hide its activity from the
operator log. Full requirement table: `docs/remediation/R17_ACCEPTANCE.md`.

## 3. Architecture
```
agent (bwrap: no network, ro root, tmpfs work, rlimits, clearenv)
   └─ AF_UNIX socket (0600) ─► UServer (ThreadingMixIn, listen backlog 128, MAX_CONNECTIONS=64 slots)
                                 └─ Handler: whole-request read deadline → Budget.admit (rate, concurrency, totals) → policy (upstream name,
                                    method, path regex, framing, size) → meter (tokens/$ reservation) → PinnedHTTP(S)Connection
                                    (resolve once, refuse private unless allowed, connect to the validated IP, verify chain + hostname,
                                    SNI = authorized name, TLS >= 1.2) → stream back under size and wall-clock caps → reconcile → log
```

## 4. Changes since the last review baseline (2298b92), with commits
| Commit | Change | Why |
|---|---|---|
| b1430db | listen backlog 128; per-connection slot (BoundedSemaphore, 64) released in `finally` on the same object; bare 503 + operator log above the cap; tests record worker-thread errors; gate exit 94 on `Exception in thread` | R17-CI-1: EAGAIN refusals on Linux with backlog 5; unbounded handler threads; crashes ignored by tests and gate |
| 1920b41 | whole-request read deadline (timer shuts the socket down); gate exit 95 for proxy handler crashes | review: a client dripping bytes could hold every slot |
| edf58ef | an expired request is never admitted or forwarded (`_expired` flag) | re-review: EOF after shutdown could end an unfinished header block |
| 7e94533 | streaming is cut when the wall-clock budget is spent (charged in full) | RR-10: a slow stream could hold a slot past `max_total_seconds` |
| d288a33 | operator-only TLS failure reason in the log (client still gets a bare 502) | TLS-1 diagnosability |

## 5. Invariants a reviewer should try to break
1. No byte leaves the sandbox except through the proxy socket; the proxy only connects to the resolved, validated IP of an allow-listed upstream.
2. The agent never sees the injected credential; agent-supplied `Authorization`/`Host` are dropped.
3. A certificate that does not chain to the trust store or does not match the authorized hostname means: no request bytes sent, bare 502.
4. Budgets (requests, bytes in/out, tokens, dollars, invocations, wall clock, rate, concurrency) are reserved before forwarding and can never be
   jointly exceeded by parallel connections; an exhausted budget stays exhausted, also across a restart (state file).
5. Every accepted connection holds at most one slot; every exit path releases it; above 64 the proxy answers 503 without forwarding.
6. A request that is not completely received within `read_timeout` is never admitted or forwarded.
7. A stream stops when the wall-clock budget is spent.
8. Every failure path is closed (deny, 4xx/5xx, cut), never open.
9. The operator log has no request/response data and no credential.

## 6. Reproduction
```bash
# Linux with unprivileged user namespaces and bubblewrap installed
python3 -m unittest tests.test_r17_isolation tests.test_r17_proxy tests.test_r17_budget -v
bash r17/ci_gate.sh 80 /tmp/iso.log -- python3 -m unittest tests.test_r17_isolation tests.test_r17_proxy tests.test_r17_budget tests.test_replay_registry tests.test_e2e_lifecycle -v
# fail-before of R17-CI-1 on Linux without bubblewrap (proxy part): run the AcceptQueue tests against commit 2298b92's egress_proxy.py
```
Positive and negative cases (all in the repository): isolation (16 tests in `tests/test_r17_isolation.py`), proxy (31 in
`tests/test_r17_proxy.py`: credential injection, method/path rules, framing, sizes, timeouts, redirects, streaming, budgets, concurrency,
backlog burst of 96, connection cap 503 and recovery, dripping clients, thread release, stream wall-clock cut, TLS chain/hostname/IP-SAN/
untrusted CA/no credential on failure/cannot be disabled), metering (18 in `tests/test_r17_budget.py`).

## 7. Measured results (actual Linux)
| Run | Where | Result |
|---|---|---|
| fail-before R17-CI-1 | python:3.12-slim container, no network, unfixed proxy | 3 failures + 1 error, `BlockingIOError(11)` recorded |
| pass-after | same container, 5 + 3 consecutive runs | all OK (58 tests on the final round) |
| GitHub Actions `live-isolation` (real bubblewrap, ubuntu-22.04) | runs 49018726356 (79/79), 49024581611 (106/106), 49026900486 (107/107) | OK, gate rejects failures, skips, thread crashes, proxy handler crashes |
| fail-before / pass-after RR-10 (stream cut) | macOS | FAILED before, OK after |

## 8. Known limitations (not closed)
- Production Docker/VM environment never built or run; cgroup and disk quotas unverified; key custody (HSM/OS keystore) not implemented.
- A real provider was never used; TLS behaviour verified against a local throwaway CA only.
- Shutdown can close the operator log while a handler is still finishing (the last record may be lost).
- The gate detects proxy handler crashes by the source path in the traceback (a differently formatted traceback could evade it).
- DNS rebinding beyond one resolve-then-connect is not addressed; header-smuggling variants beyond those tested are not covered.

## 9. Reviewer checklist
- [ ] Read `r17/egress_proxy.py` `UServer.process_request`, `_serve_in_slot`, `Handler.setup/_expire/finish/_handle/_serve` for slot leaks and
      for any path that forwards after expiry or after a budget/policy denial.
- [ ] Check `Budget.admit/reserve/settle/release` for lost releases and double counting under concurrency.
- [ ] Check `PinnedHTTPSConnection` / `tls_context` for any way to disable verification or to send bytes before the handshake verified.
- [ ] Try to make the agent reach anything but the proxy socket from `r17/sandbox.py`'s bubblewrap profile.
- [ ] Re-run the Linux suite yourself; compare with section 7; read the CI logs of the listed runs.
- [ ] Decide on each limitation in section 8: accept, fix, or block release. Record the decision and your name/date in the risk register.
