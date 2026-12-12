#!/usr/bin/env bash
# Mandatory-test gate. Usage: r17/ci_gate.sh MIN_TESTS LOGFILE -- <test command...>
# Fails (non-zero) if: the command fails or crashes (its exit status is preserved, never piped), ANY test is skipped, or fewer than MIN_TESTS ran.
# Output of the command is always printed. Exit codes: the command's own non-zero code, 91 = skipped tests, 92 = too few tests, 93 = no test summary found,
# 94 = an uncaught exception in a thread (R17-CI-1: unittest does not fail a test when a worker thread dies, so the gate does),
# 95 = an egress-proxy request handler crashed (socketserver catches it and prints a traceback).
set +e
min="$1"; log="$2"; shift 2
[ "$1" = "--" ] && shift
"$@" > "$log" 2>&1
rc=$?
cat "$log"
if [ "$rc" -ne 0 ]; then echo "::error::mandatory tests failed (exit $rc)"; exit "$rc"; fi
if grep -Eiq "\.\.\. skipped|skipped=" "$log"; then echo "::error::mandatory tests were skipped"; exit 91; fi
if grep -Eq "Exception in thread ." "$log"; then echo "::error::uncaught exception in a thread (see log)"; exit 94; fi
# socketserver catches handler exceptions and prints "Exception occurred during processing of request"; one whose traceback goes through the
# egress proxy is a proxy crash (independent review of R17-CI-1). Test fixtures (e.g. the fake upstream) may legitimately print this line.
if grep -A40 "Exception occurred during processing of request" "$log" | grep -q "r17/egress_proxy.py"; then echo "::error::egress proxy handler crashed (see log)"; exit 95; fi
n=$(sed -n 's/^Ran \([0-9][0-9]*\) tests\{0,1\} in.*/\1/p' "$log" | tail -1)
if [ -z "$n" ]; then echo "::error::no test summary found"; exit 93; fi
echo "executed=$n"
if [ "$n" -lt "$min" ]; then echo "::error::too few tests executed ($n < $min)"; exit 92; fi
exit 0
