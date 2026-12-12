#!/bin/sh
# Owner-run (Mac or Linux with Docker running). No paid API, no real agent, no credentials, no network needed for the default run.
# The agent is SYNTHETIC; the scanner is the labelled SIMULATED stand-in unless you set SCANNER=semgrep SCANNER_IMAGE=<image with semgrep, tag or digest>.
# Writes evidence to ./r5-e2e-docker/ and prints a PASS/FAIL line. Stops at the first failure.
set -e
cd "$(dirname "$0")/.."
python3 -m alharazin_security doctor || true
python3 -m alharazin_security.sandbox docker
python3 scripts/r5_ledgerlite_e2e.py --out r5-e2e-docker --sandbox docker --sandbox-scope all --scanner "${SCANNER:-stand-in}" ${SCANNER_IMAGE:+--scanner-image "$SCANNER_IMAGE"}
python3 -m unittest tests.test_r5_ledgerlite_e2e tests.test_round5_repair_boundaries tests.test_round6_container_paths -v
echo "R6-OWNER-DOCKER-CHECK: PASS (see r5-e2e-docker/E2E_EVIDENCE.json)"
