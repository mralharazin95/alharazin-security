#!/usr/bin/env python3
"""Bench7 PREPARATION manifest (never runs Bench7). Records the candidate identity and sha256 of every protocol, evaluator and scoring
file, plus per-session resource estimates and proposed hard caps from the stage-based estimator. No ground truth is read or written here
(it does not exist yet and must stay inaccessible to implementation agents). Usage: bench7_prep.py --repo . --out FILE [--docs DIR]"""
import argparse
import hashlib
import json
import os
import subprocess

EVAL_FILES = ["bench/harness.py", "bench/parity_score.py", "bench/freeze.py", "bench/METHODOLOGY.md", "bench/pins.json",
              "alharazin_security/evalbench.py", "alharazin_security/deps.py", "bench/trials/criterion8.py"]


def sha(p):
    with open(p, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=".")
    ap.add_argument("--out", required=True)
    ap.add_argument("--docs", default="", help="Muse's nextgen docs folder (protocol drafts), hashed if given")
    a = ap.parse_args()
    git = lambda *x: subprocess.run(["git", "-C", a.repo, *x], capture_output=True, text=True, check=True).stdout.strip()
    head = git("rev-parse", "HEAD")
    m = {"kind": "bench7-preparation (NOT a run, NOT authorized to run)", "candidate_commit": head, "candidate_tree": git("rev-parse", "HEAD^{tree}"),
         "clean_tree": git("status", "--porcelain", "--untracked-files=no") == "", "cloudflare_reference": "b76cf16 (text-only baseline)",
         "thresholds": "0.95 aggregate and source-code precision/recall/F1, per sufficiently represented category; zero unsupported confirmed (unchanged)",
         "evaluator_and_scoring": {f: sha(os.path.join(a.repo, f)) for f in EVAL_FILES if os.path.isfile(os.path.join(a.repo, f))},
         "evaluation_unit_dependencies": "deps.advisory_units: one unit per preserved observation (canonical id + aliases); grouping never changes a count",
         "protocol_docs": {}, "blocked_on_humans": ["independent ground-truth review", "direct and transitive dependency truth",
                                                    "fixture composition and category sample sizes", "real/synthetic provenance",
                                                    "owner authorization to freeze and to run"],
         "resource_caps_proposal": {"per_session": "authorize = estimator max for the profile (hard cap enforced by orchestrate authorize)",
                                    "estimator": "stage-based v2, calibrated on run1 (n=1); validation configurations in acceptance/verification",
                                    "quota": "subscription quota is not metered here; the acceptance run hit the Codex usage limit mid-run: a Bench7 schedule must budget quota windows and treat provider_limit as a failed-session/retry case"}}
    if a.docs and os.path.isdir(a.docs):
        m["protocol_docs"] = {f: sha(os.path.join(a.docs, f)) for f in sorted(os.listdir(a.docs)) if f.startswith("BENCH7")}
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(m, fh, indent=1, sort_keys=True)
    print(json.dumps({k: m[k] for k in ("candidate_commit", "candidate_tree", "clean_tree")}))


if __name__ == "__main__":
    main()
