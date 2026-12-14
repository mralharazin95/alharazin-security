"""A REAL subprocess used as an agent by the orchestrator tests (not a mock of the orchestrator): it reads the prompt on stdin, sleeps,
and replies under the contract. Modes: clean | candidate | garbage | wrongsha | fail | slow | agree | disagree | missed."""
import json
import re
import sys
import time

mode = sys.argv[1]
delay = float(sys.argv[2]) if len(sys.argv) > 2 else 0.0
text = sys.stdin.read()
time.sleep(delay)
m = re.search(r"<<<(UNTRUSTED-[0-9a-f]+) (packet|critic_packet)\n(.*)\n\1>>>", text, re.S)
p = json.loads(m.group(3))
uid, sha = p["unit"]["id"], p["sha256"]
own = [f for f in p["unit"]["files"] if f in p["context_files"]]
cand = {"file": own[0], "line": 1, "cwe": "CWE-89", "severity": "HIGH", "rule_id": "fake", "title": "fake finding", "message": "m",
        "kind": "vulnerability", "affected_component": "c", "root_cause": "r", "lower_trust_principal": "anon", "security_boundary": "b",
        "affected_resource": "db", "source_trace": "t", "preconditions": "p", "existing_mitigations": "none", "demonstrated_impact": "i",
        "validation_limitations": "l", "reproduction_evidence": "none yet"}
if mode == "fail":
    sys.exit(1)
if mode == "garbage":
    print("I looked and it is fine.")
    sys.exit(0)
if m.group(2) == "critic_packet":
    out = {"unit_id": uid, "packet_sha256": sha, "verdict": "disagree" if mode in ("disagree", "missed") else "agree",
           "missed": [cand] if mode == "missed" else [], "disputed_candidate_ids": [], "reason": "fake"}
else:
    out = {"unit_id": uid, "packet_sha256": "0" * 64 if mode == "wrongsha" else sha, "result": "candidate" if mode.startswith("candidate") else "no_candidate",
           "reviewed_paths": p["context_files"], "candidates": [cand] if mode.startswith("candidate") else [], "limitations": ""}
    if p["unit"].get("pass") == "chain":
        # a link's evidence names an in-context file:line (codex-ver1 M-26); mode candidate-fakeevidence gives placeholder text instead
        out["link_evidence"] = [{"candidate_id": l["id"], "holds": True,
                                 "evidence": "fake" if mode.endswith("fakeevidence") else f"{l['file']}:{l['line']} the link holds there"}
                                for l in p["pass_context"]["links"]]
print("<<<SDI-JSON\n" + json.dumps(out) + "\nSDI-JSON>>>")
