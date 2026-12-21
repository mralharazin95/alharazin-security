"""Synthetic stand-in for the engine CLI that the verifier service starts (WP-S1 tests only): records its arguments and fails the gates
when the checked-out app.py contains the word "bad". No real scanner, test or secret is involved."""
import json, os, sys
a = sys.argv[1:]
if a[0] == "fix-check":
    repo = a[a.index("--repo") + 1]; out = a[a.index("--out") + 1]
    os.makedirs(os.path.join(out, "fix-check"), exist_ok=True)
    app = open(os.path.join(repo, "app.py")).read()
    json.dump({"argv": a, "app": app}, open(os.path.join(out, "fix-check", "fix-check-report.json"), "w"))
    sys.exit(1 if "bad" in app else 0)
if a[0] == "verify-repair":
    sys.exit(0)
sys.exit(2)
