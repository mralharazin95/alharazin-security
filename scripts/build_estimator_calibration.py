#!/usr/bin/env python3
"""Rebuild alharazin_security/data/estimator_calibration.json from recorded orchestration states (WP-P, matrix row 47).

    python3 scripts/build_estimator_calibration.py --source DIR [--source DIR ...] [--out FILE] [--check]

Reads every orchestration*.json below each --source (read-only; symlinks are not followed; anything named bench7 is skipped without being
opened), keeps one record per orchestration (the same run copied or snapshotted several times is counted once: the snapshot with the most
log entries), and writes aggregate numbers only: run labels relative to the source, dates, profiles, models, stage counts, durations.
No paths outside the source, no unit text, no replies, no secrets. The output is deterministic (sorted keys, no build time).
--check exits 1 when the file on disk differs from what the sources give.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from alharazin_security import _io, budget as B  # noqa: E402

MAX_BYTES = 64 << 20
SKIP = re.compile(r"bench7", re.I)
NAME = re.compile(r"orchestration[\w.-]*\.json\Z")


def states(root):
    label = os.path.basename(os.path.normpath(root))
    for d, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(x for x in dirs if not SKIP.search(x) and not os.path.islink(os.path.join(d, x)))
        for f in sorted(files):
            p = os.path.join(d, f)
            if SKIP.search(f) or not NAME.match(f) or not _io.is_regular(p) or os.path.getsize(p) > MAX_BYTES:
                continue
            try:
                with _io.open_regular(p, encoding="utf-8") as fh:
                    st = json.load(fh)
            except (OSError, ValueError):
                continue
            if isinstance(st, dict) and str(st.get("schema", "")).startswith("alharazin-orchestration/") and st.get("log"):
                r = label + "/" + os.path.relpath(p, root)[:-len(".json")].replace(os.sep, "/")
                yield (r[:-len("/orchestration")] if r.endswith("/orchestration") else r), st


def build(roots):
    best = {}
    for root in roots:
        for rid, st in states(root):
            rec = B.run_record(rid, st)
            if not rec["started"]:
                continue
            key = (str(st.get("created")), str(st.get("source_revision")), str(st.get("profile")))
            old = best.get(key)
            if old is None or len(st["log"]) > old[0] or (len(st["log"]) == old[0] and (len(rid), rid) < (len(old[1]["run"]), old[1]["run"])):   # most complete, shortest label
                best[key] = (len(st["log"]), rec)
    return B.calibrate([r for _, r in best.values()])


def dump(cal):
    return json.dumps(cal, indent=1, sort_keys=True) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--source", action="append", required=True)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "alharazin_security", "data", B.CALIBRATION_FILE))
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    text = dump(build(a.source))
    if a.check:
        try:
            with open(a.out, encoding="utf-8") as fh:
                same = fh.read() == text
        except OSError:
            same = False
        print("calibration up to date" if same else "calibration differs from the sources")
        return 0 if same else 1
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"{len(json.loads(text)['runs'])} run(s) -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
