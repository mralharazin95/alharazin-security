"""Reproduce the heuristic overlap scores in docs/remediation/parity/CLASS_LEVEL_APPENDIX.md from upstream_class_titles.json and our playbooks.
Lexical only (shared 5-letter word stems). It never proves coverage."""
import json, os, re, sys
from alharazin_security import _io
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
STOP = set("the a an of and or in to for by with via from on is are as at through across between into that this when without not no vs".split())


def toks(s):
    return {w[:5] for w in re.findall(r"[a-z]{3,}", s.lower()) if w not in STOP}


def score():
    pb = _io.jload(os.path.join(ROOT, "alharazin_security", "data", "hunting_playbooks.json"))
    pb = pb if isinstance(pb, list) else pb.get("playbooks", pb)
    pt = {p["id"]: toks(json.dumps(p)) for p in pb}
    out = []
    for r in _io.jload(os.path.join(ROOT, "docs", "remediation", "parity", "upstream_class_titles.json")):
        k = toks(r["class"]); b = max(pt, key=lambda i: len(k & pt[i]) / max(1, len(k)))
        out.append((r["file"], r["class"], b, round(len(k & pt[b]) / max(1, len(k)), 2)))
    return out


if __name__ == "__main__":
    rs = score(); print(len(rs), "classes;", sum(1 for r in rs if r[3] < 0.5), "below 0.50")
