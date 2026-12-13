"""CWE comparison under the declared, versioned policy in data/cwe_policy.json (hardening P1). `relation(a, b)` is 'exact', 'related' (same
policy group) or 'different'; exact accuracy is the primary number and related accuracy is reported next to it, never instead of it.
`annotate` records how a finding's CWE was obtained (tool-published or agent-asserted) and the policy reading, without changing `cwe` or `id`."""
import json, os, re
from typing import Dict, List

_P = json.load(open(os.path.join(os.path.dirname(__file__), "data", "cwe_policy.json"), encoding="utf-8"))
VERSION = _P["policy"] + "@" + _P["version"]
_GROUPS: Dict[str, List[str]] = {k: v for k, v in _P["groups"].items()}


def norm(c) -> str:
    m = re.search(r"(\d+)", str(c or ""))
    return "CWE-" + m.group(1) if m else ""


def groups_of(c) -> List[str]:
    c = norm(c)
    return sorted(g for g, members in _GROUPS.items() if c in members)


def relation(a, b) -> str:
    a, b = norm(a), norm(b)
    if not a or not b:
        return "different"
    if a == b:
        return "exact"
    return "related" if set(groups_of(a)) & set(groups_of(b)) else "different"


AGENT_TOOLS = ("sdi-drift-audit", "manual")


def annotate(f: Dict) -> Dict:
    ev = f.get("evidence")
    ev = dict(ev) if isinstance(ev, dict) else {}           # schema-valid `evidence: null` must not crash reporting
    f["evidence"] = ev
    key = f"{f.get('tool')}:{f.get('rule_id')}"
    rule = _P["scanner_rules"].get(key)
    tri = ev.get("triage") if isinstance(ev.get("triage"), dict) else {}
    # provenance as the adapter recorded it (independent review: guessing from tool/value pairs mislabels published CWE-1395 and misses npm/trivy)
    if ev.get("cwe_source") == "adapter_default":
        basis = "adapter-assigned default for this tool (the tool output carried no CWE; RR-13)"
    elif tri.get("reclassified_from"):
        basis = f"triage-reclassified from the tool's {tri['reclassified_from']} (rule {tri.get('rule')}; needs review)"
    elif f.get("tool") in AGENT_TOOLS or f.get("category") == "manual":
        basis = "agent-asserted (inferred, needs review)"
    else:
        basis = "tool-published (scanner rule metadata)"
    info = {"policy": VERSION, "basis": basis, "groups": groups_of(f.get("cwe"))}
    if rule and norm(rule["policy_cwe"].split("|")[0]) != norm(f.get("cwe")) and "|" not in rule["policy_cwe"]:
        info["policy_reading"] = {"cwe": rule["policy_cwe"], "why": rule["why"], "uncertain": True}
    ev["cwe_classification"] = info
    return f
