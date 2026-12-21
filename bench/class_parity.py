"""Class-by-class comparison of the upstream attack classes (labels only, pinned commit) with our catalog. Text review only: the upstream
markdown is read as text by `--extract`; nothing upstream is imported or run. The mapping is explicit (same title, or an alias below that
names our class); there is no lexical guessing. A class is `present` when our entry has tracing guidance, a validation rule and a CWE,
`partial` when it has guidance only, `missing` otherwise.
  python3 bench/class_parity.py --extract <upstream checkout>/skills/security-audit   # refresh the label list (text read only)
  python3 bench/class_parity.py [catalog.json]                                             # table for a catalog (default: ours)"""
import json, os, re, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
from alharazin_security import _io

PIN = "ff8913c"
LABELS = os.path.join(ROOT, "docs", "remediation", "parity", f"upstream_classes_{PIN}.json")
FILES = ["ATTACK-CLASSES.md", "WEB-PROTOCOL-AND-AUTH.md", "RESOURCE-EXHAUSTION-AND-AVAILABILITY.md", "MEMORY-SAFETY-AND-BINARY.md",
         "PROTOCOLS-RPC-AND-MESSAGING.md", "CLOUD-AND-DEPLOYMENT.md", "CLIENT-SIDE.md", "AI-AND-LLM.md", "SUPPLY-CHAIN-AND-RELEASE.md",
         "DATA-ISOLATION-AND-LIFECYCLE.md", "DESKTOP-MOBILE-AND-LOCAL-IPC.md"]
# The ordinary category blocks of ATTACK-CLASSES.md are groups of classes, not classes: each maps to our domains, and its bullets are rows.
CATEGORIES = {"Injection": ["web-app"], "Access control": ["authz", "api", "multi-tenant"], "Resource and file handling": ["web-app", "availability"],
              "Cryptography and secrets": ["crypto", "secrets"], "Business logic": ["business-logic", "financial"],
              "Feature abuse and data leakage": ["data-lifecycle", "multi-tenant", "web-app"],
              "Chained vulnerabilities and trust boundaries": ["business-logic", "authz"], "Absent and uneven controls": ["authz", "web-app"]}
NOT_CLASSES = {"Wildcard", "Obvious things", "Important"}     # agent-role notes, not attack classes
# Upstream title -> our class id where the titles differ. Several upstream titles name one class of ours: they are near-duplicates upstream.
ALIAS = {
 "Indirect injection through retrieved or ingested content": "indirect-injection-through-retrieved-content",
 "Insecure output rendering": "model-output-reaching-an-execution-or-query-sink",
 "Action-confirmation and approval binding": "side-effecting-tool-without-bound-approval",
 "Dependency source and namespace confusion": "typosquatting-and-dependency-confusion",
 "Look-alike package names and install hooks": "typosquatting-and-dependency-confusion",
 "Mutable and unbound build inputs": "pinning-and-integrity-verification",
 "State machine violations": "state-transition-abuse",
 "Race conditions with business impact": "transaction-integrity-and-race-windows",
 "Numeric/quantity manipulation": "amount-currency-and-unit-manipulation",
 "Rounding direction and ledger conservation": "rounding-precision-and-currency-conversion",
 "Export/backup as exfiltration": "export-and-backup-scope-expansion",
 "Import/restore as injection": "import-and-restore-authority-expansion",
 "Search/filter/sort as oracle": "enumeration-and-aggregate-oracles",
 "Rollback and recovery": "restore-reintroduces-invalid-state",
 "Limits on work before authentication": "pre-authentication-work-imbalance",
 "Failure paths": "default-allow-and-fail-open-authorization",
 "Response field selection and property-level read policy": "property-level-read-exposure",
 "Access control: field-level authorization of sent data": "property-level-read-exposure",
 "Credentials across redirect and connection reuse": "credential-bound-to-the-destination",
 "Server-side challenge and risk-decision verification": "challenge-token-verification",
 "Algorithm and parameter allowlist": "obsolete-algorithms-and-parameters",
 "Effective entropy of generated values": "randomness-quality-for-security-values",
 "In-repo primitive implementations": "hand-rolled-constructions-and-mode-misuse",
 "Obvious things: source maps and diagnostic build output": "source-maps-and-build-metadata-in-public-bundles",
 "Formula cells in exports": "active-content-in-exported-files",
 "Stored delivery destinations": "notification-webhook-as-ssrf",
 "TLS negotiation and endpoint identity": "tls-version-verification-and-fallback",
 "TLS profile and downgrade": "tls-version-verification-and-fallback",
 "Certificate path and service-identity validation": "tls-version-verification-and-fallback",
 "Method override and verb-routing confusion": "media-type-version-and-method-override-interpretation",
 "Layered retries and fallback limits": "retry-storm-and-fail-open-amplification",
 "Livelock, missed wakeup, and lease cycles": "reachable-fatal-error-or-deadlock",
 "Double free and invalid deallocation": "use-after-free-stale-view-and-double-free",
 "Verified bytes versus consumed object": "verified-object-is-the-consumed-object",
 "Shared state in a reused isolate or warm instance": "state-that-outlives-its-request",
 "Declared state not enforced": "drift-between-declared-and-deployed-state",
 "Ambiguous composite-key construction": "composite-key-and-namespace-collision",
 "Clipboard, capture, and notification surfaces": "notification-clipboard-and-screen-capture-surfaces",
 "Universal and app-link ownership scope": "link-association-binding",
 "Workflow environment and output file injection": "runner-command-and-environment-files",
}


def slug(t: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", t.lower()).strip("-")


def clean(t: str) -> str:
    return re.sub(r"\s*\((?:new class|extend)[^)]*\)$", "", t.strip().rstrip(".:"))


def extract(d: str):
    """Class labels from the upstream markdown (read as text): bold blocks under '... classes' sections, and ATTACK-CLASSES bullets."""
    out = []
    for f in FILES:
        sec = None
        with _io.open_regular(os.path.join(d, f), "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("## "):
                    sec = re.sub(r" \(.*\)$", "", line[3:].strip())
                    continue
                m = re.match(r"^\*\*([^*]+)\*\*", line) or re.match(r"^- \*\*([^*]+)\*\*", line)
                if not m:
                    continue
                name = clean(m.group(1))
                if f == "ATTACK-CLASSES.md":
                    if name.startswith("More to check: "):
                        sec = name
                        continue
                    if name in CATEGORIES:
                        sec = name
                        continue
                    if name in NOT_CLASSES:
                        continue
                elif not (sec and "classes" in sec.lower()):
                    continue
                out.append({"file": f, "heading": sec, "class": name})
    return out


def compare(catalog: dict, labels):
    ours = {}
    for dom, items in catalog["classes"].items():
        for e in items:
            ours[e.get("id") or slug(e["title"])] = (dom, e)
    rows = []
    for r in labels:
        key = ALIAS.get(r["class"], slug(r["class"]))
        dom, e = ours.get(key, (None, None))
        st = "missing" if e is None else "present" if e.get("trace") and e.get("validate") and e.get("cwe") else "partial"
        rows.append(dict(r, ours=f"{dom}/{key}" if e else "", status=st, via="alias" if r["class"] in ALIAS else "title"))
    return rows


def table(rows) -> str:
    n = {s: sum(1 for r in rows if r["status"] == s) for s in ("present", "partial", "missing")}
    out = [f"Upstream attack classes at {PIN}: {len(rows)}; present {n['present']}, partial {n['partial']}, missing {n['missing']}.", "",
           "| upstream file | heading | class | status | our catalog key | match |", "|---|---|---|---|---|---|"]
    out += [f"| {r['file']} | {r['heading'] or ''} | {r['class']} | {r['status']} | `{r['ours']}` | {r['via']} |" for r in rows]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    if sys.argv[1:2] == ["--extract"]:
        _io.jdump(extract(os.path.expanduser(sys.argv[2])), LABELS, "w", indent=0)
        print(LABELS)
    else:
        cat = _io.jload(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "alharazin_security", "data", "attack_class_catalog.json"))
        sys.stdout.write(table(compare(cat, _io.jload(LABELS))))
