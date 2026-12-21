"""Built-in infrastructure checks (WP-D/K): Dockerfile, Compose, Kubernetes manifests, Terraform, GitHub Actions workflows, nginx and Caddy.

Deterministic, stdlib only, lexical (line and brace based; no YAML/HCL library, nothing in the target is executed or evaluated). Files are
read through `_io.open_regular` (no symlink, no FIFO), at most MAX_BYTES each and MAX_FILES in all; symlinked directories are not entered.
Every result is a candidate (`needs_validation`). Each rule states its CWE, severity and `kind`:
  vulnerability  a control fails in the configuration as written (script injection, privileged container, world-open admin port)
  hardening      an optional defence is missing (no HSTS, root user by default, unpinned action); never reported as a vulnerability
Secret values are never copied into a message: only the variable name and the line.
Limits: flow-style YAML, anchors/aliases, Helm templates, HCL variables/modules and nginx `include` are not resolved.
"""
from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Tuple

from . import _io

LEVEL = "lexical (line, indentation and brace based); configuration as written, not as deployed"
MAX_BYTES = 512 * 1024
MAX_FILES = 5000
SKIP = {".git", "node_modules", "vendor", "__pycache__", ".venv", "venv", ".tox", "sdi-drift-out", ".terraform"}
V, H = "vulnerability", "hardening"

# rule id -> (family, CWE, severity, kind, title)
RULES: Dict[str, Tuple[str, str, str, str, str]] = {
    "docker-root-user": ("dockerfile", "CWE-250", "LOW", H, "final image stage runs as root (no USER, or USER root)"),
    "docker-add-remote-url": ("dockerfile", "CWE-494", "MEDIUM", V, "ADD fetches a remote URL without --checksum"),
    "docker-pipe-to-shell": ("dockerfile", "CWE-494", "MEDIUM", V, "RUN pipes a download into a shell"),
    "docker-unpinned-base": ("dockerfile", "CWE-1357", "LOW", H, "base image without a version tag or digest (or :latest)"),
    "docker-secret-in-env": ("dockerfile", "CWE-798", "HIGH", V, "secret-named ENV/ARG has a literal value baked into the image"),
    "docker-secret-build-arg": ("dockerfile", "CWE-538", "LOW", H, "secret-named build ARG is kept in image history; use a secret mount"),
    "compose-privileged": ("compose", "CWE-250", "HIGH", V, "service runs privileged"),
    "compose-host-namespace": ("compose", "CWE-668", "MEDIUM", H, "service shares a host namespace (network_mode/pid/ipc: host)"),
    "container-runtime-socket": ("container", "CWE-250", "HIGH", V, "container runtime socket mounted into a container"),
    "compose-cap-add-dangerous": ("compose", "CWE-250", "HIGH", V, "service adds a host-level capability"),
    "compose-cap-add": ("compose", "CWE-250", "LOW", H, "service adds a Linux capability"),
    "k8s-privileged": ("kubernetes", "CWE-250", "HIGH", V, "container runs privileged"),
    "k8s-hostpath-sensitive": ("kubernetes", "CWE-668", "HIGH", V, "hostPath mounts a sensitive node path (or the pod is privileged)"),
    "k8s-hostpath": ("kubernetes", "CWE-668", "MEDIUM", H, "hostPath volume"),
    "k8s-run-as-root": ("kubernetes", "CWE-250", "MEDIUM", H, "securityContext explicitly allows root (runAsUser: 0 / runAsNonRoot: false)"),
    "k8s-run-as-non-root-missing": ("kubernetes", "CWE-250", "LOW", H, "workload does not set runAsNonRoot: true or a non-zero runAsUser"),
    "k8s-allow-privilege-escalation": ("kubernetes", "CWE-269", "MEDIUM", H, "allowPrivilegeEscalation: true"),
    "k8s-host-namespace": ("kubernetes", "CWE-668", "MEDIUM", H, "pod shares a host namespace (hostNetwork/hostPID/hostIPC)"),
    "k8s-secret-in-env": ("kubernetes", "CWE-798", "HIGH", V, "secret-named env entry has a literal value in the manifest"),
    "tf-public-bucket": ("terraform", "CWE-284", "HIGH", V, "storage bucket or container is readable by everyone"),
    "tf-public-access-block-off": ("terraform", "CWE-284", "MEDIUM", H, "S3 public access block setting turned off"),
    "tf-open-admin-port": ("terraform", "CWE-284", "HIGH", V, "ingress from 0.0.0.0/0 or ::/0 reaches an administration or database port"),
    "tf-unencrypted-storage": ("terraform", "CWE-311", "MEDIUM", H, "storage encryption at rest off or not set (default off)"),
    "tf-iam-wildcard-admin": ("terraform", "CWE-269", "HIGH", V, "policy statement allows Action \"*\" on Resource \"*\""),
    "tf-iam-wildcard-action": ("terraform", "CWE-269", "MEDIUM", H, "policy statement allows Action \"*\""),
    "tf-public-principal": ("terraform", "CWE-284", "HIGH", V, "resource policy grants Principal \"*\" without a condition"),
    "gha-untrusted-checkout": ("github-actions", "CWE-829", "HIGH", V, "privileged trigger (pull_request_target/workflow_run) checks out untrusted head code"),
    "gha-secrets-untrusted-job": ("github-actions", "CWE-200", "CRITICAL", V, "job that runs untrusted head code under a privileged trigger reads secrets"),
    "gha-script-injection": ("github-actions", "CWE-78", "HIGH", V, "attacker-controlled ${{ github.event... }} expanded inside run:/script:"),
    "gha-unpinned-action": ("github-actions", "CWE-829", "LOW", H, "third-party action not pinned to a full commit SHA"),
    "gha-write-all": ("github-actions", "CWE-250", "MEDIUM", H, "permissions: write-all"),
    "nginx-alias-traversal": ("nginx", "CWE-22", "HIGH", V, "prefix location without trailing slash uses an alias ending in '/' (path traversal)"),
    "nginx-autoindex": ("nginx", "CWE-548", "MEDIUM", V, "autoindex on lists directory contents"),
    "nginx-real-ip-any": ("nginx", "CWE-348", "MEDIUM", V, "set_real_ip_from trusts every address"),
    "nginx-forwarded-for-passthrough": ("nginx", "CWE-348", "LOW", H, "client X-Forwarded-For forwarded unchanged ($http_x_forwarded_for)"),
    "nginx-no-tls-redirect": ("nginx", "CWE-319", "MEDIUM", H, "server listens on plain HTTP without redirecting to HTTPS"),
    "nginx-no-hsts": ("nginx", "CWE-319", "LOW", H, "HTTPS server without Strict-Transport-Security"),
    "nginx-server-tokens": ("nginx", "CWE-200", "LOW", H, "server_tokens not turned off (version disclosed)"),
    "caddy-auto-https-off": ("caddy", "CWE-319", "MEDIUM", H, "automatic HTTPS turned off or site served over http://"),
    "caddy-browse": ("caddy", "CWE-548", "MEDIUM", V, "file_server browse lists directory contents"),
    "caddy-admin-exposed": ("caddy", "CWE-306", "HIGH", V, "admin API bound to a non-loopback address"),
    "caddy-trusted-proxies-any": ("caddy", "CWE-348", "MEDIUM", V, "trusted_proxies trusts every address"),
}
SECRET_NAME = re.compile(r"(?i)(pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential|auth[_-]?key)")
NOT_SECRET_NAME = re.compile(r"(?i)(_file|_path|_url|_uri|_endpoint|_name|_id|_user(name)?|_length|_ttl|_expir\w*|_header)$")
ADMIN_PORTS = (22, 23, 135, 139, 445, 1433, 1521, 2375, 2376, 2379, 3306, 3389, 5432, 5601, 5900, 5984, 6379, 6443, 9042, 9200, 10250, 11211, 27017)
WORLD = re.compile(r"""["']?(?:0\.0\.0\.0/0|::/0)["']?""")


def classify(rel: str, head: str) -> Optional[str]:
    """The rule family of a file, from its path and (for YAML and nginx) the first bytes of its text; None for other files."""
    base = rel.rsplit("/", 1)[-1]
    low = base.lower()
    if low in ("dockerfile", "containerfile") or low.startswith(("dockerfile.", "containerfile.")) or low.endswith(".dockerfile"):
        return "dockerfile"
    if re.fullmatch(r"(docker-)?compose(\.[\w-]+)?\.ya?ml", low):
        return "compose"
    if re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", rel):
        return "github-actions"
    if low.endswith(".tf"):
        return "terraform"
    if base == "Caddyfile" or low.endswith(".caddyfile"):
        return "caddy"
    if low.endswith((".yml", ".yaml")):
        return "kubernetes" if re.search(r"(?m)^apiVersion:\s*\S", head) and re.search(r"(?m)^kind:\s*\S", head) else None
    if low == "nginx.conf" or low.endswith(".nginx") or (re.search(r"(^|/)(nginx|conf\.d|sites-enabled|sites-available)/", rel)
                                                        and re.search(r"\bserver\s*\{|\blocation\b|\bhttp\s*\{", head)):
        return "nginx"
    return None


def _files(root: str, files: Optional[List[str]] = None):
    """(rel, family, text) for infrastructure files: regular files only, symlinked directories not entered, secrets skipped, size-capped."""
    from .frameworks import _secret
    if files is None:
        files = []
        for dp, dns, fns in os.walk(root):
            dns[:] = sorted(d for d in dns if d not in SKIP and not os.path.islink(os.path.join(dp, d)))
            files += [os.path.relpath(os.path.join(dp, f), root).replace(os.sep, "/") for f in sorted(fns)]
            if len(files) > MAX_FILES * 4:
                break
    n = 0
    for rel in files:
        if _secret(rel) or not rel.lower().endswith((".yml", ".yaml", ".tf", ".conf", ".nginx", ".caddyfile")) and not re.search(
                r"(?i)(^|/)(dockerfile|containerfile)[^/]*$|(^|/)Caddyfile$|\.dockerfile$|(^|/)(sites-enabled|sites-available)/[^/.]+$", rel):
            continue
        try:
            with _io.open_regular(os.path.join(root, rel), "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read(MAX_BYTES + 1)
        except OSError:
            continue
        fam = classify(rel, text[:8192])
        if not fam:
            continue
        n += 1
        if n > MAX_FILES:
            return
        yield rel, fam, text[:MAX_BYTES], len(text) > MAX_BYTES


def _hit(out, rule, rel, line, detail=""):
    fam, cwe, sev, kind, title = RULES[rule]
    out.append({"rule_id": rule, "family": fam, "cwe": cwe, "severity": sev, "kind": kind, "file": rel, "line": int(line),
                "message": title + (f": {detail}" if detail else "")})


def _ln(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


# ------------------------------------------------------------------------------------------------------------------- Dockerfile
def _docker_instructions(text: str):
    """(line, INSTRUCTION, args) with backslash continuations joined and comments dropped."""
    buf, start = "", 0
    for i, raw in enumerate(text.split("\n"), 1):
        s = raw.strip()
        if not buf and (not s or s.startswith("#")):
            continue
        if not buf:
            start = i
        if s.startswith("#"):
            continue
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        buf += s
        m = re.match(r"([A-Za-z]+)\s*(.*)", buf)
        if m:
            yield start, m.group(1).upper(), m.group(2)
        buf = ""
    if buf:
        m = re.match(r"([A-Za-z]+)\s*(.*)", buf)
        if m:
            yield start, m.group(1).upper(), m.group(2)


def _kv_pairs(args: str) -> List[Tuple[str, str]]:
    """ENV/ARG arguments as (name, value); value None-like '' for `ARG NAME`. Legacy `ENV NAME value` is one pair."""
    if "=" not in args.split(None, 1)[0]:
        parts = args.split(None, 1)
        return [(parts[0], parts[1] if len(parts) > 1 else "")] if parts else []
    return [(m.group(1), m.group(2) or m.group(3) or m.group(4) or "") for m in re.finditer(r"""([\w.-]+)=(?:"([^"]*)"|'([^']*)'|(\S*))""", args)]


def check_dockerfile(rel: str, text: str) -> List[Dict]:
    out: List[Dict] = []
    stages, last_from, user, user_line = set(), 0, None, 0
    for line, ins, args in _docker_instructions(text):
        if ins == "FROM":
            toks = [t for t in args.split() if not t.startswith("--")]
            img = toks[0] if toks else ""
            if len(toks) >= 3 and toks[1].lower() == "as":
                stages.add(toks[2].lower())
            last_from, user, user_line = line, None, 0
            name = img.lower()
            if name and name != "scratch" and name not in stages and "$" not in img and "@sha256:" not in img:
                tag = img.rsplit("/", 1)[-1]
                if ":" not in tag or tag.endswith(":latest"):
                    _hit(out, "docker-unpinned-base", rel, line, img[:80])
        elif ins == "USER":
            user, user_line = args.split(":")[0].strip(), line
        elif ins == "ADD":
            if re.search(r"(?:^|\s)(?:https?|ftp)://", args) and "--checksum=" not in args:
                _hit(out, "docker-add-remote-url", rel, line)
        elif ins == "RUN":
            if re.search(r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:/\S*/)?(?:ba|z|da|k)?sh\b", args):
                _hit(out, "docker-pipe-to-shell", rel, line)
        elif ins in ("ENV", "ARG"):
            for k, v in _kv_pairs(args):
                if not SECRET_NAME.search(k) or NOT_SECRET_NAME.search(k):
                    continue
                if v and not v.startswith("$"):
                    _hit(out, "docker-secret-in-env", rel, line, f"{ins} {k} (value not shown)")
                elif ins == "ARG":
                    _hit(out, "docker-secret-build-arg", rel, line, k)
    if last_from and (user is None or user.lower() in ("root", "0")):
        _hit(out, "docker-root-user", rel, user_line or last_from)
    return out


# ------------------------------------------------------------------------------------------------------------------- YAML (line based)
def _yaml_lines(text: str) -> List[Tuple[int, int, str]]:
    """(line number, indent, content without a trailing comment) for non-blank, non-comment lines."""
    res = []
    for i, raw in enumerate(text.split("\n"), 1):
        s = raw.rstrip()
        if not s.strip() or s.lstrip().startswith("#"):
            continue
        s = re.sub(r"\s+#(?=[^'\"]*$).*$", "", s)        # a trailing comment that is not inside quotes
        res.append((i, len(s) - len(s.lstrip()), s.strip()))
    return res


def _block(lines, idx: int) -> List[Tuple[int, int, str]]:
    """Lines nested under lines[idx] (strictly deeper indentation; a list item '- ' at the same indent also nests under a mapping key)."""
    ind, out = lines[idx][1], []
    for ln in lines[idx + 1:]:
        if ln[1] > ind or (ln[1] == ind and ln[2].startswith("- ") and not lines[idx][2].startswith("- ")):
            out.append(ln)
        else:
            break
    return out


def _scalar(v: str) -> str:
    v = v.strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else v


def _key(content: str) -> Tuple[str, str]:
    m = re.match(r"""(?:-\s+)?["']?([\w.\-/]+)["']?\s*:(?:\s+(.*))?$""", content)
    return (m.group(1), (m.group(2) or "").strip()) if m else ("", "")


TRUE = ("true", "yes", "on")


def check_compose(rel: str, text: str) -> List[Dict]:
    out: List[Dict] = []
    lines = _yaml_lines(text)
    for i, (ln, _ind, c) in enumerate(lines):
        k, v = _key(c)
        val = _scalar(v).lower()
        if k == "privileged" and val in TRUE:
            _hit(out, "compose-privileged", rel, ln)
        elif k in ("network_mode", "pid", "ipc") and val == "host":
            _hit(out, "compose-host-namespace", rel, ln, f"{k}: host")
        elif k == "cap_add":
            items = re.findall(r"[\w]+", v) if v.startswith("[") else [_scalar(x[2][2:]) for x in _block(lines, i) if x[2].startswith("- ")]
            for cap in items:
                capn = cap.upper().replace("CAP_", "")
                rule = "compose-cap-add-dangerous" if capn in ("ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "DAC_READ_SEARCH", "SYS_RAWIO") else "compose-cap-add"
                _hit(out, rule, rel, ln, capn)
        if re.search(r"/(?:var/)?run/(?:docker|containerd/containerd|crio/crio|podman/podman)\.sock", c):
            _hit(out, "container-runtime-socket", rel, ln)
    return out


WORKLOADS = ("Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "ReplicationController")
SENSITIVE_HOST = re.compile(r"^/(?:$|etc\b|root\b|proc\b|sys\b|boot\b|home\b|var/lib/kubelet\b|var/lib/docker\b|var/run\b|run\b|dev\b)")


def check_kubernetes(rel: str, text: str) -> List[Dict]:
    out: List[Dict] = []
    docs, cur, start = [], [], 1
    for i, raw in enumerate(text.split("\n"), 1):
        if re.match(r"^---", raw):
            docs.append((start, "\n".join(cur)))
            cur, start = [], i + 1
        else:
            cur.append(raw)
    docs.append((start, "\n".join(cur)))
    for off, doc in docs:
        lines = [(ln + off - 1, ind, c) for ln, ind, c in _yaml_lines(doc)]
        kind_m = re.search(r"(?m)^kind:\s*(\w+)", doc)
        kind = kind_m.group(1) if kind_m else ""
        privileged = False
        nonroot = root = False
        for i, (ln, ind, c) in enumerate(lines):
            k, v = _key(c)
            val = _scalar(v).lower()
            if k == "privileged" and val in TRUE:
                privileged = True
                _hit(out, "k8s-privileged", rel, ln)
            elif k == "allowPrivilegeEscalation" and val in TRUE:
                _hit(out, "k8s-allow-privilege-escalation", rel, ln)
            elif k in ("hostNetwork", "hostPID", "hostIPC") and val in TRUE:
                _hit(out, "k8s-host-namespace", rel, ln, k)
            elif k == "runAsNonRoot":
                nonroot |= val in TRUE
                root |= val == "false"
                if val == "false":
                    _hit(out, "k8s-run-as-root", rel, ln, "runAsNonRoot: false")
            elif k == "runAsUser":
                if val == "0":
                    root = True
                    _hit(out, "k8s-run-as-root", rel, ln, "runAsUser: 0")
                elif val.isdigit():
                    nonroot = True
            elif k == "hostPath":
                path = next((_scalar(_key(x[2])[1]) for x in _block(lines, i) if _key(x[2])[0] == "path"), "")
                bad = SENSITIVE_HOST.search(path) or re.search(r"\.sock$", path)
                if re.search(r"\.sock$", path):
                    _hit(out, "container-runtime-socket", rel, ln, path[:80])
                else:
                    _hit(out, "k8s-hostpath-sensitive" if bad else "k8s-hostpath", rel, ln, path[:80])
            elif k == "name" and SECRET_NAME.search(_scalar(v)) and not NOT_SECRET_NAME.search(_scalar(v)):
                sib_ind = ind + (2 if c.startswith("- ") else 0)
                for x in lines[i + 1:i + 6]:
                    if x[1] < sib_ind or x[2].startswith("- ") and x[1] <= sib_ind:
                        break                               # the next list item or a shallower key ends this entry
                    sk, sv = _key(x[2])
                    if sk == "value" and x[1] == sib_ind and _scalar(sv) and not _scalar(sv).startswith("$"):
                        _hit(out, "k8s-secret-in-env", rel, x[0], f"{_scalar(v)[:60]} (value not shown)")
            if re.search(r"\{\s*name:\s*[\"']?([\w.-]+)[\"']?\s*,\s*value:\s*[\"']?[^\"'\s,}]", c):
                nm = re.search(r"name:\s*[\"']?([\w.-]+)", c).group(1)
                if SECRET_NAME.search(nm) and not NOT_SECRET_NAME.search(nm):
                    _hit(out, "k8s-secret-in-env", rel, ln, f"{nm[:60]} (value not shown)")
        if privileged:   # privileged plus a host path is node access: never only a hardening note
            for f in out:
                if f["file"] == rel and f["rule_id"] == "k8s-hostpath" and any(f["line"] == x[0] for x in lines):
                    f.update(rule_id="k8s-hostpath-sensitive", severity="HIGH", kind=V, message=RULES["k8s-hostpath-sensitive"][4] + ": with privileged: true")
        if kind in WORKLOADS and not nonroot and not root and re.search(r"(?m)^\s*(?:-\s+)?containers:", doc):
            _hit(out, "k8s-run-as-non-root-missing", rel, kind_m and _ln(doc, kind_m.start()) + off - 1 or off, kind)
    return out


# ------------------------------------------------------------------------------------------------------------------- GitHub Actions
UNTRUSTED_EXPR = re.compile(
    r"github\.head_ref\b|github\.event\.(?:issue|pull_request|pull_request_target|comment|review|review_comment|discussion|discussion_comment|"
    r"head_commit|commits|pages|workflow_run)\b[\w.*\[\]-]*?\.(?:title|body|message|name|email|label|ref|head_branch|page_name|default_branch)\b")
HEAD_REF = re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|github\.event\.workflow_run\.head_(?:sha|branch)|"
                      r"refs/pull/\$\{\{[^}]*\}\}/(?:head|merge)|github\.event\.pull_request\.merge_commit_sha")


def _jobs(lines) -> List[Tuple[str, int, int]]:
    """(job id, first index, end index) from the line list: the keys one level under the top-level `jobs:`."""
    jobs, j = [], next((i for i, x in enumerate(lines) if x[1] == 0 and x[2] == "jobs:"), None)
    if j is None:
        return jobs
    body = _block(lines, j)
    if not body:
        return jobs
    lvl = body[0][1]
    heads = [j + 1 + n for n, x in enumerate(body) if x[1] == lvl]
    for a, b in zip(heads, heads[1:] + [j + 1 + len(body)]):
        jobs.append((_key(lines[a][2])[0], a, b))
    return jobs


def _script_blocks(lines, a: int, b: int):
    """(key, line, text) for each run:/script: value in lines[a:b], block scalars included."""
    for i in range(a, b):
        ln, ind, c = lines[i]
        k, v = _key(c)
        if k not in ("run", "script"):
            continue
        if v[:1] in ("|", ">"):
            yield k, ln, [(x[0], x[2]) for x in _block(lines, i)]
        else:
            yield k, ln, [(ln, v)]


def check_workflow(rel: str, text: str) -> List[Dict]:
    out: List[Dict] = []
    lines = _yaml_lines(text)
    on_idx = next((i for i, x in enumerate(lines) if x[1] == 0 and re.match(r"""["']?on["']?\s*:""", x[2])), None)
    triggers = ""
    if on_idx is not None:
        triggers = lines[on_idx][2] + " " + " ".join(x[2] for x in _block(lines, on_idx))
    privileged = bool(re.search(r"\b(?:pull_request_target|workflow_run)\b", triggers))
    for ln, _ind, c in lines:
        k, v = _key(c)
        if k == "permissions" and _scalar(v) == "write-all":
            _hit(out, "gha-write-all", rel, ln)
        m = re.match(r"""(?:-\s+)?uses:\s*["']?([^"'\s]+)""", c)
        if m:
            ref = m.group(1)
            if ref.startswith("docker://"):
                if "@sha256:" not in ref:
                    _hit(out, "gha-unpinned-action", rel, ln, ref[:100])
            elif not ref.startswith("./") and "@" in ref:
                name, ver = ref.rsplit("@", 1)
                if name.split("/")[0].lower() not in ("actions", "github") and not re.fullmatch(r"[0-9a-f]{40}", ver):
                    _hit(out, "gha-unpinned-action", rel, ln, ref[:100])
    jobs = _jobs(lines) or [("", 0, len(lines))]
    for job, a, b in jobs:
        for key, ln, body in _script_blocks(lines, a, b):
            for bl, t in body:
                for expr in re.findall(r"\$\{\{(.*?)\}\}", t):
                    if UNTRUSTED_EXPR.search(expr):
                        _hit(out, "gha-script-injection", rel, bl, f"{key}: in job {job or '?'}: {expr.strip()[:100]}")
                        if key == "script":
                            out[-1]["cwe"] = "CWE-94"
        if not privileged:
            continue
        checkout = next((x for x in lines[a:b] if _key(x[2])[0] == "ref" and HEAD_REF.search(x[2])), None)
        if checkout:
            _hit(out, "gha-untrusted-checkout", rel, checkout[0], f"job {job or '?'}")
            sec = next((x for x in lines[a:b] if re.search(r"\$\{\{[^}]*\bsecrets\.(?!GITHUB_TOKEN\b)\w+", x[2])), None)
            if sec:
                _hit(out, "gha-secrets-untrusted-job", rel, sec[0], f"job {job or '?'}")
    return out


# ------------------------------------------------------------------------------------------------------------------- Terraform
def _strip_hcl_comments(text: str) -> str:
    """Comments (#, //, /* */) blanked to spaces, keeping offsets; quoted strings are left alone."""
    out, i, n, q = list(text), 0, len(text), None
    while i < n:
        ch = text[i]
        if q:
            if ch == "\\":
                i += 2
                continue
            if ch == q:
                q = None
        elif ch == '"':
            q = ch
        elif ch == "#" or text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            for x in range(i, j):
                out[x] = " "
            i = j
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for x in range(i, j):
                if out[x] != "\n":
                    out[x] = " "
            i = j
            continue
        i += 1
    return "".join(out)


def _match_brace(text: str, open_pos: int) -> int:
    """Index just past the brace that closes text[open_pos] ('{'), skipping double-quoted strings; len(text) when unbalanced."""
    depth, i, n = 0, open_pos, len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _enclosing_object(text: str, pos: int) -> Tuple[int, int]:
    """The innermost {...} span around pos (JSON object, jsonencode object or HCL block)."""
    depth, i = 0, pos
    while i > 0:
        i -= 1
        if text[i] == "}":
            depth += 1
        elif text[i] == "{":
            if depth == 0:
                return i, _match_brace(text, i)
            depth -= 1
    return 0, len(text)


def _ports(body: str) -> Optional[Tuple[int, int]]:
    """(from, to) port range of an ingress rule body; (0, 65535) for 'all' / protocol -1 without ports."""
    f = re.search(r"\bfrom_port\s*=\s*(\d+)", body)
    t = re.search(r"\bto_port\s*=\s*(\d+)", body)
    if f and t:
        a, b = int(f.group(1)), int(t.group(1))
        return (0, 65535) if (a, b) == (0, 0) else (a, b)
    if re.search(r"""\b(?:ip_)?protocol\s*=\s*"(?:-1|all)\"""", body):
        return (0, 65535)
    p = re.search(r"""\bdestination_port_ranges?\s*=\s*\[?\s*"(\*|\d+)(?:-(\d+))?\"""", body)
    if p:
        return (0, 65535) if p.group(1) == "*" else (int(p.group(1)), int(p.group(2) or p.group(1)))
    ports = re.findall(r"""\bports\s*=\s*\[([^\]]*)\]""", body)
    if ports:
        rs = [(int(a), int(b or a)) for a, b in re.findall(r'"(\d+)(?:-(\d+))?"', ports[0])]
        return (min(r[0] for r in rs), max(r[1] for r in rs)) if rs else None
    if re.search(r"""\ballow\s*\{[^}]*protocol\s*=\s*"(?:all|tcp|udp)"(?![^}]*ports)""", body):
        return (0, 65535)
    return None


def _admin_port_in(rng: Tuple[int, int], body: str) -> Optional[int]:
    if re.search(r"""\bports\s*=\s*\[""", body):
        listed = [(int(a), int(b or a)) for a, b in re.findall(r'"(\d+)(?:-(\d+))?"', re.search(r"\bports\s*=\s*\[([^\]]*)\]", body).group(1))]
        return next((p for p in ADMIN_PORTS for a, b in listed if a <= p <= b), None)
    return next((p for p in ADMIN_PORTS if rng[0] <= p <= rng[1]), None)


def check_terraform(rel: str, text: str) -> List[Dict]:
    out: List[Dict] = []
    clean = _strip_hcl_comments(text)
    for m in re.finditer(r'(?m)^\s*(resource|data)\s+"([\w-]+)"\s+"([\w-]+)"\s*\{', clean):
        rtype, start = m.group(2), m.start(1)
        end = _match_brace(clean, m.end() - 1)
        body = clean[m.end() - 1:end]
        at = lambda rx: _ln(clean, m.end() - 1 + rx.start())   # noqa: E731
        # public storage
        for a in re.finditer(r'\b(?:acl|predefined_acl|container_access_type)\s*=\s*"(public-read|public-read-write|authenticated-read|publicRead|publicReadWrite|allUsers|blob|container)"', body):
            if rtype.startswith(("aws_s3_bucket", "google_storage", "azurerm_storage_container")):
                _hit(out, "tf-public-bucket", rel, at(a), f"{rtype}: {a.group(1)}")
        if rtype.startswith("google_storage") and (a := re.search(r'"(allUsers|allAuthenticatedUsers)"', body)):
            _hit(out, "tf-public-bucket", rel, at(a), f"{rtype}: {a.group(1)}")
        if rtype == "aws_s3_bucket_public_access_block":
            for a in re.finditer(r"\b(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b", body):
                _hit(out, "tf-public-access-block-off", rel, at(a), a.group(1))
        # world-open ingress to admin ports
        if rtype in ("aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule", "google_compute_firewall",
                     "azurerm_network_security_rule", "azurerm_network_security_group"):
            rules = ([(r.start(), body[r.end() - 1:_match_brace(body, r.end() - 1)]) for r in re.finditer(r"\b(?:ingress|security_rule)\s*\{", body)]
                     if rtype in ("aws_security_group", "azurerm_network_security_group") else [(0, body)])
            for pos, rb in rules:
                if rtype == "aws_security_group_rule" and not re.search(r'\btype\s*=\s*"ingress"', rb):
                    continue
                if rtype.startswith("google") and re.search(r'\bdirection\s*=\s*"EGRESS"', rb):
                    continue
                if rtype.startswith("azurerm") and (not re.search(r'(?i)\bdirection\s*=\s*"Inbound"', rb) or not re.search(r'(?i)\baccess\s*=\s*"Allow"', rb)):
                    continue
                world = WORLD.search(rb) or (rtype.startswith("azurerm") and re.search(r'(?i)\bsource_address_prefix\s*=\s*"(\*|Internet|Any)"', rb))
                rng = _ports(rb)
                port = _admin_port_in(rng, rb) if world and rng else None
                if port is not None:
                    _hit(out, "tf-open-admin-port", rel, _ln(clean, m.end() - 1 + pos), f"{rtype}: port {port} from the internet")
        # encryption at rest
        for a in re.finditer(r"\b(encrypted|storage_encrypted|at_rest_encryption_enabled|encryption_at_rest_enabled)\s*=\s*false\b", body):
            _hit(out, "tf-unencrypted-storage", rel, at(a), f"{rtype}: {a.group(1)} = false")
        if rtype in ("aws_db_instance", "aws_rds_cluster") and not re.search(r"\bstorage_encrypted\s*=", body) and not re.search(r"\breplicate_source_db\b|\bsnapshot_identifier\b", body):
            _hit(out, "tf-unencrypted-storage", rel, _ln(clean, start), f"{rtype}: storage_encrypted not set (default false)")
        # IAM: wildcard action / public principal, per enclosing statement object
        for a in re.finditer(r'''(?:"Action"|\bAction|\bactions)\s*[:=]\s*\[?\s*"\*"''', body):
            s0, s1 = _enclosing_object(body, a.start())
            st = body[s0:s1]
            if re.search(r'''(?i)(?:"Effect"|\beffect)\s*[:=]\s*"Deny"''', st):
                continue
            allres = re.search(r'''(?:"Resource"|\bResource|\bresources)\s*[:=]\s*\[?\s*"\*"\s*\]?''', st)
            _hit(out, "tf-iam-wildcard-admin" if allres else "tf-iam-wildcard-action", rel, at(a), rtype)
        for a in re.finditer(r'''(?:"Principal"\s*:\s*(?:\{\s*"AWS"\s*:\s*)?\[?\s*"\*"|\bPrincipal\s*=\s*(?:\{\s*AWS\s*=\s*)?\[?\s*"\*"|\bidentifiers\s*=\s*\[\s*"\*"|\bprincipal\s*=\s*"\*")''', body):
            s0, s1 = _enclosing_object(body, a.start())
            st = body[s0:s1] if not rtype.startswith("aws_lambda_permission") else body
            if re.search(r'''(?i)(?:"Effect"|\beffect)\s*[:=]\s*"Deny"''', st) or re.search(r'''(?:"Condition"|\bCondition|\bcondition\s*\{|\bsource_arn\b|\bsource_account\b|\bprincipal_org_id\b)''', st):
                continue
            _hit(out, "tf-public-principal", rel, at(a), rtype)
    return out


# ------------------------------------------------------------------------------------------------------------------- nginx / Caddy
def _strip_hash_comments(text: str) -> str:
    return "\n".join(re.sub(r"(^|\s)#.*$", r"\1", ln) for ln in text.split("\n"))


def check_nginx(rel: str, text: str) -> List[Dict]:
    out: List[Dict] = []
    t = _strip_hash_comments(text)
    for a in re.finditer(r"\bautoindex\s+on\s*;", t):
        _hit(out, "nginx-autoindex", rel, _ln(t, a.start()))
    for a in re.finditer(r"\bset_real_ip_from\s+(?:0\.0\.0\.0/0|::/0)\s*;", t):
        _hit(out, "nginx-real-ip-any", rel, _ln(t, a.start()))
    for a in re.finditer(r"(?i)\bproxy_set_header\s+X-Forwarded-For\s+\$http_x_forwarded_for\s*;", t):
        _hit(out, "nginx-forwarded-for-passthrough", rel, _ln(t, a.start()))
    for a in re.finditer(r"\blocation\s+(?:\^~\s+)?(/[^\s{;]*)\s*\{", t):
        if a.group(1).endswith("/"):
            continue
        body = t[a.end() - 1:_match_brace(t, a.end() - 1)]
        al = re.search(r"\balias\s+\S*/\s*;", body)
        if al:
            _hit(out, "nginx-alias-traversal", rel, _ln(t, a.end() - 1 + al.start()), f"location {a.group(1)[:60]}")
    has_http = re.search(r"\bhttp\s*\{", t)
    tok = re.search(r"\bserver_tokens\s+(\w+)\s*;", t)
    if tok and tok.group(1) != "off":
        _hit(out, "nginx-server-tokens", rel, _ln(t, tok.start()))
    elif not tok and has_http:
        _hit(out, "nginx-server-tokens", rel, _ln(t, has_http.start()))
    http_hsts = False
    if has_http:
        hb = t[has_http.end() - 1:_match_brace(t, has_http.end() - 1)]
        hb_no_servers = re.sub(r"\bserver\s*\{", "\x00", hb)
        http_hsts = bool(re.search(r"(?i)add_header\s+[\"']?Strict-Transport-Security", hb_no_servers.split("\x00")[0]))
    for s in re.finditer(r"\bserver\s*\{", t):
        body = t[s.end() - 1:_match_brace(t, s.end() - 1)]
        inner = re.sub(r"\blocation\b[^{]*\{", "\x00", body).split("\x00")[0]   # the server's own directives, before the first location
        listens = re.findall(r"\blisten\s+([^;]+);", inner)
        tls = [x for x in listens if re.search(r"\bssl\b|\bquic\b|\bhttp2\b.*\bssl\b", x)]
        plain = [x for x in listens if x not in tls] if listens else ["80"]
        redirect = re.search(r"\breturn\s+30[1278]\s+https://|\brewrite\s+\S+\s+https://\S*\s+(?:permanent|redirect)|\breturn\s+444\b", body)
        serves = re.search(r"\b(location|root|proxy_pass|fastcgi_pass|uwsgi_pass)\b", body)
        if plain and not tls and not redirect and serves and not re.search(r"\blisten\s+[^;]*\b443\b", inner):
            _hit(out, "nginx-no-tls-redirect", rel, _ln(t, s.start()))
        if tls and not http_hsts and not re.search(r"(?i)add_header\s+[\"']?Strict-Transport-Security", body):
            _hit(out, "nginx-no-hsts", rel, _ln(t, s.start()))
    return out


def check_caddy(rel: str, text: str) -> List[Dict]:
    out: List[Dict] = []
    t = _strip_hash_comments(text)
    for a in re.finditer(r"(?m)\bauto_https\s+off\b|^\s*http://\S*", t):
        _hit(out, "caddy-auto-https-off", rel, _ln(t, a.start()))
    for a in re.finditer(r"\bfile_server\s+browse\b|\bfile_server\b[^\n{]*\{[^}]*\bbrowse\b", t):
        _hit(out, "caddy-browse", rel, _ln(t, a.start()))
    for a in re.finditer(r"(?m)^\s*admin\s+(\S+)", t):
        addr = a.group(1).strip("{")
        if addr and addr != "off" and not re.match(r"(?:localhost|127\.\d+\.\d+\.\d+|\[::1\]|unix/)", addr):
            _hit(out, "caddy-admin-exposed", rel, _ln(t, a.start()), addr[:60])
    for a in re.finditer(r"\btrusted_proxies\b[^\n]*?(?:0\.0\.0\.0/0|::/0)", t):
        _hit(out, "caddy-trusted-proxies-any", rel, _ln(t, a.start()))
    return out


CHECKS = {"dockerfile": check_dockerfile, "compose": check_compose, "kubernetes": check_kubernetes, "terraform": check_terraform,
          "github-actions": check_workflow, "nginx": check_nginx, "caddy": check_caddy}


def scan(root: str, files: Optional[List[str]] = None) -> Dict:
    """All built-in infrastructure checks over `root` (or over `files`, paths relative to root). Never raises on target content."""
    found: List[Dict] = []
    checked: Dict[str, int] = {}
    limits: List[str] = []
    for rel, fam, text, cut in _files(root, files):
        checked[fam] = checked.get(fam, 0) + 1
        if cut:
            limits.append(f"{rel}: larger than {MAX_BYTES} bytes, only the first {MAX_BYTES} bytes were checked")
        try:
            found += CHECKS[fam](rel, text)
        except (ValueError, IndexError, RecursionError, AttributeError) as e:   # a malformed file is a recorded limit, never a crash
            limits.append(f"{rel}: not checked ({type(e).__name__})")
    found.sort(key=lambda f: (f["file"], f["line"], f["rule_id"]))
    return {"level": LEVEL, "files_checked": checked, "findings": found, "limits": limits,
            "kinds": {k: sum(1 for f in found if f["kind"] == k) for k in (V, H)}}
