"""Trusted external verification runner (hardening P1). Threat model: docs/security/TRUSTED_RUNNER_THREAT_MODEL.md (T1-T21, L1-L7).
Version 2 closes the defects found by the independent Codex and Claude reviews of version 1 (acceptance/hardening/10-qa).

The owner starts it in the owner's own terminal:
    alharazin-security runner serve --repo R --spool R/sdi-drift-out/runner --evidence-dir E --key-file K \\
        --plan-file P --approved-plan <sha256> --base <commit> [--allow fix-check] [--once]
A host agent drops one JSON request per file into <spool>/requests/:
    {"v": 1, "op": "fix-check", "commit": "<40 hex>", "plan_sha256": "<64 hex>", "nonce": "<32 hex>", "created": <unix seconds>}
and reads the signed result from <spool>/results/. The authoritative copy, the audit log and the outputs live in E (outside the workspace).
"""
import hashlib, hmac, json, os, re, secrets, shutil, signal, stat, subprocess, sys, tempfile, time
from typing import Dict, List, Optional, Tuple

from .evidence import same_user_notice, trust
from . import safegit

VERSION = "2"
OPS = ("fix-check",)
MAX_REQUEST = 4096
MAX_LISTED = 1000
FIELDS = {"v": int, "op": str, "commit": str, "plan_sha256": str, "nonce": str, "created": (int, float)}
_HEX40, _HEX64, _HEX32 = re.compile(r"[0-9a-f]{40}"), re.compile(r"[0-9a-f]{64}"), re.compile(r"[0-9a-f]{32}")
_DIGEST_IMAGE = re.compile(r"[^\s@]+@sha256:[0-9a-f]{64}")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRFLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW


class RunnerError(Exception):
    pass


def _inside(child: str, parent: str) -> bool:
    c, p = os.path.realpath(child), os.path.realpath(parent)
    return c == p or c.startswith(p + os.sep)


def _no_symlink_below(path: str, root: str) -> None:
    """Every component of `path` below `root` must be a real directory (T7/T15): an agent-made symlink anywhere in the spool path is refused.
    Outside `root`, the path itself and its parent must not be symlinks."""
    path, root = os.path.abspath(path), os.path.abspath(root)
    for r in (root, os.path.realpath(root)):
        if path == r or path.startswith(r + os.sep):
            root = r
            break
    else:
        for q in (path, os.path.dirname(path)):
            if os.path.islink(q):
                raise RunnerError(f"the spool path contains a symlink: {q}")
        return
    rel = os.path.relpath(path, root)
    cur = root
    for comp in [] if rel == "." else rel.split(os.sep):
        cur = os.path.join(cur, comp)
        if os.path.islink(cur):
            raise RunnerError(f"the spool path contains a symlink: {cur}")


def _docker_host() -> Optional[str]:
    """The owner's Docker endpoint, resolved once at start from the owner's environment (T12/T16): the child gets DOCKER_HOST explicitly,
    so the scrubbed environment cannot silently lose Docker and fall back to the host."""
    # RR-3: ask the docker CLI for the endpoint of the context it would use itself (its own precedence of DOCKER_HOST, DOCKER_CONTEXT and the
    # current context), instead of re-implementing that precedence. Only a local unix socket is accepted: a remote or TLS daemon cannot
    # bind-mount the runner's private clone, so such endpoints fail closed.
    try:
        out = subprocess.run(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], capture_output=True, text=True, timeout=20)
        h = out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0 or not h:
        return None
    return h if h.startswith("unix://") else None


class Config:
    def __init__(self, repo, spool, evidence_dir, key_file, plan_file, approved, base, allow=OPS, cli=None, timeout=1800, ttl=3600,
                 max_requests=20, cpu_seconds=1800, mem_bytes=4 << 30, docker_host="auto", require_docker=True):
        from . import evidence as E
        self.repo = os.path.realpath(repo)
        self.repo_abs = os.path.abspath(repo)
        if not os.path.isdir(os.path.join(self.repo, ".git")):
            raise RunnerError("--repo must be a git repository")
        self.spool = os.path.abspath(spool)
        self.evidence_dir = os.path.realpath(evidence_dir)
        if _inside(self.evidence_dir, self.repo) or _inside(self.evidence_dir, self.spool):
            raise RunnerError("--evidence-dir must be outside the repository and the spool (the agent can write there)")
        if _inside(key_file, self.repo) or _inside(key_file, self.spool):
            raise RunnerError("--key-file must be outside the repository and the spool")
        self.key = E.load_key(key_file)
        if not self.key or len(self.key) < 32:
            raise RunnerError("--key-file must hold at least 32 bytes")
        self.plan_file = os.path.abspath(plan_file)
        if _inside(self.plan_file, self.repo) or _inside(self.plan_file, self.spool):
            raise RunnerError("--plan-file must be outside the repository and the spool (copy the approved plan out first; the agent can write there)")
        self.approved = set(approved)
        if not self.approved or not all(_HEX64.fullmatch(a) for a in self.approved):
            raise RunnerError("--approved-plan needs at least one 64-hex plan fingerprint")
        if not _HEX40.fullmatch(base or ""):
            raise RunnerError("--base must be a full 40-hex commit id (immutable baseline)")
        self.base = base
        bad = set(allow) - set(OPS)
        if bad or not allow:
            raise RunnerError(f"--allow accepts only {OPS}")
        self.allow = tuple(allow)
        if cli:
            if not os.path.isabs(cli[0]):
                raise RunnerError("--cli must be an absolute path")
            self.cli = list(cli)
        else:
            from ._io import engine_archive          # the single-file engine runs as itself: `-m` cannot find it under -I
            arch = engine_archive()                  # T1/T17: isolated mode, never the checkout's own package
            self.cli = [sys.executable, "-I", arch] if arch else [sys.executable, "-I", "-m", "alharazin_security"]
        self.timeout, self.ttl, self.max_requests = int(timeout), int(ttl), int(max_requests)
        self.cpu_seconds, self.mem_bytes = int(cpu_seconds), int(mem_bytes)
        self.require_docker = bool(require_docker)
        self.docker_host = _docker_host() if docker_host == "auto" else docker_host
        if self.require_docker and not self.docker_host:
            raise RunnerError("no Docker endpoint found (DOCKER_HOST or `docker context inspect`); the runner never runs agent tests on the host")
        self.last_head = None
        for d in (self.evidence_dir, os.path.join(self.evidence_dir, "nonces"), os.path.join(self.evidence_dir, "runs")):
            os.makedirs(d, mode=0o700, exist_ok=True)
        _no_symlink_below(self.spool, self.repo_abs)
        os.makedirs(self.spool, mode=0o700, exist_ok=True)
        for sub in ("requests", "results"):
            p = os.path.join(self.spool, sub)
            if os.path.islink(p):
                raise RunnerError(f"{p} is a symlink")
            os.makedirs(p, mode=0o700, exist_ok=True)

    def dirfd(self, sub: str) -> int:
        """Walks from the repository root one component at a time with O_NOFOLLOW|O_DIRECTORY relative to the parent fd, so a component
        swapped for a symlink between check and use cannot redirect the spool (T15, re-review); later operations are relative to the fd."""
        p = os.path.join(self.spool, sub)
        _no_symlink_below(p, self.repo_abs)
        root = self.repo_abs if (p == self.repo_abs or p.startswith(self.repo_abs + os.sep)) else os.path.dirname(self.spool)
        rel = os.path.relpath(p, root)
        try:
            fd = os.open(root, _DIRFLAGS)
            for comp in rel.split(os.sep):
                nfd = os.open(comp, _DIRFLAGS, dir_fd=fd)
                os.close(fd); fd = nfd
            return fd
        except OSError as e:
            raise RunnerError(f"spool {sub}/ is not a real directory ({e.strerror})")


# ---------- signing and the audit log
def _mac(key: bytes, obj: Dict) -> str:
    return hmac.new(key, json.dumps(obj, sort_keys=True, separators=(",", ":")).encode(), hashlib.sha256).hexdigest()


def sign(key: bytes, obj: Dict) -> Dict:
    body = {k: v for k, v in obj.items() if k != "mac"}
    return dict(body, mac=_mac(key, body))


def check(key: bytes, obj) -> bool:
    return isinstance(obj, dict) and isinstance(obj.get("mac"), str) and hmac.compare_digest(obj["mac"], _mac(key, {k: v for k, v in obj.items() if k != "mac"}))


def _audit(cfg: Config, event: Dict) -> str:
    path = os.path.join(cfg.evidence_dir, "audit.jsonl")
    prev = "0" * 64
    if os.path.exists(path):
        with open(path, "rb") as f:
            lines = f.read().splitlines()
        if lines:
            prev = hashlib.sha256(lines[-1]).hexdigest()
    line = json.dumps(sign(cfg.key, dict(event, prev=prev, ts=round(time.time(), 3))), sort_keys=True, separators=(",", ":"))
    with open(path, "a", encoding="utf-8") as f:
        f.write(line + "\n")
    return hashlib.sha256(line.encode()).hexdigest()


def _sha_file(p: str) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def verify_audit(evidence_dir: str, key: bytes, expect_head: Optional[str] = None) -> Tuple[bool, List[str]]:
    """Checks every line's MAC and the hash chain; the log starts with `start`; each `completed` line's result MAC equals the stored result
    of that nonce, the result is bound to its directory and every recorded output hash still matches; every stored result has a
    `completed` line. `expect_head` (printed by `serve` at stop) detects a truncated tail (T19).
    H-05 (G5): the key is readable by the owner's OS user, so a same-user agent could rewrite log and results consistently; said on stderr."""
    same_user_notice()
    probs: List[str] = []
    path = os.path.join(evidence_dir, "audit.jsonl")
    if not os.path.exists(path):
        return False, ["audit.jsonl is missing"]
    with open(path, "rb") as f:
        raw_lines = f.read().splitlines()
    if not raw_lines:
        return False, ["audit.jsonl is empty"]
    prev, recs, head = "0" * 64, [], None
    for i, raw in enumerate(raw_lines, 1):
        head = hashlib.sha256(raw).hexdigest()
        try:
            rec = json.loads(raw)
        except ValueError:
            probs.append(f"line {i}: not JSON"); prev = head; continue
        if not isinstance(rec, dict):
            probs.append(f"line {i}: not an object"); prev = head; continue
        if not check(key, rec):
            probs.append(f"line {i}: bad MAC")
        if rec.get("prev") != prev:
            probs.append(f"line {i}: hash chain broken")
        prev = head; recs.append(rec)
    if not recs or recs[0].get("event") != "start":
        probs.append("the log does not begin with a start record")
    if expect_head and head != expect_head:
        probs.append("the log's last record is not the expected head (truncated or extended)")
    completed = {r.get("nonce"): r.get("result_mac") for r in recs if r.get("event") == "completed" and isinstance(r.get("nonce"), str)}
    rd = os.path.join(evidence_dir, "runs")
    stored = set()
    for n in sorted(os.listdir(rd)) if os.path.isdir(rd) else []:
        p = os.path.join(rd, n, "result.json")
        if not os.path.exists(p):
            continue
        stored.add(n)
        try:
            with open(p) as fh:
                res = json.load(fh)
        except ValueError:
            probs.append(f"result {n}: not JSON"); continue
        if not check(key, res):
            probs.append(f"result {n}: bad MAC")
        if not isinstance(res, dict) or res.get("nonce") != n:
            probs.append(f"result {n}: not bound to its directory"); continue
        if completed.get(n) != res.get("mac"):
            probs.append(f"result {n}: no matching `completed` audit record")
        recorded = res.get("outputs_sha256") if isinstance(res.get("outputs_sha256"), dict) else {}
        for relp, h in recorded.items():
            fp = os.path.join(rd, n, str(relp))
            if not _inside(fp, os.path.join(rd, n)) or not os.path.isfile(fp) or _sha_file(fp) != h:
                probs.append(f"result {n}: output {relp} missing or changed")
        for dp, dns, fns in os.walk(os.path.join(rd, n)):              # RR-5: nothing stored that the signed manifest does not list
            for x in dns + fns:
                fp = os.path.join(dp, x); relp = os.path.relpath(fp, os.path.join(rd, n))
                if os.path.islink(fp):
                    probs.append(f"result {n}: unexpected symlink {relp}")
                elif os.path.isfile(fp) and relp not in recorded and relp != "result.json":
                    probs.append(f"result {n}: file {relp} is not in the signed manifest")
    for n in set(completed) - stored:
        probs.append(f"audit says {n} completed but its result is missing")
    accepted = {r.get("nonce") for r in recs if r.get("event") == "accepted"}
    finished = {r.get("nonce") for r in recs if r.get("event") in ("completed", "rejected")}
    for n in sorted(x for x in accepted - finished if x):
        probs.append(f"request {n} was accepted but never finished (interrupted run)")
    if os.path.isdir(rd):
        for n in sorted(os.listdir(rd)):
            if n not in stored and n not in accepted:
                probs.append(f"run directory {n} has no audit record")
    return not probs, probs


# ---------- request intake
def _read_at(dfd: int, name: str, limit: int) -> bytes:
    fd = os.open(name, os.O_RDONLY | _NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RunnerError("request is not a regular file")
        if st.st_size > limit:
            raise RunnerError(f"request larger than {limit} bytes")
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise RunnerError(f"request larger than {limit} bytes")
    return data


def validate(cfg: Config, data: bytes, now: Optional[float] = None) -> Dict:
    try:
        req = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise RunnerError("request is not UTF-8 JSON")
    if not isinstance(req, dict) or set(req) != set(FIELDS):
        raise RunnerError("request must have exactly the fields " + ", ".join(sorted(FIELDS)))
    for k, t in FIELDS.items():
        if not isinstance(req[k], t) or isinstance(req[k], bool):
            raise RunnerError(f"field {k} has the wrong type")
    if req["v"] != 1:
        raise RunnerError("unsupported request version")
    if req["op"] not in cfg.allow:
        raise RunnerError("operation not allowed by the owner")
    if not _HEX40.fullmatch(req["commit"]):
        raise RunnerError("commit must be 40 lowercase hex characters")
    if not _HEX64.fullmatch(req["plan_sha256"]) or req["plan_sha256"] not in cfg.approved:
        raise RunnerError("plan fingerprint not approved by the owner")
    if not _HEX32.fullmatch(req["nonce"]):
        raise RunnerError("nonce must be 32 lowercase hex characters")
    now = time.time() if now is None else now
    if not (now - cfg.ttl <= req["created"] <= now + 60):
        raise RunnerError("request is stale or from the future")
    return req


def _claim_nonce(cfg: Config, nonce: str) -> None:
    try:
        fd = os.open(os.path.join(cfg.evidence_dir, "nonces", nonce), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise RunnerError("replayed request (nonce already used)")
    os.close(fd)


# ---------- execution
def _limits(cfg: Config):
    def apply():
        try:
            import resource
            for lim, val in ((resource.RLIMIT_CPU, cfg.cpu_seconds), (getattr(resource, "RLIMIT_AS", None), cfg.mem_bytes),
                             (resource.RLIMIT_FSIZE, 1 << 30), (getattr(resource, "RLIMIT_NPROC", None), 512)):
                if lim is not None:
                    try:
                        resource.setrlimit(lim, (val, val))
                    except (ValueError, OSError):
                        pass                    # a platform that refuses a limit keeps its default (limit L-platform)
        except ImportError:
            pass
    return apply


_INSTANCE = secrets.token_hex(4)          # one value per runner process: two runners on one daemon never share a tag


def run_tag(nonce: str) -> str:
    from .sandbox import RUN_TAG_RE
    tag = f"alhrun-{_INSTANCE}-{nonce}"
    if not RUN_TAG_RE.fullmatch(tag):           # fail closed: a tag the sandbox would ignore means unnamed, unremovable containers
        raise RunnerError("run tag not accepted by the sandbox")
    return tag


def remove_tagged_containers(cfg: "Config", tag: str) -> List[str]:
    """RR-4: containers belong to dockerd, not to the runner's process group; after every request remove any container named with this
    request's tag (exact prefix). Returns the removed ids. Failures are recorded by the caller, never ignored silently."""
    if not cfg.docker_host:
        return []
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "DOCKER_HOST": cfg.docker_host, "HOME": tempfile.gettempdir()}
    def listing():
        r = subprocess.run(["docker", "ps", "-aq", "--no-trunc", "--filter", f"name=^/?{tag}-"], capture_output=True, text=True, env=env, timeout=60)
        if r.returncode != 0:
            raise RunnerError("container cleanup could not list containers: " + (r.stderr or "").strip()[:120])
        return [i for i in r.stdout.split() if re.fullmatch(r"[0-9a-f]{12,64}", i)]
    ids = listing()
    if ids:
        rm = subprocess.run(["docker", "rm", "-f"] + ids, capture_output=True, text=True, env=env, timeout=120)
        left = listing()
        if rm.returncode != 0 or left:
            raise RunnerError(f"container cleanup failed: {len(left)} container(s) still present")
    return ids


def _env(cfg: Config, home: str, tag: Optional[str] = None) -> Dict[str, str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8", "HOME": home, "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_CONFIG_NOSYSTEM": "1", "PYTHONSAFEPATH": "1", "PYTHONNOUSERSITE": "1"}
    if tag:
        env["ALHARAZIN_RUN_TAG"] = tag
    if cfg.docker_host:
        env["DOCKER_HOST"] = cfg.docker_host
    return env


def _run(cfg: Config, argv: List[str], cwd: str, home: str, log_fd: int, timeout: Optional[int] = None, tag: Optional[str] = None,
         env: Optional[Dict[str, str]] = None) -> int:
    """Own process group; on timeout or exit the whole group is killed (T10/T18: no descendant outlives the request)."""
    p = subprocess.Popen(argv, cwd=cwd, env=env or _env(cfg, home, tag), stdout=log_fd, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                         start_new_session=True, preexec_fn=_limits(cfg) if os.name == "posix" else None)
    try:
        rc = p.wait(timeout=timeout or cfg.timeout)
    except subprocess.TimeoutExpired:
        rc = 124
    finally:
        if os.name == "posix":
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        p.wait()
    return rc


def _git(cfg: Config, args: List[str], cwd: str, home: str, log_fd: int) -> None:
    rc = _run(cfg, safegit.argv(["-c", "protocol.file.allow=always"] + args), cwd, home, log_fd, timeout=600,
              env=safegit.env(None, _env(cfg, home)))  # repository programs off (D-Q2)
    if rc != 0:
        raise RunnerError(f"git {args[0]} failed (exit {rc})")


def _git_out(cfg: Config, args: List[str], cwd: str, home: str) -> str:
    r = subprocess.run(safegit.argv(args), cwd=cwd, env=safegit.env(None, _env(cfg, home)), capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RunnerError(f"git {args[0]} did not resolve")
    return r.stdout.strip()


def _read_plan(cfg: Config, want: str, td: str) -> Tuple[str, str]:
    fd = os.open(cfg.plan_file, os.O_RDONLY | _NOFOLLOW | getattr(os, "O_NONBLOCK", 0))       # T20: a FIFO cannot block the runner
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RunnerError("plan file is not a regular file")
        data = b""
        while True:
            c = os.read(fd, 1 << 16)
            if not c:
                break
            data += c
            if len(data) > 8 << 20:
                raise RunnerError("plan file too large")
    finally:
        os.close(fd)
    if hashlib.sha256(data).hexdigest() != want:
        raise RunnerError("plan file does not hash to the approved fingerprint (changed after approval?)")
    try:
        doc = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise RunnerError("approved plan is not UTF-8 JSON")
    if not isinstance(doc, dict):
        raise RunnerError("approved plan is not an object")
    branch = doc.get("branch")
    if not isinstance(branch, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}", branch) or ".." in branch or branch.endswith((".lock", "/")):
        raise RunnerError("approved plan has no usable branch name")
    if doc.get("base") != cfg.base:
        raise RunnerError("approved plan base differs from the owner's --base")
    sb = doc.get("sandbox") if isinstance(doc.get("sandbox"), dict) else {}
    if cfg.require_docker and (sb.get("mode") != "docker" or not _DIGEST_IMAGE.fullmatch(str(sb.get("image") or ""))):
        raise RunnerError("the approved plan must use sandbox mode `docker` with a digest-pinned image (fail closed: agent tests never run on the host)")
    if cfg.require_docker and (sb.get("scope") != "all" or not _DIGEST_IMAGE.fullmatch(str(sb.get("scanner_image") or ""))):
        raise RunnerError("the approved plan must box the scanner too (sandbox scope `all` with a digest-pinned scanner image): a host scanner reads agent-written code")
    p = os.path.join(td, "plan.json")
    with open(p, "wb") as f:
        f.write(data)                                       # T4: the copy is what runs; later edits in the workspace do not matter
    return p, branch


def execute(cfg: Config, req: Dict) -> Dict:
    run_dir = os.path.join(cfg.evidence_dir, "runs", req["nonce"]); os.makedirs(run_dir, mode=0o700)
    log = os.path.join(run_dir, "output.log")
    log_fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    try:
        with tempfile.TemporaryDirectory(prefix="alh-runner-") as td:
            ck, home, work = os.path.join(td, "repo"), os.path.join(td, "home"), os.path.join(td, "work")
            os.makedirs(home); os.makedirs(work)
            plan, branch = _read_plan(cfg, req["plan_sha256"], td)
            _git(cfg, ["clone", "-q", "--no-hardlinks", "--no-tags", cfg.repo, ck], work, home, log_fd)   # T4/T5: own copy, no tags
            _git(cfg, ["checkout", "-q", "-B", branch, req["commit"]], ck, home, log_fd)
            # T21: the names the engine resolves must be this branch at this commit and nothing else
            if _git_out(cfg, ["tag", "-l"], ck, home):
                raise RunnerError("the private clone has tags")
            for ref in (branch, "refs/heads/" + branch, "HEAD"):
                if _git_out(cfg, ["rev-parse", "--verify", "--end-of-options", ref + "^{commit}"], ck, home) != req["commit"]:
                    raise RunnerError(f"{ref} does not resolve to the requested commit in the private clone")
            if _git_out(cfg, ["rev-parse", "--verify", "--end-of-options", cfg.base + "^{commit}"], ck, home) != cfg.base:
                raise RunnerError("base commit not available in the repository")
            out = os.path.join(td, "out")
            fc = cfg.cli + ["fix-check", "--repo", ck, "--plan", plan, "--plan-sha256", req["plan_sha256"], "--base", cfg.base,
                            "--branch", branch, "--out", out]
            tag = run_tag(req["nonce"])
            try:
                rc1 = _run(cfg, fc, work, home, log_fd, tag=tag)                  # cwd outside the clone (T17)
            finally:
                try:
                    removed = remove_tagged_containers(cfg, tag)                # RR-4: checked, then verified gone
                    if removed:
                        os.write(log_fd, f"\nrunner: removed {len(removed)} container(s) that outlived fix-check\n".encode())
                except RunnerError as e:
                    os.write(log_fd, f"\nrunner: {e}\n".encode())
                    raise
            report = os.path.join(out, "fix-check", "fix-check-report.json")
            rc2 = None
            if os.path.isfile(report) and not os.path.islink(report):
                rc2 = _run(cfg, cfg.cli + ["verify-repair", "--repo", ck, "--plan-sha256", req["plan_sha256"], "--json", report], work, home, log_fd)
            outputs = {}
            if os.path.isdir(out):
                shutil.copytree(out, os.path.join(run_dir, "out"), symlinks=True)
                for dp, _, fns in os.walk(os.path.join(run_dir, "out")):
                    for fn in sorted(fns):
                        p = os.path.join(dp, fn)
                        if not os.path.islink(p) and os.path.isfile(p):
                            outputs[os.path.relpath(p, run_dir)] = _sha_file(p)
    finally:
        os.close(log_fd)
    outputs["output.log"] = _sha_file(log)
    return {"status": "completed", "fix_check_exit": rc1, "verify_repair_exit": rc2, "outputs_sha256": outputs}


def _publish(rfd: int, out_name: str, result: Dict) -> None:
    """Agent-visible copy: O_CREAT|O_EXCL|O_NOFOLLOW under a random name relative to the results dir fd, then a rename (T15)."""
    tmp = "." + secrets.token_hex(16) + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o644, dir_fd=rfd)
    with os.fdopen(fd, "w") as f:
        json.dump(result, f, indent=1)
    try:
        os.replace(tmp, out_name, src_dir_fd=rfd, dst_dir_fd=rfd)
    except OSError:
        os.unlink(tmp, dir_fd=rfd)
        raise


def process_one(cfg: Config, qfd: int, rfd: int, name: str) -> Dict:
    base = {"runner": VERSION, "request_file": os.fsencode(name).decode("utf-8", "backslashreplace")[:80], "trust": trust()}   # H-05 (G5)
    try:
        data = _read_at(qfd, name, MAX_REQUEST)
        base["request_sha256"] = hashlib.sha256(data).hexdigest()
        req = validate(cfg, data)
        base.update(op=req["op"], commit=req["commit"], plan_sha256=req["plan_sha256"], nonce=req["nonce"])
        _claim_nonce(cfg, req["nonce"])
        _audit(cfg, dict(base, event="accepted"))
        base.update(execute(cfg, req))
    except RunnerError as e:
        base.update(status="rejected", reason=str(e)[:300])
    except Exception as e:                       # T13: fail closed on anything unexpected, keep serving
        base.update(status="rejected", reason=f"internal error ({type(e).__name__}); nothing further was run")
    result = sign(cfg.key, dict(base, finished=round(time.time(), 3)))
    if base.get("nonce") and base["status"] == "completed":
        p = os.path.join(cfg.evidence_dir, "runs", base["nonce"], "result.json")
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(result, f, indent=1)
    _audit(cfg, {"event": result["status"], "request_sha256": base.get("request_sha256"), "nonce": base.get("nonce"), "result_mac": result["mac"],
                 "reason": base.get("reason")})
    if base["status"] == "completed":
        out_name = base["nonce"] + ".json"
    else:                                   # a rejected (e.g. replayed) request never overwrites the result of the request it imitates
        out_name = "rejected-" + (base.get("request_sha256") or hashlib.sha256(os.fsencode(name)).hexdigest())[:32] + ".json"
    try:
        _publish(rfd, out_name, result)
    except OSError:
        pass                                    # the authoritative copy is in the evidence directory
    try:
        os.unlink(name, dir_fd=qfd)
    except OSError:
        pass
    return result


def serve(cfg: Config, once: bool = False, poll: float = 0.5) -> int:
    import fcntl
    lock = open(os.path.join(cfg.evidence_dir, ".lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)            # T19: one runner per evidence directory (a single, unbroken chain)
    except OSError:
        lock.close()
        raise RunnerError("another runner is using this evidence directory")
    done = 0
    same_user_notice()          # H-05 (G5): the runner runs as the same OS user as the agent unless the owner separated them
    try:
        _audit(cfg, {"event": "start", "repo": cfg.repo, "allow": list(cfg.allow), "approved": sorted(cfg.approved), "base": cfg.base,
                     "runner": VERSION, "cli": cfg.cli, "docker_host": cfg.docker_host})
        while done < cfg.max_requests:
            try:
                qfd, rfd = cfg.dirfd("requests"), cfg.dirfd("results")
            except RunnerError as e:
                # adversarial review F3: a swapped spool folder must not end the runner; record it, refuse to read through it, keep going
                _audit(cfg, {"event": "spool_refused", "reason": str(e)[:200]})
                if once:
                    raise
                time.sleep(max(poll, 2.0))
                continue
            try:
                names = []
                with os.scandir(qfd) as it:
                    for e in it:
                        if len(names) >= MAX_LISTED:
                            break
                        if not e.name.startswith("."):
                            names.append(e.name)
                for n in sorted(names)[: cfg.max_requests - done]:
                    process_one(cfg, qfd, rfd, n); done += 1
            finally:
                os.close(qfd); os.close(rfd)
            if once:
                break
            time.sleep(poll)
    finally:
        cfg.last_head = _audit(cfg, {"event": "stop", "processed": done})
        lock.close()
    return done
