"""H-05 trust separation (opt-in): a verification service under a SEPARATE OS identity.

Without it, `fix-check`, `verify-repair` and the runner run the gates, the ledger and the key as the coding agent's own OS user, so a hostile
agent of that user can forge a passing result (RESTRICTED, H-05). With it:
  - the service runs as a dedicated user the agent cannot become (created by the owner with scripts/h05/setup-*.sh, never by this tool);
  - it owns the signing key (0600 in its own 0700 state directory) and the owner-installed approved plans;
  - a client sends a git bundle of the plan branch over a Unix socket; the service checks the peer uid, fetches the objects into its own
    private repository and re-runs fix-check and verify-repair itself (runner.execute: private clone, Docker required, digest-pinned
    images), never reading a report, ledger or scan output the agent wrote;
  - it signs a record bound to the commit id, the tree id and the plan fingerprint, and keeps it.
HMAC is symmetric and Ed25519 is not in the standard library, so the agent side cannot check the MAC itself: `confirm` asks the service
whether it issued exactly this record. The product says "verified by separate identity" only when `doctor` proves, from the caller's side,
that another uid serves the socket and owns the key and that the caller cannot open the key; otherwise the label stays RESTRICTED (H-05)."""
from __future__ import annotations

import hashlib
import json
import os
import pwd
import secrets
import socket
import stat
import struct
import sys
import tempfile
import time
from typing import Dict, List, Optional

from . import runner as RN, safegit

SCHEMA = "alharazin-verifier-config/1"
VERSION = "1"
MAX_LINE = 1 << 16                     # a confirm request carries a whole record
MAX_BUNDLE = 256 << 20
RESULT = "result.json"                 # the kept copy, runs/<nonce>/result.json: `runner verify` audits the verifier's evidence as it is
CLIENT_RESULT = "verifier-result.json"
CLIENT_TIMEOUT = 4 * 3600              # the gates run inside the request (runner timeouts bound them)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_ROOT_GROUPS = ("docker",)             # Linux: membership gives root without a password, so the caller could become the verifier
_ADMIN_GROUPS = ("admin", "sudo", "wheel")
FIELDS = {"hello": {"op"}, "verify": {"op", "plan_sha256", "commit", "nonce", "bundle_size"}, "confirm": {"op", "record"}}


class VerifierError(Exception):
    pass


def peer_uid(sock: socket.socket) -> int:
    """uid of the process at the other end of a connected Unix socket, from the kernel (Linux SO_PEERCRED, macOS LOCAL_PEERCRED)."""
    if hasattr(socket, "SO_PEERCRED"):
        return struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))[1]
    if hasattr(socket, "LOCAL_PEERCRED"):
        return struct.unpack_from("=II", sock.getsockopt(0, socket.LOCAL_PEERCRED, 76))[1]   # SOL_LOCAL 0, struct xucred
    raise VerifierError("this platform has no peer-credential API; refusing (fail closed)")


def _user(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _private_dir(path: str, uid: int) -> str:
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or st.st_mode & 0o077:
        raise VerifierError(f"{path} must be a real directory owned by the verifier with mode 0700")
    return path


def _read_bounded(path: str, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | _NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise VerifierError(f"{path} is not a regular file")
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise VerifierError(f"{path} is larger than {limit} bytes")
    return data


def load_config(path: str, simulate: bool = False) -> Dict:
    """The owner-written service configuration. Fails closed on anything the agent's user could have written."""
    st = os.lstat(path)
    uid = os.getuid()
    if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, uid) or st.st_mode & 0o022:
        raise VerifierError("the config file must be a regular file owned by root or the verifier, not writable by group or others")
    try:
        doc = json.loads(_read_bounded(path, 1 << 16).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        raise VerifierError(f"config is not UTF-8 JSON: {e}")
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise VerifierError("not an " + SCHEMA + " config")
    if not isinstance(doc.get("client_uid"), int) or isinstance(doc["client_uid"], bool):
        raise VerifierError("client_uid must be an integer uid")
    for k in ("socket", "state_dir"):
        if not isinstance(doc.get(k), str) or not os.path.isabs(doc[k]):
            raise VerifierError(f"{k} must be an absolute path")
    cli = doc.get("cli")
    if cli is not None and not (isinstance(cli, list) and cli and all(isinstance(x, str) for x in cli) and os.path.isabs(cli[0])):
        raise VerifierError("cli must be a list starting with an absolute path")
    if uid == 0:
        raise VerifierError("the verifier refuses to run as root (it would run the gates as root)")
    if uid == doc["client_uid"] and not simulate:
        raise VerifierError("the verifier runs as the client's own uid: that is not separation (H-05); run it as the dedicated verifier user")
    if cli is not None and not simulate:
        raise VerifierError("custom gate CLI is allowed only in simulation; production must use the verifier engine")
    return doc


class _Audit:
    def __init__(self, evidence_dir: str, key: bytes):
        self.evidence_dir, self.key = evidence_dir, key


class Service:
    """The service side. `simulate` (tests only) allows the client's own uid; every hello then says simulated and `doctor` refuses."""

    def __init__(self, config_path: str, simulate: bool = False):
        doc = load_config(config_path, simulate)
        self.config_path = os.path.abspath(config_path)
        self.uid, self.simulate = os.getuid(), bool(simulate)
        self.client_uid = doc["client_uid"]
        self.state = _private_dir(doc["state_dir"], self.uid)
        self.plans = _private_dir(os.path.join(self.state, "plans"), self.uid)
        self.evidence = _private_dir(os.path.join(self.state, "evidence"), self.uid)
        self.work = _private_dir(os.path.join(self.state, "work"), self.uid)
        self.key_file = os.path.join(self.state, "key")
        if not os.path.lexists(self.key_file):
            fd = os.open(self.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(secrets.token_hex(32))
        from . import evidence as E
        self.key = E.load_key(self.key_file)            # owner, mode and type checked there
        if not self.key or len(self.key) < 32:
            raise VerifierError("the verifier key is too short")
        self.cli = doc.get("cli")
        from .fixplan import self_integrity
        self.engine_sha256 = self_integrity()["package_sha256"]  # snapshot at service startup, not a later upgrade
        self.docker_host = doc.get("docker_host") or "auto"
        self.max_bundle = int(doc.get("max_bundle_bytes") or MAX_BUNDLE)
        RN._audit(_Audit(self.evidence, self.key), {"event": "start", "verifier": VERSION, "uid": self.uid, "client_uid": self.client_uid,
                                                   "simulated": self.simulate})
        self.path = doc["socket"]
        sdir = os.path.dirname(self.path)
        st = os.lstat(sdir)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, self.uid) or st.st_mode & 0o002:
            raise VerifierError("the socket directory must be a real directory owned by root or the verifier, not world-writable")
        if os.path.lexists(self.path):
            s2 = os.lstat(self.path)
            if not stat.S_ISSOCK(s2.st_mode) or s2.st_uid != self.uid:
                raise VerifierError(f"{self.path} exists and is not this verifier's socket")
            os.unlink(self.path)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o117)                              # 0660: owner and the clients' group (the directory's group on macOS, setgid on Linux)
        try:
            self.sock.bind(self.path)
        finally:
            os.umask(old)
        self.sock.listen(8)

    def close(self) -> None:
        self.sock.close()

    def serve(self, max_conns: Optional[int] = None) -> int:
        """One connection at a time (a verification is serialized). ponytail: no threads; a client that holds the socket delays others
        by at most the read timeout, and a verification by its runner timeouts."""
        n = 0
        while max_conns is None or n < max_conns:
            conn, _ = self.sock.accept()
            n += 1
            with conn:
                self._handle(conn)
        return n

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(60)
        try:
            if peer_uid(conn) != self.client_uid:
                out = {"ok": False, "error": "unauthorized peer"}
            else:
                with conn.makefile("rb") as f:
                    line = f.readline(MAX_LINE + 1)
                    if len(line) > MAX_LINE or not line.endswith(b"\n"):
                        raise VerifierError(f"request line missing or longer than {MAX_LINE} bytes")
                    req = json.loads(line.decode("utf-8"))
                    op = req.get("op") if isinstance(req, dict) else None
                    if op not in FIELDS or set(req) != FIELDS[op]:
                        raise VerifierError("unknown operation or wrong fields")
                    out = self.hello() if op == "hello" else self.verify(req, f) if op == "verify" else self.confirm(req["record"])
        except (VerifierError, RN.RunnerError) as e:
            out = {"ok": False, "error": str(e)[:300]}
        except (ValueError, UnicodeDecodeError, RecursionError):
            out = {"ok": False, "error": "request is not UTF-8 JSON"}
        except Exception as e:                             # fail closed on anything unexpected, keep serving
            out = {"ok": False, "error": f"internal error ({type(e).__name__}); nothing was signed"}
        try:
            conn.sendall(json.dumps(out, sort_keys=True).encode() + b"\n")
        except OSError:
            pass

    def _require_current_engine(self) -> None:
        from .fixplan import self_integrity
        if self.engine_sha256 != self_integrity()["package_sha256"]:
            raise VerifierError("verifier engine files changed since service startup; restart the protected service")

    def hello(self) -> Dict:
        from ._io import engine_archive
        self._require_current_engine()
        return {"ok": True, "engine_sha256": self.engine_sha256, "v": VERSION, "uid": self.uid, "user": _user(self.uid), "key_file": self.key_file, "state_dir": self.state,
                "simulated": self.simulate, "engine": engine_archive() or os.path.dirname(os.path.abspath(__file__)), "python": sys.executable,
                "stdlib": os.path.dirname(os.__file__), "config": self.config_path, "socket": self.path}

    def _git(self, args: List[str], cwd: str, home: str) -> str:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "LANG": "C", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        r = safegit.run(["-c", "transfer.fsckObjects=true"] + args, cwd, base_env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise VerifierError(f"git {args[0]} failed on the submitted objects: {r.stderr.strip()[:200]}")
        return r.stdout.strip()

    def verify(self, req: Dict, f) -> Dict:
        self._require_current_engine()
        psha, commit, nonce, size = req["plan_sha256"], req["commit"], req["nonce"], req["bundle_size"]
        if not (isinstance(psha, str) and RN._HEX64.fullmatch(psha) and isinstance(commit, str) and RN._HEX40.fullmatch(commit)
                and isinstance(nonce, str) and RN._HEX32.fullmatch(nonce)):
            raise VerifierError("plan_sha256 (64 hex), commit (40 hex) and nonce (32 hex) are required")
        if not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= self.max_bundle:
            raise VerifierError(f"bundle_size must be 1..{self.max_bundle} bytes")
        plan_file = os.path.join(self.plans, psha + ".json")
        try:
            plan = json.loads(_read_bounded(plan_file, 8 << 20).decode("utf-8"))   # the hash is checked again by runner._read_plan
        except FileNotFoundError:
            raise VerifierError("plan fingerprint not approved by the owner (not installed in the verifier's plans directory)")
        except (ValueError, UnicodeDecodeError) as e:
            raise VerifierError(f"installed plan is not JSON: {e}")
        base, branch = plan.get("base") if isinstance(plan, dict) else None, plan.get("branch") if isinstance(plan, dict) else None
        if not (isinstance(base, str) and RN._HEX40.fullmatch(base) and isinstance(branch, str)):
            raise VerifierError("installed plan has no 40-hex base or no branch")
        with tempfile.TemporaryDirectory(prefix="alh-verifier-", dir=self.work) as td:
            bundle, src, home = os.path.join(td, "in.bundle"), os.path.join(td, "src"), os.path.join(td, "home")
            os.makedirs(home)
            fd = os.open(bundle, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
            left = size
            with os.fdopen(fd, "wb") as out:
                while left:
                    chunk = f.read(min(left, 1 << 20))
                    if not chunk:
                        raise VerifierError("bundle shorter than bundle_size")
                    out.write(chunk)
                    left -= len(chunk)
            # the agent's objects enter only through git's own bundle reader with object checks; nothing the agent wrote as a file is read
            self._git(["init", "-q", "--initial-branch=alh-verifier-unborn", src], td, home)
            self._git(["fetch", "-q", "--no-tags", "--update-head-ok", bundle, "+refs/heads/*:refs/heads/*"], src, home)
            for rev in (commit, base):
                if self._git(["rev-parse", "--verify", "--end-of-options", rev + "^{commit}"], src, home) != rev:
                    raise VerifierError(f"{rev[:12]} is not in the submitted objects")
            tree = self._git(["rev-parse", "--verify", "--end-of-options", commit + "^{tree}"], src, home)
            cfg = RN.Config(src, os.path.join(td, "spool"), self.evidence, self.key_file, plan_file, [psha], base, cli=self.cli,
                            docker_host=self.docker_host)
            RN._claim_nonce(cfg, nonce)                    # a request is served once
            RN._audit(cfg, {"event": "accepted", "nonce": nonce, "commit": commit, "plan_sha256": psha})
            try:
                res = RN.execute(cfg, {"commit": commit, "plan_sha256": psha, "nonce": nonce})
            except Exception as e:
                RN._audit(cfg, {"event": "rejected", "nonce": nonce, "reason": f"{type(e).__name__}: {str(e)[:200]}"})
                raise
        self._require_current_engine()  # do not sign if the protected engine changed mid-run
        rec = RN.sign(self.key, {"engine_sha256": self.engine_sha256, "kind": "alh-verifier-result", "v": 1, "nonce": nonce, "commit": commit, "tree": tree, "base": base,
                                 "branch": branch, "plan_sha256": psha, "accepted": res["fix_check_exit"] == 0 and res["verify_repair_exit"] == 0,
                                 "fix_check_exit": res["fix_check_exit"], "verify_repair_exit": res["verify_repair_exit"],
                                 "outputs_sha256": res["outputs_sha256"], "verifier": {"uid": self.uid, "user": _user(self.uid)},
                                 "simulated": self.simulate, "issued": round(time.time(), 3)})
        fd = os.open(os.path.join(self.evidence, "runs", nonce, RESULT), os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(rec, fh, sort_keys=True)
        RN._audit(cfg, {"event": "completed", "nonce": nonce, "accepted": rec["accepted"], "result_mac": rec["mac"]})
        return {"ok": True, "record": rec}

    def confirm(self, rec) -> Dict:
        """Did this service issue exactly this record? (MAC under the key AND identical to the copy it kept.)"""
        self._require_current_engine()
        rid = rec.get("nonce") if isinstance(rec, dict) else None
        if not (isinstance(rid, str) and RN._HEX32.fullmatch(rid)):
            return {"ok": True, "authentic": False, "plan_still_approved": False, "engine_current": False}
        try:
            kept = json.loads(_read_bounded(os.path.join(self.evidence, "runs", rid, RESULT), 1 << 20).decode("utf-8"))
        except (OSError, VerifierError, ValueError, UnicodeDecodeError):
            kept = None
        psha = rec.get("plan_sha256")
        approved = False
        if isinstance(psha, str) and RN._HEX64.fullmatch(psha):
            try:
                approved = hashlib.sha256(_read_bounded(os.path.join(self.plans, psha + ".json"), 8 << 20)).hexdigest() == psha
            except (OSError, VerifierError):
                pass
        return {"ok": True, "authentic": RN.check(self.key, rec) and kept == rec, "plan_still_approved": approved, "engine_current": rec.get("engine_sha256") == self.engine_sha256}


# ---------- client side (the owner's terminal, CI, or the agent: it can only ask, never sign)
def call(path: str, req: Dict, payload: bytes = b"", timeout: float = 60, expect_uid: Optional[int] = None) -> (Dict, int):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(path)
        peer = peer_uid(s)
        if expect_uid is not None and peer != expect_uid:
            raise VerifierError(f"the socket is served by uid {peer}, expected {expect_uid}")
        try:
            s.sendall(json.dumps(req).encode() + b"\n" + payload)
        except (BrokenPipeError, ConnectionResetError):
            pass        # the service may refuse and close before reading the request: its refusal line is still to be read
        with s.makefile("rb") as f:
            line = f.readline(MAX_LINE * 4 + 1)
        rep = json.loads(line.decode("utf-8")) if line.endswith(b"\n") else None
    except (OSError, ValueError, UnicodeDecodeError) as e:
        raise VerifierError(f"verifier unreachable or reply unreadable: {e}")
    finally:
        s.close()
    if not isinstance(rep, dict) or not rep.get("ok"):
        raise VerifierError("verifier refused: " + str((rep or {}).get("error", "no reply")))
    return rep, peer


def caller_can_replace(path: str, leaf: bool = True) -> List[str]:
    """Paths among `path` (if `leaf`) and its ancestors that the caller could change: a writable file or directory, or a writable parent
    (rename), unless that parent is sticky and the entry is not the caller's. Checked along the given and the resolved path; a component
    that cannot be examined counts as changeable (not proven). ponytail: files inside a directory are not checked one by one."""
    me, bad = os.getuid(), []
    for start in {os.path.abspath(path), os.path.realpath(path)}:
        p, child = start, None
        while True:
            try:
                writable = os.access(p, os.W_OK)
                st_child = os.lstat(child) if child else None
            except OSError:
                bad.append(p + " (not examinable)")
                break
            if writable and (child is not None or leaf):
                sticky = child is not None and os.stat(p).st_mode & stat.S_ISVTX and st_child.st_uid != me
                if not sticky:
                    bad.append(p)
            if p == os.path.dirname(p):
                break
            child, p = p, os.path.dirname(p)
    return sorted(set(bad))


def doctor(path: str, expect_user: Optional[str] = None) -> Dict:
    """Is separation actually in effect, seen from the caller? Every check must pass; anything unproven fails (closed)."""
    checks: List[Dict] = []
    warnings: List[str] = []
    me = os.getuid()

    def add(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    res = {"separated": False, "caller_uid": me, "verifier_uid": None, "verifier_user": None, "checks": checks, "warnings": warnings}
    try:
        st = os.lstat(path)
    except OSError as e:
        add("socket exists", False, str(e))
        return res
    owner = st.st_uid
    add("socket is a real socket (not a symlink)", stat.S_ISSOCK(st.st_mode), path)
    add("socket is owned by another uid than the caller", owner != me, f"owner uid {owner}, caller uid {me}")
    try:
        dst = os.lstat(os.path.dirname(path))
        add("socket directory is real, owned by root or the socket owner, not world-writable",
            stat.S_ISDIR(dst.st_mode) and dst.st_uid in (0, owner) and not dst.st_mode & 0o002, oct(dst.st_mode & 0o7777))
        hello, peer = call(path, {"op": "hello"}, expect_uid=owner)
    except (OSError, VerifierError) as e:
        add("verifier answers on the socket", False, str(e))
        return res
    res.update(verifier_uid=peer, verifier_user=hello.get("user"))
    add("kernel peer uid equals the socket owner and the service's own uid", peer == owner == hello.get("uid"), f"peer {peer}")
    from .fixplan import self_integrity
    add("service engine matches this client package fingerprint", hello.get("engine_sha256") == self_integrity()["package_sha256"])
    add("service is not in simulated mode", hello.get("simulated") is False, "simulated: same uid (tests only)" if hello.get("simulated") else "")
    try:
        fd = os.open(str(hello.get("key_file")), os.O_RDONLY | _NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
        os.close(fd)
        add("caller cannot read the signing key", False, "the caller opened the key file")
    except PermissionError:
        add("caller cannot read the signing key", True, "permission denied")
    except OSError as e:
        add("caller cannot read the signing key", False, f"not proven: {e.strerror}")
    # the service's code, interpreter, configuration and state must be out of the caller's reach, ancestors included (a rename suffices)
    for what, p, leaf in (("engine", hello.get("engine"), True), ("python", hello.get("python"), True), ("stdlib", hello.get("stdlib"), True),
                          ("config", hello.get("config"), True), ("state", hello.get("state_dir"), True), ("socket directory", os.path.dirname(path), True)):
        bad = caller_can_replace(p, leaf) if isinstance(p, str) and os.path.isabs(p) else ["not reported"]
        add(f"the caller cannot change the verifier's {what}", not bad, ", ".join(bad[:3]) or str(p))
    if expect_user is not None:
        add("verifier user is the expected one", hello.get("user") == expect_user, f"{hello.get('user')} (expected {expect_user})")
    import grp
    groups = set()
    for g in os.getgroups():
        try:
            groups.add(grp.getgrgid(g).gr_name)
        except KeyError:
            pass
    root_like = sorted(groups & set(_ROOT_GROUPS)) if sys.platform.startswith("linux") else []
    add("caller is not in a group that gives root without a password", not root_like, ", ".join(root_like) or "none")
    admin = sorted(groups & set(_ADMIN_GROUPS))
    if admin:
        warnings.append(f"the caller's user is in {', '.join(admin)}: an agent that obtains sudo can become the verifier")
    res["separated"] = all(c["ok"] for c in checks)
    return res


def _bind(doc: Dict, peer: Optional[int]) -> Dict:
    """Separation holds for this answer only if it came from the uid doctor checked (both read from the kernel)."""
    if doc.get("separated") and doc.get("verifier_uid") != peer:
        return dict(doc, separated=False, checks=doc["checks"] + [{"check": "the answer came from the uid doctor checked", "ok": False,
                                                                   "detail": f"answer uid {peer}, doctor uid {doc.get('verifier_uid')}"}])
    return doc


def trust_of(doc: Dict) -> Dict:
    from .evidence import trust
    if doc.get("separated"):
        return {"level": "separated", "verifier_user": doc["verifier_user"], "verifier_uid": doc["verifier_uid"], "caller_uid": doc["caller_uid"],
                "reason": "verifier doctor: another uid serves the socket and owns the key; the caller cannot open the key"}
    t = trust()
    t["doctor"] = [c["check"] for c in doc.get("checks", []) if not c["ok"]]
    return t


def label(doc: Dict) -> str:
    from .evidence import SAME_USER_NOTE
    if doc.get("separated"):
        return (f"verified by separate identity {doc['verifier_user']} (uid {doc['verifier_uid']}): it re-ran the repair gates from git objects "
                f"and holds the key, which uid {doc['caller_uid']} cannot read; scoped repair-gate check, not a security verdict; human review required")
    failed = "; ".join(c["check"] for c in doc.get("checks", []) if not c["ok"]) or "not checked"
    return f"RESTRICTED (H-05): separation not proven ({failed}); {SAME_USER_NOTE}"


def submit(path: str, repo: str, plan_path: str, plan_sha256: str, out_dir: str) -> Dict:
    """Send the plan branch's objects to the verifier and keep the record it signed (`fix-check --verifier`)."""
    from .fixplan import load_plan, self_integrity
    plan, psha = load_plan(plan_path, plan_sha256)
    branch = plan["branch"]
    doc = doctor(path)
    owner = os.lstat(path).st_uid
    r = safegit.run(["rev-parse", "--verify", "--end-of-options", f"refs/heads/{branch}^{{commit}}"], repo, capture_output=True, text=True)
    tip = r.stdout.strip()
    if r.returncode != 0 or not RN._HEX40.fullmatch(tip):
        raise VerifierError(f"branch {branch} does not resolve to a commit in {repo}")
    with tempfile.TemporaryDirectory(prefix="alh-bundle-") as td:
        b = os.path.join(td, "x.bundle")
        r = safegit.run(["bundle", "create", b, f"refs/heads/{branch}"], repo, capture_output=True, text=True)
        if r.returncode != 0:
            raise VerifierError("git bundle failed: " + r.stderr.strip()[:200])
        data = _read_bounded(b, MAX_BUNDLE)
    nonce = secrets.token_hex(16)
    rep, peer = call(path, {"op": "verify", "plan_sha256": psha, "commit": tip, "nonce": nonce, "bundle_size": len(data)}, data,
                  timeout=CLIENT_TIMEOUT, expect_uid=owner)
    rec = rep.get("record")
    if not (isinstance(rec, dict) and rec.get("nonce") == nonce and rec.get("commit") == tip and rec.get("plan_sha256") == psha):
        raise VerifierError("the verifier's record does not answer this request")
    if rec.get("engine_sha256") != self_integrity()["package_sha256"]:
        raise VerifierError("the verifier record refers to a different engine build; re-run with the current protected engine")
    dest = os.path.join(os.path.abspath(out_dir), "fix-check")
    os.makedirs(dest, exist_ok=True)
    from ._io import nofollow_write
    rp = os.path.join(dest, CLIENT_RESULT)
    if os.path.lexists(rp):
        os.replace(rp, os.path.join(dest, f"verifier-result.{int(time.time())}.json"))
    nofollow_write(json.dumps(rec, indent=1, sort_keys=True) + "\n", rp)
    doc = _bind(doc, peer)
    return {"record": rec, "doctor": doc, "path": rp, "trust": trust_of(doc), "label": label(doc)}


def confirm(path: str, record_path: str, repo: str, plan_sha256: str) -> Dict:
    """`verify-repair --trusted`: the verifier confirms it issued this record, and the record is bound to what is about to be merged."""
    checks: List[Dict] = []

    def add(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    rec = json.loads(_read_bounded(record_path, 1 << 20).decode("utf-8"))
    if not isinstance(rec, dict):
        raise VerifierError("the record is not a JSON object")
    doc = doctor(path)
    peer = None
    try:
        rep, peer = call(path, {"op": "confirm", "record": rec}, expect_uid=os.lstat(path).st_uid)
        add("the verifier confirms it issued exactly this record", rep.get("authentic") is True)
        add("the plan is still approved in the verifier", rep.get("plan_still_approved") is True)
        from .fixplan import self_integrity
        add("the record is from the current engine build", rep.get("engine_current") is True and rec.get("engine_sha256") == self_integrity()["package_sha256"])
        add("the record was issued by the uid serving the socket now", (rec.get("verifier") or {}).get("uid") == peer, f"uid {peer}")
    except VerifierError as e:
        add("the verifier confirms it issued exactly this record", False, str(e))
    want = (plan_sha256 or "").lower()
    add("graded under the authorized plan", bool(RN._HEX64.fullmatch(want)) and rec.get("plan_sha256") == want, str(rec.get("plan_sha256"))[:16])
    add("the gates accepted the patch", rec.get("accepted") is True, f"fix-check exit {rec.get('fix_check_exit')}, verify-repair exit {rec.get('verify_repair_exit')}")
    branch, commit = str(rec.get("branch") or ""), str(rec.get("commit") or "")
    now = safegit.run(["rev-parse", "--verify", "--end-of-options", f"refs/heads/{branch}^{{commit}}"], repo, capture_output=True, text=True).stdout.strip()
    add("the branch still points at the verified commit", bool(commit) and now == commit, f"verified {commit[:12]}, now {now[:12] or 'missing'}")
    tree = safegit.run(["rev-parse", "--verify", "--end-of-options", f"{commit}^{{tree}}"], repo, capture_output=True, text=True).stdout.strip()
    add("the commit's tree equals the verified tree", bool(tree) and tree == rec.get("tree"), tree[:12])
    ok = all(c["ok"] for c in checks)
    doc = _bind(doc, peer)
    return {"ok": ok, "separated": ok and doc["separated"], "checks": checks, "doctor": doc, "trust": trust_of(doc), "label": label(doc),
            "merge": f"git merge --ff-only {commit}" if ok else None}


def render_confirm(res: Dict) -> str:
    head = ("RECORD CONFIRMED AND BOUND TO THE BRANCH" if res["ok"] else "RECORD NOT CONFIRMED") + ": " + (res["label"] if res["ok"] else
                                                                                                           "do not merge on this basis")
    out = [f"verify-repair --trusted: {head}"]
    out += [f"  [{'ok' if c['ok'] else 'FAIL'}] {c['check']}" + (f": {c['detail']}" if c['detail'] else "") for c in res["checks"]]
    out += [f"  doctor [{'ok' if c['ok'] else 'FAIL'}] {c['check']}" for c in res["doctor"]["checks"]]
    out += [f"  warning: {w}" for w in res["doctor"]["warnings"]]
    if res["merge"]:
        out.append(f"merge exactly the verified commit (not the branch name, which can move): {res['merge']}")
    return "\n".join(out) + "\n"


def render_doctor(doc: Dict) -> str:
    out = ["verifier doctor: " + ("SEPARATED: " if doc["separated"] else "NOT SEPARATED: ") + label(doc)]
    out += [f"  [{'ok' if c['ok'] else 'FAIL'}] {c['check']}" + (f": {c['detail']}" if c['detail'] else "") for c in doc["checks"]]
    out += [f"  warning: {w}" for w in doc["warnings"]]
    return "\n".join(out) + "\n"
