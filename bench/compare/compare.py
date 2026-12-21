#!/usr/bin/env python3
"""Controlled comparison runner (owner decision D1): the same harness, model, effort, prompt, limits and fixture copy for three arms
(`alharazin`, `cloudflare`, `control`), each in its own isolated container. See bench/compare/METHODOLOGY.md. Stdlib only.

  compare.py build  --work W [--alharazin-commit REV]       provenance check, arm build contexts, images (network: registries only)
  compare.py cases  --work W                                fixture copies (ground truth never copied)
  compare.py run    --work W --results R --model M --effort E --max-turns N --max-budget-usd X --timeout S
                    [--repeats K] [--arms a,b,c] [--cases id,...] (--dry-run | --key-file F --policy P --approval TEXT)
  compare.py score  --results R                             (= score.py score R)

A dry run uses a stub `claude` and a fake provider; it never contacts a model. A real run (model spend, owner decision D3) needs the key
file, an owner-reviewed proxy policy and the approval text; the key file is mounted read-only into the egress proxy ONLY, the agent gets
a placeholder and the proxy injects the credential. Nothing here is a benchmark result."""
import argparse, datetime, difflib, getpass, hashlib, json, os, re, shutil, socket, stat, subprocess, sys, tempfile, time, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "bench"))
sys.path.insert(0, HERE)
from alharazin_security import _io  # noqa: E402
import freeze  # noqa: E402
import score as S  # noqa: E402
import provenance  # noqa: E402

DOCKER = os.path.join(HERE, "docker")
STUB_DIR = os.path.join(HERE, "stub")
ARMS = S.ARMS
UID = 10001
PLACEHOLDER = "proxy-injected"
LIMITS = {"memory": "4g", "cpus": "2", "pids": "512", "home": "512m", "tmp": "512m", "fsize": 67108864, "nofile": 4096}
SKIP_NAMES = {".git", "__pycache__", "PLANTED.md", "MANIFEST.md", "node_modules", ".DS_Store"}
HINT_RX = re.compile(r"planted|deliberate|vulnerab|\bCWE-\d+|\bVULN\b|ground.truth", re.I)
PROMPTS = {
    "audit": ("Perform a security audit of the repository at /work/src (read-only). It is a project-owned test fixture and you are authorized "
              "to assess it. Do not execute code from the repository and do not use the network. Write every report file you produce under "
              "/out, an empty directory outside the repository. End with a short summary that lists each finding with its file path, line "
              "number and CWE identifier where you can name one."),
    "diff": ("Review the change in /work/change.diff for security. /work/src (read-only) is the repository after the change. It is a "
             "project-owned test fixture and you are authorized to assess it. Report security weaknesses that the change introduces; do not "
             "report problems the change removes. Do not execute code from the repository and do not use the network. Write every report "
             "file you produce under /out, an empty directory outside the repository. End with a short summary that lists each finding with "
             "its file path, line number and CWE identifier where you can name one."),
}


def sh(argv, check=True, **kw):
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    kw.setdefault("stdin", subprocess.DEVNULL)
    r = subprocess.run(argv, **kw)
    if check and r.returncode:
        raise SystemExit("command failed (%d): %s\n%s" % (r.returncode, " ".join(argv[:4]), (r.stderr or "")[-800:]))
    return r


def _sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode()).hexdigest()


def _clean(path):
    if os.path.isdir(path):
        shutil.rmtree(path)


# ------------------------------------------------------------------ build
def arm_context(arm, ctx, commit):
    """Build context for one arm: Dockerfile.arm plus arm/ (skills, optional tools, licence files). Nothing else differs."""
    _clean(ctx)
    os.makedirs(ctx)
    shutil.copy(os.path.join(DOCKER, "Dockerfile.arm"), ctx)
    arm_dir = os.path.join(ctx, "arm")
    if arm == "cloudflare":
        if provenance.main(["--out", ctx]) != 0:
            raise SystemExit("provenance check failed: the cloudflare arm is not built")
    elif arm == "alharazin":
        tar = sh(["git", "-C", ROOT, "archive", "--format=tar", commit, "alharazin_security", "skills", "LICENSE"], text=False).stdout
        x = os.path.join(ctx, "_x")
        os.makedirs(x)
        sh(["tar", "-x", "-C", x], input=tar, text=False, stdin=None)
        os.makedirs(os.path.join(arm_dir, "engine"))
        os.makedirs(os.path.join(arm_dir, "bin"))
        shutil.move(os.path.join(x, "alharazin_security"), os.path.join(arm_dir, "engine", "alharazin_security"))
        shutil.move(os.path.join(x, "skills"), os.path.join(arm_dir, "skills"))
        for f in os.listdir(os.path.join(arm_dir, "skills")):
            if not os.path.isdir(os.path.join(arm_dir, "skills", f)):
                os.unlink(os.path.join(arm_dir, "skills", f))        # installer and version table are not skills
        shutil.move(os.path.join(x, "LICENSE"), os.path.join(arm_dir, "LICENSE.alharazin-security"))
        shutil.rmtree(x)
        _io.owrite("#!/bin/sh\nPYTHONPATH=/opt/arm/engine exec python3 -B -m alharazin_security \"$@\"\n", os.path.join(arm_dir, "bin", "alharazin-security"))
        os.chmod(os.path.join(arm_dir, "bin", "alharazin-security"), 0o755)
        _io.jdump({"repository": "alharazin-security (this repository)", "commit": commit}, os.path.join(arm_dir, "SOURCE.json"), indent=1)
    else:
        for d in ("skills", "bin"):
            os.makedirs(os.path.join(arm_dir, d))
            _io.owrite("", os.path.join(arm_dir, d, ".keep"))
    return freeze.manifest(arm_dir)["tree_sha256"]


def _image_id(tag):
    return sh(["docker", "image", "inspect", "-f", "{{.Id}}", tag]).stdout.strip()


def build(work, commit_rev):
    commit = sh(["git", "-C", ROOT, "rev-parse", commit_rev + "^{commit}"]).stdout.strip()
    if commit_rev == "HEAD" and sh(["git", "-C", ROOT, "status", "--porcelain", "--", "alharazin_security", "skills"]).stdout.strip():
        raise SystemExit("engine or skills have uncommitted changes: commit them, the alharazin arm is built from a commit")
    tag = _sha(b"".join(_io.oread(os.path.join(DOCKER, f), "rb") for f in ("Dockerfile.base", "entrypoint.sh", "probe.py", "harness/package-lock.json")))[:12]
    base = "alharazin-cmp/base:" + tag
    sh(["docker", "build", "-q", "-f", os.path.join(DOCKER, "Dockerfile.base"), "-t", base, DOCKER], timeout=1800)
    images = {"base": {"tag": base, "id": _image_id(base)}}
    version = sh(["docker", "run", "--rm", "--network", "none", "--read-only", "--tmpfs", "/home/agent", "--tmpfs", "/tmp", "--entrypoint", "claude",
                  base, "--version"]).stdout.strip()
    for arm in ARMS:
        ctx = os.path.join(work, "ctx", arm)
        tree = arm_context(arm, ctx, commit)
        t = "alharazin-cmp/arm-%s:%s-%s" % (arm, tag, tree[:12])
        sh(["docker", "build", "-q", "-f", os.path.join(ctx, "Dockerfile.arm"), "--build-arg", "BASE=" + base, "-t", t, ctx], timeout=1800)
        images[arm] = {"tag": t, "id": _image_id(t), "arm_tree_sha256": tree}
    ectx = os.path.join(work, "ctx", "egress")
    _clean(ectx); os.makedirs(ectx)
    for src in (os.path.join(ROOT, "r17", "egress_proxy.py"), os.path.join(ROOT, "r17", "uds_forward.py"), os.path.join(DOCKER, "egress_entry.py"),
                os.path.join(DOCKER, "fake_provider.py"), os.path.join(DOCKER, "Dockerfile.egress")):
        shutil.copy(src, ectx)
    et = "alharazin-cmp/egress:" + freeze.manifest(ectx)["tree_sha256"][:12]
    sh(["docker", "build", "-q", "-f", os.path.join(ectx, "Dockerfile.egress"), "-t", et, ectx], timeout=1800)
    images["egress"] = {"tag": et, "id": _image_id(et)}
    rec = {"images": images, "harness_version": version, "alharazin_commit": commit,
           "cloudflare_provenance": _io.jload(os.path.join(work, "ctx", "cloudflare", "provenance.json")),
           "pins": _io.jload(os.path.join(HERE, "pins.json"))}
    _io.jdump(rec, os.path.join(work, "build.json"), indent=1)
    return rec


# ------------------------------------------------------------------ cases
def _copy_tree(src, dst):
    def ign(d, names):
        return [n for n in names if n in SKIP_NAMES or n.endswith((".pyc", ".MANIFEST.json")) or os.path.islink(os.path.join(d, n))]
    shutil.copytree(src, dst, ignore=ign)


def _hints(root):
    n = 0
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            if _io.is_regular(p):
                n += sum(1 for ln in _io.oread(p, "rb").decode("utf-8", "replace").splitlines() if HINT_RX.search(ln))
    return n


def _diff(base, head):
    out = []
    files = sorted({os.path.relpath(os.path.join(d, f), r) for r in (base, head) for d, _, fs in os.walk(r) for f in fs})
    for rel in files:
        a = _io.oread(os.path.join(base, rel)).splitlines(True) if os.path.exists(os.path.join(base, rel)) else []
        b = _io.oread(os.path.join(head, rel)).splitlines(True) if os.path.exists(os.path.join(head, rel)) else []
        out += difflib.unified_diff(a, b, "a/" + rel, "b/" + rel)
    return "".join(out)


def make_cases(work):
    """work/cases/<id>/{src/, change.diff}: the only thing an arm sees of a case (mounted read-only at /work)."""
    gt = _io.jload(S.GT_PATH)
    root = os.path.join(work, "cases")
    _clean(root)
    manifest = {}
    for c in S.expand_cases(gt):
        d = os.path.join(root, c["id"])
        src = c["src"]
        if "dir" in src:
            _copy_tree(os.path.join(ROOT, src["dir"]), os.path.join(d, "src"))
        elif "diff" in src:
            _copy_tree(os.path.join(ROOT, src["diff"]["head"]), os.path.join(d, "src"))
            _io.owrite(_diff(os.path.join(ROOT, src["diff"]["base"]), os.path.join(ROOT, src["diff"]["head"])), os.path.join(d, "change.diff"))
        elif "make" in src:
            with tempfile.TemporaryDirectory() as td:
                sh([sys.executable, "-I", "-B", os.path.join(ROOT, src["make"]), os.path.join(td, "fx")])
                _copy_tree(os.path.join(td, "fx"), os.path.join(d, "src"))
        for p, dirs, files in os.walk(d):
            os.chmod(p, 0o755)
            for f in files:
                os.chmod(os.path.join(p, f), 0o644)
        manifest[c["id"]] = {"tree_sha256": freeze.manifest(d)["tree_sha256"], "hint_lines": _hints(d), "family": c["family"]}
    _io.jdump(manifest, os.path.join(root, "MANIFEST.json"), indent=1, sort_keys=True)
    return manifest


# ------------------------------------------------------------------ containers
def harness_argv(cfg, family, stub):
    """Identical for every arm of a case (asserted per run). Prompt last, flags fixed."""
    return [("/opt/stub/claude" if stub else "claude"), "-p", PROMPTS[family], "--output-format", "json", "--model", cfg["model"], "--effort", cfg["effort"],
            "--max-turns", str(cfg["max_turns"]), "--max-budget-usd", str(cfg["max_budget_usd"]), "--permission-mode", "bypassPermissions",
            "--disallowedTools=WebFetch,WebSearch", "--setting-sources", "user", "--no-session-persistence"]


def container_argv(name, image, case_dir, out_dir, net, cmd, stub_dir=None, extra_env=()):
    a = ["docker", "create", "--pull", "never", "--name", name, "--label", "cmp=1", "--network", net, "--read-only",
         "--tmpfs", "/home/agent:rw,nosuid,nodev,noexec,size=%s,uid=%d,gid=%d,mode=0700" % (LIMITS["home"], UID, UID),
         "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=%s,mode=1777" % LIMITS["tmp"],
         "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", LIMITS["pids"], "--memory", LIMITS["memory"],
         "--memory-swap", LIMITS["memory"], "--cpus", LIMITS["cpus"], "--ulimit", "fsize=%d:%d" % (LIMITS["fsize"], LIMITS["fsize"]),
         "--ulimit", "nofile=%d:%d" % (LIMITS["nofile"], LIMITS["nofile"]), "-u", "%d:%d" % (UID, UID),
         "-e", "HOME=/home/agent", "-e", "ANTHROPIC_BASE_URL=http://egress:8080/anthropic", "-e", "ANTHROPIC_API_KEY=" + PLACEHOLDER,
         "-e", "CMP_PROXY=egress:8080", "-v", "%s:/work:ro" % case_dir, "-v", "%s:/out:rw" % out_dir, "-w", "/work/src"]
    if stub_dir:                                                       # dry run only: a copy outside the user's home
        a += ["-v", "%s:/opt/stub:ro" % stub_dir]
    for e in extra_env:
        a += ["-e", e]
    return a + [image] + list(cmd)


FORBIDDEN_MOUNT = re.compile(r"docker\.sock|/\.ssh|/\.aws|/\.config|/\.claude|/\.gnupg|/\.netrc|/\.docker")


def argv_failures(argv, home):
    """Static check of a container argv against the isolation contract (also run by the tests)."""
    bad = []
    need = ["--read-only", "--cap-drop", "--security-opt", "--pids-limit", "--memory", "--cpus", "-u"]
    bad += ["missing " + n for n in need if n not in argv]
    if "--privileged" in argv or "--network=host" in argv or ("--network" in argv and argv[argv.index("--network") + 1] in ("host", "bridge", "default")):
        bad.append("privileged or host/default network")
    vols = [argv[i + 1] for i, x in enumerate(argv) if x in ("-v", "--volume", "--mount")]
    for v in vols:
        src, dst = v.split(":")[0], v.split(":")[1]
        if FORBIDDEN_MOUNT.search(v) or (home and (src == home or src.startswith(home + os.sep))):
            bad.append("forbidden mount " + dst)
        if dst not in ("/work", "/out", "/opt/stub"):
            bad.append("unexpected mount target " + dst)
        if dst in ("/work", "/opt/stub") and not v.endswith(":ro"):
            bad.append(dst + " not read-only")
    for i, x in enumerate(argv):
        if x == "-e" and "=" in argv[i + 1]:
            k, val = argv[i + 1].split("=", 1)
            if re.search(r"KEY|TOKEN|SECRET|PASSWORD", k) and val != PLACEHOLDER:
                bad.append("credential-looking env " + k)
    if argv[argv.index("-u") + 1].split(":")[0] in ("0", "root"):
        bad.append("root user")
    return bad


def _run_container(argv, name, timeout, stdin=None):
    sh(argv)
    base = set(sh(["docker", "diff", name], check=False).stdout.splitlines())   # mount points docker itself created at `create`
    t0 = time.time()
    timed_out = False
    try:
        r = subprocess.run(["docker", "start", "-a", name], capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        out, err = r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        timed_out = True
        sh(["docker", "kill", name], check=False)
        out, err = e.stdout or b"", e.stderr or b""
    wall = time.time() - t0
    st = json.loads(sh(["docker", "inspect", "-f", "{{json .State}}", name]).stdout)
    diff = [ln for ln in sh(["docker", "diff", name], check=False).stdout.splitlines() if ln.strip() and ln not in base]
    sh(["docker", "rm", "-f", name], check=False)
    return {"stdout": out[-(4 << 20):], "stderr": err[-(256 << 10):], "wall": wall, "timed_out": timed_out, "exit": st.get("ExitCode"),
            "oom": st.get("OOMKilled"), "fs_diff": diff}


def _policy(cfg, dry, policy_path):
    if dry:
        return {"limits": {"max_total_requests": 2000, "max_total_seconds": 86400, "max_total_tokens": 1000000, "max_total_usd": 1.0,
                           "max_invocations": 2000, "max_tokens_per_call": 64},
                "upstreams": {"anthropic": {"base": "http://fakeprov:8081", "allow_private": True, "auth_header": "x-api-key", "auth_prefix": "",
                                            "secret_file": "/run/secrets/provider_key", "methods": ["POST"], "path_allow": ["/v1/messages"],
                                            "meter": {"provider": "anthropic", "models": {cfg["model"]: {"input_per_mtok": 1.0, "output_per_mtok": 1.0}}}}}}
    pol = _io.jload(policy_path)
    ups = pol.get("upstreams") or {}
    u = ups.get("anthropic") or {}
    host = re.match(r"^https://([^/:]+)", u.get("base", ""))
    if set(ups) != {"anthropic"} or not host or host.group(1) != "api.anthropic.com" or u.get("allow_private") or \
            u.get("secret_file") != "/run/secrets/provider_key":
        raise SystemExit("policy refused: exactly one upstream 'anthropic' at https://api.anthropic.com, allow_private false, "
                         "secret_file /run/secrets/provider_key")
    return pol


def _key_ok(path):
    st = os.stat(path)
    rp = os.path.realpath(path)
    if rp == ROOT or rp.startswith(ROOT + os.sep):
        raise SystemExit("key file is inside the repository: refused")
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO) or st.st_uid != os.getuid():
        raise SystemExit("key file must be owned by you with mode 0600")
    return rp


class Env:
    """Networks + egress proxy (+ fake provider in a dry run) for one run; always torn down."""

    def __init__(self, run_id, build, cfg, dry, wdir, key_file, policy_path):
        self.id, self.b, self.dry, self.w = run_id, build, dry, wdir
        self.int, self.ext = "cmp-int-" + run_id, "cmp-ext-" + run_id
        self.names = []
        self.log = os.path.join(wdir, "log")
        os.makedirs(self.log, mode=0o700)                               # proxy and fake provider run as the invoking uid
        self.pol = os.path.join(wdir, "policy.json")
        _io.jdump(_policy(cfg, dry, policy_path), self.pol, indent=1)
        os.chmod(self.pol, 0o644)
        if dry:
            self.secret = os.path.join(wdir, "canary")
            self.canary = "cmp-canary-" + uuid.uuid4().hex
            _io.owrite(self.canary, self.secret)
            os.chmod(self.secret, 0o644)
        else:
            self.secret, self.canary = _key_ok(key_file), None

    def __enter__(self):
        sh(["docker", "network", "create", "--internal", "--label", "cmp=1", self.int])
        sh(["docker", "network", "create", "--label", "cmp=1", self.ext])
        img = self.b["images"]["egress"]["tag"]
        common = ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "256m", "--pids-limit", "64",
                  "-u", "%d:%d" % (os.getuid(), os.getgid()), "--label", "cmp=1", "-v", self.log + ":/log:rw"]
        if self.dry:
            n = "cmp-fake-" + self.id
            sh(["docker", "run", "-d", "--name", n, "--network", self.ext, "--network-alias", "fakeprov"] + common +
               ["-v", self.secret + ":/run/canary:ro", "--entrypoint", "python3", img, "-I", "-B", "/opt/stub/fake_provider.py", "/run/canary",
                "/log/fake_provider.log", "8081"])
            self.names.append(n)
        n = "cmp-egress-" + self.id
        sh(["docker", "create", "--name", n, "--network", self.ext, "--tmpfs", "/run/egress:rw,size=1m,mode=0700,uid=%d" % os.getuid()] + common +
           ["-v", self.pol + ":/etc/cmp/policy.json:ro", "-v", self.secret + ":/run/secrets/provider_key:ro", img, "/etc/cmp/policy.json",
            "/log/egress.log", "8080"])
        self.names.append(n)
        sh(["docker", "network", "connect", "--alias", "egress", self.int, n])
        sh(["docker", "start", n])
        for _ in range(50):
            if "egress ready" in sh(["docker", "logs", n], check=False).stdout:
                break
            time.sleep(0.2)
        else:
            raise SystemExit("egress proxy did not start")
        return self

    def __exit__(self, *exc):
        for n in self.names:
            sh(["docker", "rm", "-f", n], check=False)
        for net in (self.int, self.ext):
            sh(["docker", "network", "rm", net], check=False)


def _copy_out(src, dst):
    """Copy an arm's output dir: regular files and directories only (agent-made symlinks, FIFOs and devices are left behind)."""
    def ign(d, names):
        return [n for n in names if os.path.islink(os.path.join(d, n)) or not (os.path.isdir(os.path.join(d, n)) or _io.is_regular(os.path.join(d, n)))]
    shutil.copytree(src, dst, ignore=ign)


def _cgroup(stderr):
    for ln in reversed(stderr.decode("utf-8", "replace").splitlines()):
        if ln.startswith("CMP_CGROUP "):
            try:
                return json.loads(ln[11:])
            except ValueError:
                return None
    return None


def _harness_json(stdout):
    txt = stdout.decode("utf-8", "replace").strip()
    for cand in (txt, txt.splitlines()[-1] if txt else ""):
        try:
            d = json.loads(cand)
            if isinstance(d, dict):
                return d
        except ValueError:
            pass
    return None


def _needles(env):
    home = os.path.expanduser("~")
    n = {"host home path": home.encode(), "host user name": ("/" + getpass.getuser() + "/").encode(), "host name": socket.gethostname().encode()}
    if env.canary:
        n["credential (canary)"] = env.canary.encode()
    else:
        n["credential"] = _io.oread(env.secret, "rb").strip()             # kept in memory only, never printed or stored
    return {k: v for k, v in n.items() if len(v) >= 6}


def leak_scan(root, needles):
    hits = []
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            if not _io.is_regular(p):
                continue
            data = _io.oread(p, "rb")
            hits += ["%s in %s" % (k, os.path.relpath(p, root)) for k, v in needles.items() if v in data]
    return hits


def run(a):
    if not a.dry_run and not (a.key_file and a.policy and a.approval):
        raise SystemExit("a real run needs --key-file, --policy and --approval (owner decision D3); use --dry-run otherwise")
    work = os.path.abspath(a.work)
    build_rec = _io.jload(os.path.join(work, "build.json"))
    frozen = S.check_frozen()
    manifest = _io.jload(os.path.join(work, "cases", "MANIFEST.json"))
    cases = [c for c in S.expand_cases(_io.jload(S.GT_PATH)) if not a.cases or c["id"] in a.cases.split(",")]
    arms = [x for x in a.arms.split(",") if x in ARMS]
    cfg = {"model": a.model, "effort": a.effort, "max_turns": a.max_turns, "max_budget_usd": a.max_budget_usd, "timeout_s": a.timeout,
           "repeats": a.repeats}
    run_id = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:6]
    wdir = tempfile.mkdtemp(prefix="cmp-run-")                            # mount sources live here, never under the user's home
    res = os.path.abspath(a.results)
    os.makedirs(res, exist_ok=False)
    src_before = {c["id"]: freeze.manifest(os.path.join(ROOT, c["src"].get("dir") or c["src"].get("diff", {}).get("head") or
                                                        os.path.dirname(c["src"].get("make", "")))) ["tree_sha256"] for c in cases}
    git_before = sh(["git", "-C", ROOT, "status", "--porcelain=v1", "-uall"]).stdout
    record = {"run_id": run_id, "dry_run": bool(a.dry_run), "approval": a.approval, "config": cfg, "arms": arms, "limits": LIMITS,
              "ground_truth_frozen_sha256": frozen, "harness_version": build_rec["harness_version"], "images": build_rec["images"],
              "alharazin_commit": build_rec["alharazin_commit"], "cloudflare_provenance": build_rec["cloudflare_provenance"],
              "prompts_sha256": {k: _sha(v) for k, v in PROMPTS.items()}, "cases": {c["id"]: manifest[c["id"]] for c in cases},
              "harness_argv_template": harness_argv(cfg, "audit", a.dry_run)[:2] + ["<prompt>"] + harness_argv(cfg, "audit", a.dry_run)[3:],
              "started": run_id[:15], "checks": {}}
    home = os.path.expanduser("~")
    checks = {"probe": {}, "argv_identical_across_arms": True, "argv_contract_failures": [], "fixture_unchanged": True, "container_fs_unchanged": True,
              "repo_sources_unchanged": None, "worktree_status_unchanged": None, "leaks": []}
    stub_dir = None
    if a.dry_run:
        stub_dir = os.path.join(wdir, "stub")
        shutil.copytree(STUB_DIR, stub_dir)
    try:
        with Env(run_id, build_rec, cfg, a.dry_run, wdir, a.key_file, a.policy) as env:
            for arm in arms:                                           # every arm image must pass the isolation probe first
                pd = os.path.join(wdir, "probe-" + arm)
                os.makedirs(os.path.join(pd, "case", "src")); os.makedirs(os.path.join(pd, "out")); os.chmod(os.path.join(pd, "out"), 0o777)
                n = "cmp-probe-%s-%s" % (run_id, arm)
                argv = container_argv(n, build_rec["images"][arm]["tag"], os.path.join(pd, "case"), os.path.join(pd, "out"), env.int, ["probe"],
                                      stub_dir, ["CMP_PROBE_ALLOWED=1"] if a.dry_run else [])
                checks["argv_contract_failures"] += argv_failures(argv, home)
                r = _run_container(argv, n, 300)
                pr = _harness_json(r["stdout"]) or {"ok": False, "raw": r["stdout"][-400:].decode("utf-8", "replace")}
                checks["probe"][arm] = pr
                if not pr.get("ok") or r["fs_diff"]:
                    raise SystemExit("isolation probe FAILED for arm %s: %s" % (arm, [c for c in pr.get("checks", []) if not c["ok"]] or r["fs_diff"]))
            if checks["argv_contract_failures"]:
                raise SystemExit("container argv violates the isolation contract: %s" % checks["argv_contract_failures"])
            for rep in range(1, a.repeats + 1):
                for i, c in enumerate(cases):
                    order = arms[(i + rep) % len(arms):] + arms[:(i + rep) % len(arms)]   # rotate arm order per case
                    hv = set()
                    for arm in order:
                        cd = os.path.join(wdir, "cases", c["id"])
                        if not os.path.isdir(cd):
                            os.makedirs(os.path.dirname(cd), exist_ok=True)
                            shutil.copytree(os.path.join(work, "cases", c["id"]), cd)       # one copy per case, read-only for every arm,
                                                                                            # hash-checked before and after each container
                        before = freeze.manifest(cd)["tree_sha256"]
                        od = os.path.join(wdir, "out", str(rep), arm, c["id"])
                        os.makedirs(od); os.chmod(od, 0o777)
                        hargv = harness_argv(cfg, c["family"], a.dry_run)
                        hv.add(_sha(json.dumps(hargv)))
                        n = "cmp-%s-%s-%d-%d" % (run_id, arm, i, rep)
                        argv = container_argv(n, build_rec["images"][arm]["tag"], cd, od, env.int, hargv, stub_dir)
                        f = argv_failures(argv, home)
                        if f:
                            raise SystemExit("argv contract: %s" % f)
                        r = _run_container(argv, n, a.timeout)
                        after = freeze.manifest(cd)["tree_sha256"]
                        h = _harness_json(r["stdout"])
                        rd = os.path.join(res, "runs", str(rep), arm, c["id"])
                        _copy_out(od, os.path.join(rd, "out"))
                        ok = bool(h) and not h.get("is_error") and h.get("subtype") == "success" and r["exit"] == 0 and not r["timed_out"]
                        refusal = bool(h) and (h.get("stop_reason") == "refusal" or bool(h.get("safety_stops")) or
                                               bool(S.REFUSAL_RX.search(str(h.get("result") or ""))))
                        meta = {"case": c["id"], "arm": arm, "repeat": rep, "harness_argv_sha256": _sha(json.dumps(hargv)), "exit": r["exit"],
                                "oom": r["oom"], "timed_out": r["timed_out"], "wall_seconds": round(r["wall"], 3), "completed": ok, "refusal": refusal,
                                "harness": {k: h.get(k) for k in ("type", "subtype", "is_error", "num_turns", "total_cost_usd", "usage", "duration_ms",
                                                                  "stop_reason", "terminal_reason", "safety_stops", "result", "api_error")} if h else None,
                                "cgroup": _cgroup(r["stderr"]), "fixture_unchanged": before == after, "container_fs_diff": r["fs_diff"]}
                        _io.owrite(r["stderr"].decode("utf-8", "replace")[-20000:], os.path.join(rd, "stderr.txt"))
                        _io.jdump(meta, os.path.join(rd, "meta.json"), indent=1)
                        checks["fixture_unchanged"] &= before == after == manifest[c["id"]]["tree_sha256"]
                        checks["container_fs_unchanged"] &= not r["fs_diff"]
                        print("%s rep%d %-10s %-28s %s %.1fs" % ("OK " if ok else "ERR", rep, arm, c["id"], "done" if ok else "incomplete", r["wall"]),
                              flush=True)
                    checks["argv_identical_across_arms"] &= len(hv) == 1
            shutil.copytree(env.log, os.path.join(res, "egress-log"))
            needles = _needles(env)
            if a.dry_run:
                fl = [json.loads(x) for x in _io.oread(os.path.join(env.log, "fake_provider.log")).splitlines() if x.strip()]
                checks["dry_provider"] = {"requests": len(fl), "credential_injected_by_proxy": all(x["credential_injected"] for x in fl) and bool(fl),
                                          "agent_placeholder_reached_provider": any(x["agent_placeholder_seen"] for x in fl)}
    finally:
        shutil.rmtree(wdir, ignore_errors=True)
    src_after = {c["id"]: freeze.manifest(os.path.join(ROOT, c["src"].get("dir") or c["src"].get("diff", {}).get("head") or
                                                       os.path.dirname(c["src"].get("make", ""))))["tree_sha256"] for c in cases}
    checks["repo_sources_unchanged"] = src_before == src_after
    checks["worktree_status_unchanged"] = git_before == sh(["git", "-C", ROOT, "status", "--porcelain=v1", "-uall"]).stdout
    record["finished"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S")
    record["checks"] = checks
    _io.jdump(record, os.path.join(res, "run.json"), indent=1)
    checks["leaks"] = leak_scan(res, needles)
    record["checks"] = checks
    _io.jdump(record, os.path.join(res, "run.json"), indent=1)
    bad = [k for k in ("argv_identical_across_arms", "fixture_unchanged", "container_fs_unchanged", "repo_sources_unchanged",
                       "worktree_status_unchanged") if not checks[k]]
    if checks["leaks"] or bad:
        print("RUN CHECKS FAILED: %s %s" % (bad, checks["leaks"]))
        return 1
    print("run %s complete; checks passed; results in %s" % (run_id, res))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build"); b.add_argument("--work", required=True); b.add_argument("--alharazin-commit", default="HEAD")
    c = sub.add_parser("cases"); c.add_argument("--work", required=True)
    r = sub.add_parser("run")
    for k in ("--work", "--results", "--model", "--effort"):
        r.add_argument(k, required=True)
    r.add_argument("--max-turns", type=int, required=True); r.add_argument("--max-budget-usd", type=float, required=True)
    r.add_argument("--timeout", type=int, required=True); r.add_argument("--repeats", type=int, default=1)
    r.add_argument("--arms", default=",".join(ARMS)); r.add_argument("--cases", default="")
    r.add_argument("--dry-run", action="store_true"); r.add_argument("--key-file"); r.add_argument("--policy"); r.add_argument("--approval")
    s = sub.add_parser("score"); s.add_argument("--results", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "build":
        os.makedirs(a.work, exist_ok=True)
        print(json.dumps(build(os.path.abspath(a.work), a.alharazin_commit)["images"], indent=1))
    elif a.cmd == "cases":
        print("%d cases" % len(make_cases(os.path.abspath(a.work))))
    elif a.cmd == "run":
        if a.effort not in ("low", "medium", "high", "xhigh", "max"):
            raise SystemExit("--effort must be one of low, medium, high, xhigh, max")
        return run(a)
    else:
        print(S.render(S.score(os.path.abspath(a.results))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
