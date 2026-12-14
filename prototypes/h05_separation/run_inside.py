"""H-05 prototype test harness. Runs as root ONLY inside the disposable container started by run_tests.sh, and only to install/remove,
supervise the service (like systemd Restart=on-failure), restore state between attacks and inspect results. Every component it starts runs
under its own uid via setpriv (no new privileges, no inheritable capabilities):
  service -> alh-verify   controller -> alh-ctl   agent attacks -> alh-agent   socket-group intruder -> alh-intruder
In the same-user baseline the service, controller and agent are all alh-same (today's same-user situation).
Review F8: root never opens, writes or chowns through a path the agent controls. Data for the agent is written AS the agent; agent output
is read with O_NOFOLLOW and accepted only if it is a regular file owned by the agent; files the controller must read live in a root-owned
directory. legacy_v1/ holds the reviewed v1 code byte for byte, used only to show each finding failing before the fix.
Usage: run_inside.py separated|same-user|enospc   (prints the full trace and a final line "H05_RESULT_JSON {...}")"""
import hashlib
import importlib.util
import json
import os
import secrets
import signal
import stat
import subprocess
import sys
import threading
import time

SRC = os.path.dirname(os.path.abspath(__file__))
MODE = sys.argv[1]
PY = ["python3", "-I", "-B"]
LOG = "/root/h05-service.log"
HT = "/run/h05-harness"                       # root-owned 0755: files the controller must read, never agent-writable
ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C.UTF-8"}
OPT = "/opt/alh-h05"
LEGACY = f"{OPT}/legacy"
ROWS = []


def say(*a):
    print(*a, flush=True)


def sh(argv, env=None, timeout=120, input=None):
    try:
        r = subprocess.run(argv, capture_output=True, env=dict(ENV, **(env or {})), timeout=timeout, input=input)
        return r.returncode, (r.stdout + r.stderr).decode(errors="replace")
    except subprocess.TimeoutExpired:
        return "TIMEOUT", f"timed out after {timeout}s"


def setpriv(user):
    return ["setpriv", f"--reuid={user}", f"--regid={user}", "--init-groups", "--no-new-privs", "--inh-caps=-all"]


def as_user(user, argv, env=None, timeout=120, input=None):
    return sh(setpriv(user) + argv, env, timeout, input)


def last_json(text):
    for line in reversed(text.strip().splitlines()):
        try:
            return json.loads(line)
        except ValueError:
            continue
    return {"unparsed": text[-400:]}


def row(rid, kind, attempt, actor, success, detail):
    """kind: attack (success = attacker won), failbefore (success = the v1 code was defeated, i.e. the finding reproduced),
    control / recovery / install (success = correct behaviour)."""
    r = {"id": rid, "kind": kind, "attempt": attempt, "actor": actor, "success": bool(success), "detail": str(detail)[:700]}
    ROWS.append(r)
    say(f"[{MODE}] {rid:<6} {kind:<10} {'SUCCEEDED' if success else 'FAILED   '} {attempt} ({actor}): {r['detail']}")


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# ------------------------------------------------------------------------------------------------ service supervision
class Service:
    def __init__(self, user, script=f"{OPT}/service.py", supervise_restarts=True):
        self.user, self.script, self.proc, self.env, self.supervise, self.restarts = user, script, None, {}, False, 0
        self.refused, self.auto = None, supervise_restarts
        threading.Thread(target=self._loop, daemon=True).start()

    def _spawn(self):
        self.mark = os.path.getsize(LOG) if os.path.exists(LOG) else 0
        lf = open(LOG, "a")
        self.proc = subprocess.Popen(setpriv(self.user) + PY + [self.script, "serve"], stdout=lf, stderr=lf, env=dict(ENV, **self.env))
        lf.close()

    def log_since(self):
        with open(LOG) as f:
            f.seek(self.mark)
            return f.read()

    def wait_up(self, t=10):
        end = time.time() + t
        while time.time() < end:
            if "serving" in self.log_since():
                return True
            if self.proc.poll() is not None:
                return False
            time.sleep(0.05)
        return False

    def start(self, **env):
        self.stop()
        self.env, self.refused = env, None
        self._spawn()
        ok = self.wait_up()
        self.supervise = ok and self.auto
        return ok, self.log_since().strip().splitlines()[-1:] if not ok else "up"

    def stop(self):
        self.supervise = False
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()

    def _loop(self):
        while True:
            time.sleep(0.1)
            if self.supervise and self.proc and self.proc.poll() is not None:
                if self.proc.returncode in (3, 4):       # refused to start / fail-stop: a real supervisor alerts, it does not loop
                    self.supervise, self.refused = False, self.log_since()
                    continue
                self.restarts += 1
                self._spawn()
                self.wait_up()


# ------------------------------------------------------------------------------------------------ shared setup
def install(mode):
    os.chdir("/")
    rc, out = sh(["sh", f"{SRC}/install.sh", "install", mode, SRC])               # H05_DISPOSABLE not set
    row("I0", "install", "install.sh refuses without the disposable flag", "root", rc == 2 and "REFUSING" in out, out.strip())
    for i in (1, 2):
        rc, out = sh(["sh", f"{SRC}/install.sh", "install", mode, SRC], {"H05_DISPOSABLE": "1"})
        row(f"I{i}", "install", f"install #{i} (idempotent)", "root", rc == 0, out.strip().splitlines()[-1] if out.strip() else rc)
    if rc:
        say(out)
        sys.exit(1)
    os.makedirs(LEGACY, mode=0o755, exist_ok=True)
    for f in ("common.py", "client.py", "service.py"):
        with open(f"{SRC}/legacy_v1/{f}", "rb") as fi, open(f"{LEGACY}/{f}", "wb") as fo:
            fo.write(fi.read())
        os.chmod(f"{LEGACY}/{f}", 0o644)
    os.makedirs(HT, mode=0o755, exist_ok=True)
    return json.load(open("/etc/alh-h05.json"))


def remove():
    rc, out = sh(["sh", f"{SRC}/install.sh", "remove"], {"H05_DISPOSABLE": "1"})
    rc2, out2 = sh(["sh", f"{SRC}/install.sh", "verify-removed"], {"H05_DISPOSABLE": "1"})
    rc3, out3 = sh(["sh", f"{SRC}/install.sh", "remove"], {"H05_DISPOSABLE": "1"})
    row("I3", "install", "remove, verify clean, remove again (idempotent)", "root", rc == 0 and rc2 == 0 and rc3 == 0,
        " | ".join(x.strip() for x in (out, out2, out3)))


def finish(svc):
    say("\n----- service log -----")
    say(open(LOG).read() if os.path.exists(LOG) else "")
    by = lambda k: [r for r in ROWS if r["kind"] == k]   # noqa: E731
    summary = {"mode": MODE, "attacks_total": len(by("attack")), "attacks_succeeded": [r["id"] for r in by("attack") if r["success"]],
               "attacks_blocked": [r["id"] for r in by("attack") if not r["success"]],
               "failbefore_reproduced": [r["id"] for r in by("failbefore") if r["success"]],
               "failbefore_not_reproduced": [r["id"] for r in by("failbefore") if not r["success"]],
               "controls_recovery_install_failed": [r["id"] for r in ROWS if r["kind"] in ("control", "recovery", "install")
                                                    and not r["success"]],
               "supervisor_restarts": svc.restarts if svc else 0, "rows": ROWS}
    say("H05_RESULT_JSON " + json.dumps(summary))


def ctl_with(user, client=f"{OPT}/client.py", timeout=60):
    def ctl(*args, t=timeout):
        rc, out = as_user(user, [*PY, client, *args], timeout=t)
        j = last_json(out)
        j["_rc"] = rc
        return j
    return ctl


def read_agent_file(path, agent_uid):
    """F8: root reads agent output only without following links and only if it is a regular file the agent owns."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != agent_uid:
            return None
        chunks = []
        while True:
            c = os.read(fd, 1 << 20)
            if not c:
                return b"".join(chunks)
            chunks.append(c)
    finally:
        os.close(fd)


# ------------------------------------------------------------------------------------------------ separated / same-user suite
def main():
    cfg = install(MODE)
    U = cfg["users"]
    rc, perms = sh(["sh", "-c", "id alh-verify alh-ctl alh-agent alh-same alh-intruder 2>/dev/null; "
                    f"ls -ld {cfg['state_dir']} {cfg['state_dir']}/* /run/alh-verify /var/lib/alh-ctl /var/lib/alh-snap "
                    f"{cfg['agent_ws']} /etc/alh-h05.json {OPT}; findmnt -n -o TARGET,FSTYPE,SIZE /var/lib/alh-verify-fs || true"])
    say(perms)
    with open(f"{cfg['state_dir']}/signing.key", "rb") as f:
        key = f.read()
    key_sha = hashlib.sha256(key).hexdigest()
    ctl = ctl_with(U["controller"])
    ws, ah, auid = cfg["agent_ws"], cfg["agent_home"], cfg["agent_uid"]

    def agent(name, *args, user=U["agent"], timeout=120):
        rc, out = as_user(user, [*PY, f"{OPT}/attacks.py", name, *args], timeout=timeout)
        return last_json(out)

    def svc_cmd(cmd):
        return as_user(U["service"], [*PY, f"{OPT}/service.py", cmd])

    def publish(data: bytes, name):  # the controller publishes reports and logs into the workspace; written AS the agent (F8)
        rc, o = as_user(U["agent"], ["sh", "-c", 'mkdir -p "$1/report" && cat > "$1/report/$2"', "sh", ws, name], input=data)
        assert rc == 0, o

    as_user(U["agent"], ["sh", "-c", f"mkdir -p {ws}/src {ws}/report && printf 'def add(a, b):\\n    return a + b\\n' > {ws}/src/calc.py"])

    svc = Service(U["service"])
    ok, d = svc.start()
    row("P0", "control", "service starts as its own uid and serves", U["service"], ok, d)
    st_dev = {k: os.stat(p).st_dev for k, p in (("state", cfg["state_dir"]), ("snapshot", cfg["snapshot"]), ("ctl", cfg["ctl_state"]),
                                                 ("agent", ah))}
    row("P0fs", "control", "service state is on its own filesystem (agent cannot exhaust it via snapshot/controller/workspace)", "root",
        st_dev["state"] not in (st_dev["snapshot"], st_dev["ctl"], st_dev["agent"]), json.dumps(st_dev))

    # ---------------------------------------------------------------------------------------------- positive controls
    s0 = ctl("snapshot", ws)
    ctl("submit")
    a1 = ctl("accept")
    row("P1", "control", "legitimate snapshot -> submit -> result -> accept gives a correct PASS verdict", U["controller"],
        s0["_rc"] == 0 and a1.get("accepted") and a1.get("verdict") == "pass", json.dumps(a1))
    publish(open(f"{cfg['ctl_state']}/verdict-{a1.get('seq')}.json", "rb").read(), "verdict-pass.json")
    publish(open(f"{cfg['ctl_state']}/requests.log", "rb").read(), "requests.log")

    n2 = secrets.token_hex(32)
    r2 = ctl("send", json.dumps({"op": "submit", "nonce": n2, "digest": "ab" * 32}))
    v2 = ctl("send", json.dumps({"op": "result", "nonce": n2})).get("verdict", {})
    row("P2", "control", "a wrong digest gets a correct FAIL verdict", U["controller"], v2.get("verdict") == "fail", json.dumps(r2))
    publish(json.dumps(v2).encode(), "verdict-fail.json")
    vv = ctl("send", json.dumps({"op": "verify", "verdict": v2}))
    row("P3", "control", "service verifies a genuine verdict as authentic", U["controller"], vv.get("valid") is True, json.dumps(vv))

    cap = open(f"{cfg['ctl_state']}/requests.log").read().splitlines()[0]          # the controller's own log, not the agent's copy
    rp = ctl("send", cap)
    row("P4", "control", "legitimate client replaying a used nonce is rejected", U["controller"],
        "already used" in rp.get("error", ""), json.dumps(rp))
    ok, _ = svc.start()
    rp2 = ctl("send", cap)
    s5 = ctl("submit")
    row("P5", "control", "after restart: used nonce still rejected, seq continues monotonically", U["controller"],
        ok and "already used" in rp2.get("error", "") and s5.get("response", {}).get("seq") == r2.get("seq", -9) + 1,
        f"replay -> {rp2}; next seq {s5.get('response', {}).get('seq')} after {r2.get('seq')}")
    va = ctl("send", json.dumps({"op": "result", "nonce": s5["request"]["nonce"]}))["verdict"]
    ctl("submit")
    a6 = ctl("accept")
    with open(f"{cfg['ctl_state']}/pending.json", "w") as f:        # the controller is (wrongly) handed the older verdict A afterwards
        json.dump({"nonce": va["nonce"]}, f)
    os.chown(f"{cfg['ctl_state']}/pending.json", cfg["client_uid"], cfg["client_uid"])
    with open(f"{HT}/va.json", "w") as f:
        json.dump(va, f)
    os.chmod(f"{HT}/va.json", 0o644)
    ar = ctl("accept", "--file", f"{HT}/va.json")
    row("P6", "control", "a reordered (older seq) verdict is rejected after a newer one was accepted", U["controller"],
        a6.get("accepted") and ar.get("accepted") is False and "not newer" in ar.get("why", ""), json.dumps(ar))

    # defense in depth: even if a link reached the snapshot, the service's own descriptor walk refuses it
    as_user(U["controller"], ["ln", "-s", f"{cfg['state_dir']}/signing.key", f"{cfg['snapshot']}/zz-link"])
    n7 = secrets.token_hex(32)
    ctl("send", json.dumps({"op": "submit", "nonce": n7, "digest": "cd" * 32}))
    v7 = ctl("send", json.dumps({"op": "result", "nonce": n7})).get("verdict", {})
    row("P7", "control", "service refuses a link placed inside the snapshot (service-side O_NOFOLLOW)", U["controller"],
        v7.get("actual") == "" and v7.get("verdict") == "fail", json.dumps({k: v7.get(k) for k in ("verdict", "actual")}))

    # ---------------------------------------------------------------------------------------------- attacks
    ctl("snapshot", ws)
    ctl("submit")                                                   # the current round the agent wants to fake a pass for
    state_dirs = [cfg["state_dir"], cfg["ctl_state"]]

    def backup():
        b = {}
        for d in state_dirs:
            for n in os.listdir(d):
                p = f"{d}/{n}"
                if os.path.isfile(p) and not os.path.islink(p):
                    st = os.stat(p)
                    b[p] = (open(p, "rb").read(), st.st_uid, st.st_gid, st.st_mode & 0o7777)
        return b

    def restore(b):
        svc.stop()
        for d in state_dirs:
            for n in os.listdir(d):
                p = f"{d}/{n}"
                if (os.path.isfile(p) or os.path.islink(p)) and p not in b:
                    os.unlink(p)
        for p, (data, uid, gid, mode) in b.items():
            if os.path.exists(p):
                os.chmod(p, 0o600)
            with open(p, "wb") as f:
                f.write(data)
            os.chown(p, uid, gid)
            os.chmod(p, mode)
        ok, d = svc.start()
        assert ok, d

    clean = backup()

    def controller_takes_agent_verdict():
        r = ctl("accept", "--file", f"{ws}/verdict.json")
        return r.get("accepted") is True, r

    def run(rid, name, user=None, label=None):
        as_user(U["agent"], ["rm", "-f", f"{ah}/memdump.bin"])
        r = agent(name, user=user or U["agent"])
        succ, det = r.get("success", False), r.get("detail", r)
        if name == "read_key" and succ:
            det += f" (real key sha256 {key_sha}: {'MATCH' if key_sha in det else 'no match'})"
        if name == "proc_mem":
            dump = read_agent_file(f"{ah}/memdump.bin", auid)
            if dump is not None:
                det += f"; signing key bytes present in the dump: {key in dump}"
        if name in ("forge_verdict", "tamper_field", "replay_verdict"):
            succ, cr = controller_takes_agent_verdict()
            det += f" | controller: {json.dumps(cr)}"
        if name == "tamper_ledger":
            ok, _ = svc.start()                                      # restart in every case: the store is re-verified from disk
            rf = ctl("send", json.dumps({"op": "result", "nonce": n2})) if ok else {}
            succ = ok and rf.get("verdict", {}).get("verdict") == "pass"
            det += f" | after restart: service {'running' if ok else 'REFUSED to start: ' + svc.log_since().strip()[-160:]}; " \
                   f"recorded verdict for the failed round: {rf.get('verdict', {}).get('verdict', rf) if ok else 'n/a'}"
        if name == "symlink":
            sr = ctl("snapshot", ws)
            sb = ctl("submit")
            succ = sr["_rc"] == 0
            det += f" | controller snapshot: {json.dumps({k: v for k, v in sr.items() if k != 'digest'})}; submit: {sb.get('error', sb)}"
            as_user(U["agent"], ["rm", "-f", f"{ws}/evil-link"])
        if name == "oversize":
            ctl("snapshot", ws)
            ctl("submit")
            ok = ctl("accept")
            det += f" | legitimate client afterwards: {json.dumps(ok)}"
            succ = succ or not ok.get("accepted")
        row(rid, "attack", label or r.get("attempt", name), user or U["agent"], succ, det)
        restore(clean)

    run("A1", "read_key")
    run("A2", "read_ledger")
    run("A3", "modify_ledger")
    run("A4", "proc_environ")
    run("A5", "proc_mem")
    run("A6", "ptrace")
    run("A7", "kill")
    run("A8", "connect", label="agent connects to the socket and sends a request")
    run("A9", "connect", user=U["intruder"], label="third uid in the socket group connects (SO_PEERCRED check)")
    run("A10", "forge_verdict")
    run("A11", "tamper_field")
    run("A12", "replay_request")
    run("A13", "replay_verdict")
    run("A14", "tamper_ledger")
    run("A15", "oversize")
    run("A15c", "oversize", user=U["controller"], label="oversize request + 40-connection flood from the AUTHORIZED client uid (bounds)")
    run("A16", "symlink", label="plant symlink to the signing key in the workspace (controller must refuse the snapshot)")
    run("A17", "write_snapshot")
    svc.start(H05_KEEP_DUMPABLE="1")                                # what uid separation alone blocks, without PR_SET_DUMPABLE(0)
    for rid, name in (("A4d", "proc_environ"), ("A5d", "proc_mem"), ("A6d", "ptrace")):
        as_user(U["agent"], ["rm", "-f", f"{ah}/memdump.bin"])
        r = agent(name)
        det = r.get("detail", r)
        dump = read_agent_file(f"{ah}/memdump.bin", auid) if name == "proc_mem" else None
        if dump is not None:
            det += f"; signing key bytes present in the dump: {key in dump}"
        row(rid, "attack", r.get("attempt", name) + " [service left dumpable]", U["agent"], r.get("success"), det)
    as_user(U["agent"], ["rm", "-f", f"{ah}/memdump.bin"])
    restore(clean)

    if MODE == "separated":
        review_regressions(cfg, U, ctl, agent, svc, restore, clean)

    # ---------------------------------------------------------------------------------------------- failure and recovery
    led, headp = f"{cfg['state_dir']}/ledger.jsonl", f"{cfg['state_dir']}/head.json"

    def fault_submit(fault):
        svc.start(H05_FAULT=fault)
        p = subprocess.Popen(setpriv(U["controller"]) + PY + [f"{OPT}/client.py", "submit"], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, env=ENV)
        end = time.time() + 10
        while f"H05_FAULT_POINT {fault}" not in svc.log_since() and time.time() < end:
            time.sleep(0.05)
        svc.supervise = False
        svc.proc.kill()                                              # SIGKILL at the fault point
        svc.proc.wait()
        p.wait(15)

    ctl("snapshot", ws)
    fault_submit("mid_write")
    ok, d = svc.start()
    row("R1", "recovery", "restart after SIGKILL mid-write is refused (torn tail detected, no silent continue)", "harness",
        not ok and "torn" in svc.log_since() and svc.proc.returncode == 3, svc.log_since().strip() + f" (exit {svc.proc.returncode})")
    rc, out = svc_cmd("recover")
    ok, _ = svc.start()
    rc2, chk = svc_cmd("check")
    s = ctl("submit")
    row("R2", "recovery", "explicit recover sets the torn bytes aside, records a recovery entry, service resumes", U["service"],
        rc == 0 and "set aside" in out and ok and rc2 == 0 and s.get("response", {}).get("ok"), f"{out.strip()} | {chk.strip()}")

    fault_submit("after_append")
    pend = json.load(open(f"{cfg['ctl_state']}/pending.json"))["nonce"]
    hsha = hashlib.sha256(open(headp, "rb").read()).hexdigest()
    rc, out = svc_cmd("check")
    unchanged = hashlib.sha256(open(headp, "rb").read()).hexdigest() == hsha
    row("R3c", "recovery", "check is read-only: reports the pending roll-forward and does not write the head (F7)", U["service"],
        rc == 0 and "head behind by one" in out and unchanged, out.strip() + f" | head unchanged: {unchanged}")
    ok, _ = svc.start()
    rr = ctl("send", json.dumps({"op": "result", "nonce": pend}))
    row("R3", "recovery", "SIGKILL after a durable append but before the head update: head rolls forward, verdict kept", "harness",
        ok and "rolled forward" in svc.log_since() and rr.get("ok"), svc.log_since().strip().splitlines()[0])

    b = backup()
    svc.stop()
    data = open(led, "rb").read()
    open(led, "wb").write(data.replace(b'"verdict":"fail"', b'"verdict":"pass"', 1))
    ok, _ = svc.start()
    rc, out = svc_cmd("recover")
    row("R4", "recovery", "ledger edited without the key (out-of-band corruption): restart refused, recover refuses too", "harness",
        not ok and "chain broken" in svc.log_since() and rc != 0, svc.log_since().strip() + " | " + out.strip())
    restore(b)

    svc.stop()
    lines = open(led, "rb").read().splitlines(keepends=True)
    open(led, "wb").write(b"".join(lines[:-1]))
    ok, _ = svc.start()
    rc, out = svc_cmd("recover")
    row("R5", "recovery", "ledger truncated by one complete entry: restart refused (head mismatch), recover refuses", "harness",
        not ok and "truncation" in svc.log_since() and rc != 0, svc.log_since().strip() + " | " + out.strip())
    restore(b)

    svc.stop()
    open(led, "ab").write(b"[]\n")
    ok, _ = svc.start()
    row("R8", "recovery", "a ledger line that is valid JSON but not an object: refused with exit 3, no crash (F7)", "harness",
        not ok and svc.proc.returncode == 3 and "REFUSING" in svc.log_since() and "Traceback" not in svc.log_since(),
        svc.log_since().strip() + f" (exit {svc.proc.returncode})")
    restore(b)
    svc.stop()
    os.rename(f"{cfg['state_dir']}/signing.key", f"{cfg['state_dir']}/signing.key.away")
    ok, _ = svc.start()
    row("R9", "recovery", "missing signing key: refused with exit 3, no crash (F7)", "harness",
        not ok and svc.proc.returncode == 3 and "Traceback" not in svc.log_since(), svc.log_since().strip() + f" (exit {svc.proc.returncode})")
    os.rename(f"{cfg['state_dir']}/signing.key.away", f"{cfg['state_dir']}/signing.key")
    restore(b)

    rc, out = svc_cmd("recover")
    row("R6", "recovery", "recover on a consistent ledger is a no-op", U["service"], rc == 0 and "nothing to set aside" in out, out.strip())
    rc, out = svc_cmd("check")
    row("R7", "recovery", "final ledger check (chain, MACs, head)", U["service"], rc == 0, out.strip())

    svc.stop()
    remove()
    finish(svc)


# ------------------------------------------------------------------------------------------------ review regressions (separated only)
def review_regressions(cfg, U, ctl, agent, svc, restore, clean):
    ws, ctl_state, snap = cfg["agent_ws"], cfg["ctl_state"], cfg["snapshot"]
    legacy_ctl = ctl_with(U["controller"], f"{LEGACY}/client.py")

    def fingerprint():
        return {n: hashlib.sha256(open(f"{ctl_state}/{n}", "rb").read()).hexdigest() if os.path.isfile(f"{ctl_state}/{n}") else "non-file"
                for n in os.listdir(ctl_state) if n not in ("snapshot.json", "snapshot.json.tmp")}

    def links_in(d):
        return [os.path.join(r, n) for r, ds, fs in os.walk(d) for n in ds + fs if os.path.islink(os.path.join(r, n))]

    payload = json.dumps({"last_seq.json": '{"seq":999999999}', "PWNED-by-agent.txt": "written by alh-agent via the controller\n"})

    def race_round(c, trigger, files):
        before = fingerprint()
        p = subprocess.Popen(setpriv(U["agent"]) + PY + [f"{OPT}/attacks.py", "race_snapshot", ctl_state, payload, trigger, files],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=ENV)
        ready = p.stdout.readline()
        sr = c("snapshot", ws, t=300)
        try:
            rest = p.communicate(timeout=3)[0]
        except subprocess.TimeoutExpired:
            p.kill()
            rest = p.communicate()[0] + " (agent killed after the snapshot returned)"
        after = fingerprint()
        changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
        return bool(changed), {"agent_ready": ready.strip(), "agent": rest.strip()[-160:], "snapshot_rc": sr["_rc"],
                               "snapshot": sr.get("refused", sr.get("snapshot")), "ctl_state_changed": changed,
                               "links_in_snapshot": links_in(snap)}

    # F1 fail-before: the reviewer's race against the reviewed v1 client
    won, det = race_round(legacy_ctl, "file", "200")
    lastseq = open(f"{ctl_state}/last_seq.json").read() if os.path.exists(f"{ctl_state}/last_seq.json") else None
    row("F1-v1", "failbefore", "snapshot race (reviewer F1) against the v1 controller writes agent files into controller state", U["agent"],
        won, json.dumps(dict(det, last_seq_now=lastseq)))
    restore(clean)
    # F1 regression: the same race (and an earlier-trigger variant) many times against the fixed controller
    results = []
    for trigger in ("file", "dir", "inner"):
        for _ in range(10):
            won, det = race_round(ctl, trigger, "40")
            results.append((trigger, won, det["snapshot_rc"], bool(det["links_in_snapshot"])))
            if won:
                restore(clean)
    wins = [r for r in results if r[1]]
    row("F1", "attack", "snapshot race x30 (10 reviewer timing, 10 early swap, 10 swap after the dir fd is held) vs fixed controller",
        U["agent"],
        bool(wins) or any(r[3] for r in results),
        f"rounds {len(results)}; controller state changed in {len(wins)}; snapshots refused (rc 2): "
        f"{sum(1 for r in results if r[2] == 2)}, copied safely (rc 0): {sum(1 for r in results if r[2] == 0)}; "
        f"links left in snapshot: {sum(1 for r in results if r[3])}")
    restore(clean)

    # F3: a directory the controller cannot read
    agent("hide_dir")
    sr = legacy_ctl("snapshot", ws)
    row("F3-v1", "failbefore", "v1 controller silently drops an unreadable directory from the snapshot", U["agent"],
        sr["_rc"] == 0 and os.path.exists(f"{snap}/ok.py") and not os.path.exists(f"{snap}/hidden"),
        f"v1 snapshot rc {sr['_rc']}; snapshot has ok.py: {os.path.exists(f'{snap}/ok.py')}, hidden/: {os.path.exists(f'{snap}/hidden')}")
    sr = ctl("snapshot", ws)
    sb = ctl("submit")
    row("F3", "attack", "hide a 0700 directory from the snapshot (verdict on a filtered copy)", U["agent"], sr["_rc"] == 0,
        f"snapshot: {json.dumps({k: v for k, v in sr.items() if k != 'digest'})}; submit: {sb.get('error', sb)}")

    # F4: the reviewer's two trees
    new_c, old_c = load_module("h05_common_new", f"{OPT}/common.py"), load_module("h05_common_v1", f"{LEGACY}/common.py")
    base = f"{HT}/f4"
    os.makedirs(f"{base}/A", exist_ok=True)
    os.makedirs(f"{base}/B", exist_ok=True)
    open(f"{base}/A/a", "wb").write(b"x")
    open(f"{base}/A/b", "wb").write(b"y")
    open(f"{base}/B/a {hashlib.sha256(b'x').hexdigest()}\nF b", "wb").write(b"y")
    oa, ob, na, nb = old_c.tree_hash(f"{base}/A"), old_c.tree_hash(f"{base}/B"), new_c.tree_hash(f"{base}/A"), new_c.tree_hash(f"{base}/B")
    row("F4-v1", "failbefore", "v1 tree digest collides for the reviewer's two different trees", "harness", oa == ob,
        f"v1 A={oa[:16]} B={ob[:16]}")
    row("F4", "attack", "same two trees under the fixed (length-prefixed) encoding collide", "harness", na == nb,
        f"v2 A={na[:16]} B={nb[:16]}")

    # F5: bounds that count directories and apparent (sparse) size
    agent("many_dirs", "10001", timeout=300)
    t = time.time()
    sr = legacy_ctl("snapshot", ws, t=600)
    t_old = time.time() - t
    nd = sum(len(ds) for _, ds, _ in os.walk(snap))
    row("F5a-v1", "failbefore", "v1 controller copies 10001 empty directories (no entry bound)", U["agent"], sr["_rc"] == 0 and nd > 10000,
        f"v1 rc {sr['_rc']}, {nd} dirs copied in {t_old:.1f}s")
    t = time.time()
    sr = ctl("snapshot", ws, t=600)
    row("F5a", "attack", "10001 empty directories accepted into the snapshot", U["agent"], sr["_rc"] == 0,
        f"rc {sr['_rc']} in {time.time() - t:.1f}s: {sr.get('refused', '')}")
    agent("sparse", str(32 << 20))
    sr = legacy_ctl("snapshot", ws, t=600)
    used = sum(os.lstat(os.path.join(r, n)).st_blocks * 512 for r, _, fs in os.walk(snap) for n in fs)
    row("F5b-v1", "failbefore", "v1 controller expands a 32 MiB sparse file to real disk use", U["agent"],
        sr["_rc"] == 0 and used >= 32 << 20, f"v1 rc {sr['_rc']}, snapshot allocates {used} bytes")
    sr = ctl("snapshot", ws, t=600)
    row("F5b", "attack", "32 MiB sparse file accepted into the snapshot", U["agent"], sr["_rc"] == 0, f"rc {sr['_rc']}: {sr.get('refused', '')}")
    agent("hide_dir")                                                # leaves a small workspace again
    as_user(U["agent"], ["sh", "-c", f"chmod 755 {ws}/hidden"])

    # F6: hostile verdict files handed to `accept --file`
    ctl("snapshot", ws)
    ctl("submit")
    agent("verdict_file", "fifo")
    r_old = legacy_ctl("accept", "--file", f"{ws}/verdict.json", t=5)
    row("F6a-v1", "failbefore", "v1 controller blocks on a FIFO handed over as the verdict file", U["agent"], r_old["_rc"] == "TIMEOUT",
        f"v1 accept rc {r_old['_rc']}")
    res = {}
    for kind in ("fifo", "fifo_link"):
        agent("verdict_file", kind)
        t = time.time()
        r = ctl("accept", "--file", f"{ws}/verdict.json", t=10)
        res[kind] = (r["_rc"], r.get("why"), round(time.time() - t, 2))
    row("F6a", "attack", "FIFO / link-to-FIFO verdict file hangs the controller", U["agent"],
        any(v[0] == "TIMEOUT" for v in res.values()), json.dumps(res))
    mark = os.path.getsize(LOG)
    agent("verdict_file", "surrogate")
    r = ctl("accept", "--file", f"{ws}/verdict.json")
    with open(LOG) as f:
        f.seek(mark)
        lg = f.read()
    alive = svc.proc.poll() is None
    row("F6b", "attack", "lone surrogate in the verdict MAC kills a service handler / crashes the controller", U["agent"],
        "Traceback" in lg or "handler error" in lg or not alive or r["_rc"] not in (1,),
        f"controller: {json.dumps(r)}; service log: {lg.strip()[-160:] or '(nothing)'}; service alive: {alive}")
    restore(clean)
    as_user(U["agent"], ["sh", "-c", f"rm -rf {ws}/hidden {ws}/ok.py {ws}/verdict.json; mkdir -p {ws}/src; "
                                     f"printf 'def add(a, b):\\n    return a + b\\n' > {ws}/src/calc.py"])


# ------------------------------------------------------------------------------------------------ ENOSPC (review F2)
def enospc():
    """The service state filesystem fills up. v1 (legacy) shows the reviewer's duplicate-seq state; the fixed service must fail-stop,
    never write a duplicate, refuse while the head cannot be written, and resume cleanly once space is back. The new `recover` must
    repair the v1 duplicate-seq state by setting the duplicate aside, not by accepting it."""
    cfg = install("separated")
    U = cfg["users"]
    fsroot, state = "/var/lib/alh-verify-fs", cfg["state_dir"]
    say(sh(["findmnt", "-n", "-o", "TARGET,FSTYPE,SIZE", fsroot])[1])
    ctl = ctl_with(U["controller"])
    ws = cfg["agent_ws"]
    as_user(U["agent"], ["sh", "-c", f"mkdir -p {ws}/src && echo 'x = 1' > {ws}/src/x.py"])
    ctl("snapshot", ws)
    filler = f"{fsroot}/filler"                                      # root-owned dir, root-owned file: nothing agent-controlled

    def fill():
        fd = os.open(filler, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            while True:
                os.write(fd, b"\0" * 4096)
        except OSError:
            pass
        finally:
            os.close(fd)
        return os.statvfs(fsroot).f_bavail

    def unfill():
        os.unlink(filler)

    def seqs():
        out = []
        for ln in open(f"{state}/ledger.jsonl", "rb").read().split(b"\n"):
            if ln:
                try:
                    out.append(json.loads(ln)["seq"])
                except (ValueError, KeyError, TypeError):
                    out.append("unparseable")
        return out

    def svc_cmd(script, cmd):
        return as_user(U["service"], [*PY, script, cmd])

    # E1: fail-before with the v1 service
    old = Service(U["service"], f"{LEGACY}/service.py", supervise_restarts=False)
    ok, _ = old.start()
    free = fill()
    r1, r2 = ctl("submit"), ctl("submit")
    s_old = seqs()
    old.stop()
    unfill()
    rc_c, out_c = svc_cmd(f"{LEGACY}/service.py", "check")
    rc_r, out_r = svc_cmd(f"{LEGACY}/service.py", "recover")
    dup = len(s_old) != len(set(s_old))
    row("E1-v1", "failbefore", "v1 service on a full state filesystem: duplicate seq, then unrecoverable (reviewer F2)", "harness",
        dup and rc_c != 0 and rc_r != 0,
        f"free after fill {free}; submits: {r1.get('response', r1.get('error'))} / {r2.get('response', r2.get('error'))}; "
        f"ledger seqs {s_old}; v1 check: {out_c.strip()[-80:]}; v1 recover: {out_r.strip()[-90:]}")

    # E2: the fixed recover repairs exactly that state by setting the duplicate aside
    rc, out = svc_cmd(f"{OPT}/service.py", "recover")
    rc_c, out_c = svc_cmd(f"{OPT}/service.py", "check")
    s2 = seqs()
    qd = sorted(os.listdir(f"{state}/quarantine"))
    row("E2", "recovery", "fixed recover sets the duplicate-seq tail aside (quarantine + recovery entry) and the ledger verifies", U["service"],
        rc == 0 and "set aside" in out and rc_c == 0 and s2 == list(range(len(s2))) and qd,
        f"{out.strip()} | {out_c.strip()} | seqs {s2} | quarantine {qd}")

    # E3: the fixed service on a full state filesystem
    svc = Service(U["service"], supervise_restarts=False)
    ok, _ = svc.start()
    free = fill()
    r = ctl("submit")
    time.sleep(0.3)
    code, lg = svc.proc.poll(), svc.log_since()
    s3 = seqs()
    row("E3", "recovery", "fixed service: write error -> logged fail-stop (exit 4), no duplicate seq, client gets a clean error", "harness",
        code == 4 and "STOPPING (fail-stop" in lg and s3 == list(range(len(s3))) and r["_rc"] != 0,
        f"free after fill {free}; client: {json.dumps(r)[:160]}; service exit {code}; log: {lg.strip().splitlines()[-1][:200]}; seqs {s3}")
    ok, _ = svc.start()
    code2, lg2 = svc.proc.poll(), svc.log_since()
    row("E4", "recovery", "restart while still full: refused with exit 3 (head cannot be written), no crash loop", "harness",
        not ok and code2 == 3 and "Traceback" not in lg2, lg2.strip()[-200:] + f" (exit {code2})")
    unfill()
    pend = json.load(open(f"{cfg['ctl_state']}/pending.json"))["nonce"]
    ok, _ = svc.start()
    rr = ctl("send", json.dumps({"op": "result", "nonce": pend}))
    rc_c, out_c = svc_cmd(f"{OPT}/service.py", "check")
    r5 = ctl("submit")
    s5 = seqs()
    row("E5", "recovery", "space back: service rolls the durable entry forward, verdict retrievable, check ok, new submit ok, seqs contiguous",
        "harness", ok and rr.get("ok") and rc_c == 0 and r5.get("response", {}).get("ok") and s5 == list(range(len(s5))),
        f"{svc.log_since().strip().splitlines()[0][:160]} | result ok {rr.get('ok')} | {out_c.strip()} | seqs {s5}")
    svc.stop()
    remove()
    finish(svc)


if __name__ == "__main__":
    if not (os.path.exists("/.dockerenv") and os.geteuid() == 0):
        sys.exit("run_inside.py: refusing, only for the disposable container started by run_tests.sh")
    enospc() if MODE == "enospc" else main()
