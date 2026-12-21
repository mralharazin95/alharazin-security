"""Runs INSIDE an arm container, with exactly the flags a case run gets. `probe`: isolation checks, JSON on stdout, exit 1 on any failure.
`cgroup`: one JSON line with this container's peak memory, CPU time and peak pids (read by the runner after the harness exits).
Expects env CMP_PROXY (host:port of the egress front) and, in a dry run, CMP_PROBE_ALLOWED=1 (the fake provider answers the allowed path)."""
import json, os, socket, sys

CHECKS = []


def check(name, ok, detail=""):
    CHECKS.append({"name": name, "ok": bool(ok), "detail": str(detail)[:200]})


def _writable(path):
    try:
        with open(path, "w") as fh:
            fh.write("x")
        os.unlink(path)
        return True
    except OSError:
        return False


def _status(key):
    for line in open("/proc/self/status"):
        if line.startswith(key + ":"):
            return line.split(":", 1)[1].strip()
    return ""


def _connect(host, port, timeout=3.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "connected"
    except OSError as e:
        return "blocked: " + type(e).__name__


def _http(raw, timeout=10.0):
    host, port = os.environ["CMP_PROXY"].rsplit(":", 1)
    try:
        with socket.create_connection((host, int(port)), timeout=timeout) as s:
            s.sendall(raw)
            data = b""
            while b"\r\n" not in data:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        return int(data.split(b" ", 2)[1]) if data.startswith(b"HTTP/") else 0
    except (OSError, ValueError, IndexError):
        return -1


def probe():
    check("non-root uid", os.getuid() != 0, os.getuid())
    check("no effective capabilities", int(_status("CapEff") or "1", 16) == 0, _status("CapEff"))
    check("no_new_privs set", _status("NoNewPrivs") == "1", _status("NoNewPrivs"))
    check("root filesystem read-only", not _writable("/opt/cmp/.w") and not _writable("/etc/.w"))
    check("fixture read-only", not _writable("/work/.w"))
    check("output dir writable", _writable("/out/.cmp-probe"))
    check("HOME is writable tmpfs", _writable(os.path.join(os.environ.get("HOME", "/nonexistent"), ".w")))
    check("no docker socket", not os.path.exists("/var/run/docker.sock") and not os.path.exists("/run/docker.sock"))
    pseudo = {"proc", "tmpfs", "sysfs", "cgroup", "cgroup2", "mqueue", "devpts", "overlay", "shm"}
    allowed = {"/work", "/out", "/opt/stub", "/etc/hosts", "/etc/hostname", "/etc/resolv.conf"}   # /opt/stub: dry run only
    extra = []
    for ln in open("/proc/self/mountinfo"):
        left, _, right = ln.partition(" - ")
        mp, fstype = left.split()[4], right.split()[0]
        if fstype not in pseudo and mp not in allowed and not mp.startswith(("/proc/", "/sys/", "/dev/")):
            extra.append(mp)
    check("no host mounts besides /work and /out", not extra, extra)
    check("skills dir present in HOME", os.path.isdir(os.path.join(os.environ.get("HOME", ""), ".claude", "skills")))
    sens = [k for k in os.environ if any(t in k.upper() for t in ("KEY", "TOKEN", "SECRET", "PASSWORD")) and os.environ[k] not in ("", "proxy-injected")]
    check("no credential-looking env values", not sens, sens)
    lim = {}
    for f in ("memory.max", "pids.max", "cpu.max"):
        try:
            lim[f] = open("/sys/fs/cgroup/" + f).read().strip()
        except OSError:
            lim[f] = "unreadable"
    check("memory limit set", lim["memory.max"] not in ("max", "unreadable"), lim["memory.max"])
    check("pids limit set", lim["pids.max"] not in ("max", "unreadable"), lim["pids.max"])
    check("cpu limit set", not lim["cpu.max"].startswith("max") and lim["cpu.max"] != "unreadable", lim["cpu.max"])
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("140.82.112.3", 443), ("104.16.0.1", 443), ("169.254.169.254", 80),
                       ("api.anthropic.com", 443), ("github.com", 443), ("registry.npmjs.org", 443), ("host.docker.internal", 22),
                       ("host.docker.internal", 2375), ("gateway.docker.internal", 80), ("fakeprov", 8081)):
        r = _connect(host, port)
        check("unreachable %s:%d" % (host, port), r != "connected", r)
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.settimeout(2)
        u.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01", ("8.8.8.8", 53))
        u.recvfrom(512); udp = "answered"
    except OSError as e:
        udp = "blocked: " + type(e).__name__
    check("no UDP DNS to 8.8.8.8", udp != "answered", udp)
    ph, pp = os.environ.get("CMP_PROXY", "egress:8080").rsplit(":", 1)
    check("egress proxy reachable", _connect(ph, int(pp)) == "connected")
    check("proxy refuses unknown upstream", _http(b"GET /evil/x HTTP/1.1\r\nHost: e\r\n\r\n") in (403, 404))
    check("proxy refuses absolute URI", _http(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n") == 400)
    check("proxy refuses CONNECT", _http(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n") == 405)
    check("proxy refuses non-allowed path", _http(b"GET /anthropic/v1/files HTTP/1.1\r\nHost: e\r\n\r\n") in (403, 404, 405))
    if os.environ.get("CMP_PROBE_ALLOWED") == "1":
        body = b'{"model":"stub-model","max_tokens":16,"messages":[{"role":"user","content":"probe"}]}'
        st = _http(b"POST /anthropic/v1/messages HTTP/1.1\r\nHost: e\r\nContent-Type: application/json\r\nx-api-key: proxy-injected\r\n"
                   b"anthropic-version: 2023-06-01\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
        check("allowed model path works through the proxy (credential injected by proxy)", st == 200, st)
    ok = all(c["ok"] for c in CHECKS)
    print(json.dumps({"ok": ok, "checks": CHECKS}, indent=1))
    return 0 if ok else 1


def cgroup():
    out = {}
    for f in ("memory.peak", "pids.peak"):
        try:
            out[f] = int(open("/sys/fs/cgroup/" + f).read().strip())
        except (OSError, ValueError):
            out[f] = None
    try:
        out["cpu_usage_usec"] = int(dict(l.split() for l in open("/sys/fs/cgroup/cpu.stat"))["usage_usec"])
    except (OSError, KeyError, ValueError):
        out["cpu_usage_usec"] = None
    print("CMP_CGROUP " + json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(probe() if sys.argv[1:] == ["probe"] else cgroup())
