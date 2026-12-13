"""A Docker EMULATOR for tests (not Docker). It parses `docker run` the way sandbox.Sandbox.wrap builds it, maps container paths to the
host directories that were explicitly mounted, and fails like a real container would when a command or file is not mounted:
  - an absolute argv[0] other than /usr/bin|/usr/local/bin python3 -> exit 127 (host interpreter paths do not exist in a Linux image)
  - an absolute path argument that is neither a mounted container path nor a system path -> exit 127 (host temp paths are not mounted)
  - `semgrep` is 'not installed' unless a `has_semgrep` marker file sits next to it
A --tmpfs other than /tmp becomes an empty private directory removed afterwards (no size limit is emulated).
It does NOT enforce read-only mounts, network isolation, capabilities or resource limits: only a real Docker run can show those.
Every invocation is appended to calls.jsonl next to the script (the engine strips environment variables, so a path file is used)."""
import os, stat, sys

SCRIPT = r'''#!%(py)s
import json, os, subprocess, sys
a = sys.argv[1:]
if a[:1] == ["info"]:
    print("fake-24.0"); sys.exit(0)
if a[:1] != ["run"]:
    sys.exit(125)
a = a[1:]
vols, workdir, i, flags = {}, None, 0, []
WITH_VAL = {"--network", "--cap-drop", "--security-opt", "--pids-limit", "--memory", "--cpus", "--tmpfs", "-u", "-e", "-v", "-w"}
while i < len(a) and a[i].startswith("-"):
    f = a[i]
    if f in WITH_VAL:
        v = a[i + 1]; flags.append((f, v)); i += 2
        if f == "-v":
            parts = v.split(":"); mode = parts[-1] if parts[-1] in ("ro", "rw") else "rw"
            host = parts[0]; cont = parts[1]; vols[cont] = (host, mode)
        if f == "-w": workdir = v
        if f == "--tmpfs" and v.split(":")[0] != "/tmp":
            import tempfile as _tf                    # a writable tmpfs (RUN-F1 /work copy): an empty private directory, discarded after
            vols[v.split(":")[0]] = (_tf.mkdtemp(prefix="fake-tmpfs-"), "rw"); CREATED = globals().setdefault("CREATED", []); CREATED.append(vols[v.split(":")[0]][0])
    else:
        flags.append((f, None)); i += 1
image, argv = a[i], a[i + 1:]
HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "calls.jsonl"), "a") as fh:
    fh.write(json.dumps({"image": image, "argv": argv, "flags": flags}) + "\n")
SYS = ("/usr/", "/bin/", "/etc/", "/dev/", "/proc/", "/lib")
def to_host(p):
    for c, (h, m) in sorted(vols.items(), key=lambda kv: -len(kv[0])):
        if p == c or p.startswith(c + "/"):
            return h + p[len(c):]
    return None
def mapped(arg):
    if "=" in arg and not arg.startswith("/"):
        k, _, v = arg.partition("=")
        return k + "=" + mapped(v)
    if not arg.startswith("/"):
        return arg
    h = to_host(arg)
    if h is not None:
        return h
    if arg.startswith(SYS):
        return arg
    print("fake-docker: no such file or directory in the container: " + arg, file=sys.stderr); sys.exit(127)
if not argv:
    sys.exit(125)
if len(argv) > 3 and argv[1] == "-c" and "copytree('/src','/work'" in argv[2]:
    import shutil as _sh1                             # the RUN-F1 python copy-in wrapper
    src_h, work_h = to_host("/src"), to_host("/work")
    if src_h is None or work_h is None:
        sys.exit(97)
    _sh1.copytree(src_h, work_h, symlinks=True, dirs_exist_ok=True)
    argv = argv[3:]
elif argv[:2] == ["sh", "-c"] and argv[2].startswith("cp -a /src/. /work/") and len(argv) > 4:
    import shutil as _sh0                             # the RUN-F1 copy-in wrapper: copy the read-only /src into /work, then exec "$@"
    src_h, work_h = to_host("/src"), to_host("/work")
    if src_h is None or work_h is None:
        sys.exit(97)
    _sh0.copytree(src_h, work_h, symlinks=True, dirs_exist_ok=True)
    argv = argv[4:]
cmd = argv[0]
if cmd.startswith("/"):
    if cmd not in ("/usr/bin/python3", "/usr/local/bin/python3", "/bin/sh"):
        print("fake-docker: exec: %%s: not found" %% cmd, file=sys.stderr); sys.exit(127)
if cmd in ("python3", "/usr/bin/python3", "/usr/local/bin/python3"):
    cmd = %(py)r
elif cmd == "semgrep" and not os.path.exists(os.path.join(HERE, "has_semgrep")):
    print("fake-docker: exec: semgrep: executable file not found in $PATH", file=sys.stderr); sys.exit(127)
real = [cmd] + [mapped(x) for x in argv[1:]]
cwd = to_host(workdir or "/work")
env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG")}
env["HOME"] = "/tmp"
rc = subprocess.run(real, cwd=cwd, env=env).returncode
import shutil as _sh
for h in globals().get("CREATED", []):               # only the directories this emulator created, never a supplied mount
    _sh.rmtree(h, True)
sys.exit(rc)
'''


def install(directory):
    os.makedirs(directory, exist_ok=True)
    p = os.path.join(directory, "docker")
    with open(p, "w") as fh:
        fh.write(SCRIPT % {"py": sys.executable})
    os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
    return p
