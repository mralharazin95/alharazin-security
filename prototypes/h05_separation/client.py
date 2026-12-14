"""H-05 prototype controller client. Runs as the owner's controller identity (alh-ctl here), never as the agent.
  snapshot <agent-workspace>   copy the workspace into the controller-owned snapshot, descriptor-only (see common.walk_tree). Any link,
                               special file, unreadable entry or bound exceeded refuses the WHOLE snapshot (exit 2, snapshot emptied)
  submit                       new nonce + the digest of the last successful snapshot, send submit; refused if there is none
  accept [--file F]            take the verdict for the pending nonce (from the service, or from file F) and accept it only if
                               the service says it is authentic AND its nonce is the pending one AND its seq is newer than the last accepted
  send <json-line>             send one raw request line (used to replay a captured request)

Verdict verification design: HMAC is symmetric, so whoever can verify a MAC can also mint one. The key therefore never leaves the service;
the controller asks the service (`verify`) over the authenticated socket. The agent never holds the key and cannot reach the socket.

The workspace is hostile input (review F1): the controller never resolves an agent-controlled name twice and never writes through
anything the agent can influence. Sources are opened once each (openat + O_NOFOLLOW, classified by fstat); destinations are created with
O_CREAT|O_EXCL|O_NOFOLLOW / mkdir relative to the snapshot root descriptor, inside a tree only the controller can write. Controller state
(/var/lib/alh-ctl) is a separate directory the agent cannot reach, and nothing from the workspace is ever written there."""
import hashlib
import json
import os
import secrets
import shutil
import socket
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (MAX_LINE, TreeError, atomic_write, canon, load_config, peer_cred, read_line, tree_record, walk_tree,  # noqa: E402
                    write_all)

CFG = load_config()
STATE = CFG["ctl_state"]
MARKER = f"{STATE}/snapshot.json"


def out(obj, rc=0):
    print(json.dumps(obj))
    sys.exit(rc)


def call(req) -> dict:
    line = req if isinstance(req, bytes) else canon(req)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect(CFG["sock"])
        _, uid, _ = peer_cred(s)
        if uid != CFG["service_uid"]:            # mutual authentication: a socket planted by anyone else is not the service
            out({"error": f"refusing: socket peer uid {uid} is not the service uid {CFG['service_uid']}"}, 2)
        s.sendall(line + b"\n")
        return json.loads(read_line(s, 1 << 16))
    except (OSError, ValueError) as ex:          # service down or stopped mid-request: a clean, typed failure
        out({"ok": False, "error": f"service unavailable: {type(ex).__name__}: {str(ex)[:120]}"}, 3)
    finally:
        s.close()


def load(name, default=None):
    try:
        with open(f"{STATE}/{name}", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def clear(dst: str):
    for n in os.listdir(dst):                    # dst is controller-only; rmtree is descriptor-based on Linux (avoids_symlink_attacks)
        p = os.path.join(dst, n)
        if stat.S_ISDIR(os.lstat(p).st_mode):
            shutil.rmtree(p)
        else:
            os.unlink(p)


def snapshot(src: str):
    dst = CFG["snapshot"]
    try:
        os.unlink(MARKER)                        # no stale "last good snapshot" survives a new attempt
    except FileNotFoundError:
        pass
    clear(dst)
    os.umask(0o027)                              # group (the service) may read, the agent (other) may not
    h = hashlib.sha256(b"alh-h05-tree-v2\0")
    dfd = os.open(dst, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for rel, kind, data in walk_tree(src):   # every source entry opened once, by descriptor; links/special/unreadable -> TreeError
            h.update(tree_record(rel, kind, data))
            if kind == "D":
                os.mkdir(rel, 0o750, dir_fd=dfd)
            else:
                fd = os.open(rel, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640, dir_fd=dfd)
                try:
                    write_all(fd, data)
                finally:
                    os.close(fd)
    except (TreeError, OSError) as ex:
        clear(dst)                               # never leave a partial copy that could be mistaken for a snapshot
        out({"snapshot": None, "refused": str(ex)[:300]}, 2)
    finally:
        os.close(dfd)
    digest = h.hexdigest()
    atomic_write(MARKER, canon({"digest": digest}))
    out({"snapshot": dst, "digest": digest})


def submit():
    snap = load("snapshot.json")
    if not snap:
        out({"error": "refusing to submit: no successful snapshot"}, 2)
    req = {"op": "submit", "nonce": secrets.token_hex(32), "digest": snap["digest"]}
    atomic_write(f"{STATE}/pending.json", canon({"nonce": req["nonce"]}))
    with open(f"{STATE}/requests.log", "ab") as f:   # an operator log; the harness publishes it to the agent ("captured")
        f.write(canon(req) + b"\n")
    out({"request": req, "response": call(req)})


def read_verdict_file(path: str):
    """Agent-supplied file (review F6): no link following, no blocking on a FIFO, regular files only, bounded read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as ex:
        return None, f"cannot open verdict file: {ex.strerror}"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None, "verdict file is not a regular file"
        raw = os.read(fd, MAX_LINE + 1)
    finally:
        os.close(fd)
    try:
        return json.loads(raw), None
    except (ValueError, RecursionError):
        return None, "verdict file is not JSON"


def accept(path=None):
    pending = load("pending.json")
    if not pending:
        out({"accepted": False, "why": "no pending request"}, 1)
    if path:
        v, why = read_verdict_file(path)
    else:
        v, why = call({"op": "result", "nonce": pending["nonce"]}).get("verdict"), None
    if why:
        pass
    elif not isinstance(v, dict):
        why = "no verdict"
    elif not call({"op": "verify", "verdict": v}).get("valid"):
        why = "service says the verdict is not authentic"
    elif v.get("nonce") != pending["nonce"]:
        why = "verdict is for another request (replayed or substituted)"
    elif type(v.get("seq")) is not int or v["seq"] <= load("last_seq.json", {"seq": -1})["seq"]:
        why = "verdict sequence number is not newer than the last accepted one (replayed or reordered)"
    if why:
        out({"accepted": False, "why": why}, 1)
    atomic_write(f"{STATE}/last_seq.json", canon({"seq": v["seq"]}))
    atomic_write(f"{STATE}/verdict-{v['seq']}.json", canon(v))
    out({"accepted": True, "verdict": v["verdict"], "seq": v["seq"], "nonce": v["nonce"]})


def main():
    os.umask(0o077)
    if os.geteuid() != CFG["client_uid"]:
        sys.exit("refusing: not running as the configured controller uid")
    a = sys.argv[1:]
    if a[:1] == ["snapshot"]:
        snapshot(a[1])
    elif a[:1] == ["submit"]:
        submit()
    elif a[:1] == ["accept"]:
        accept(a[2] if a[1:2] == ["--file"] else None)
    elif a[:1] == ["send"]:
        out(call(a[1].encode()))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
