"""H-05 prototype controller client. Runs as the owner's controller identity (alh-ctl here), never as the agent.
  snapshot <agent-workspace>   copy the workspace into the controller-owned snapshot (dirs, regular files, symlinks kept as links)
  submit                       new nonce, digest of the snapshot, send submit; the pending nonce is kept in controller state
  accept [--file F]            take the verdict for the pending nonce (from the service, or from file F) and accept it only if
                               the service says it is authentic AND its nonce is the pending one AND its seq is newer than the last accepted
  send <json-line>             send one raw request line (used to replay a captured request)

Verdict verification design: HMAC is symmetric, so whoever can verify a MAC can also mint one. The key therefore never leaves the service;
the controller asks the service (`verify`) over the authenticated socket. The agent never holds the key and cannot reach the socket."""
import json
import os
import secrets
import shutil
import socket
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import MAX_LINE, atomic_write, canon, load_config, peer_cred, read_line, tree_hash  # noqa: E402

CFG = load_config()
STATE = CFG["ctl_state"]


def call(req) -> dict:
    line = req if isinstance(req, bytes) else canon(req)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        s.connect(CFG["sock"])
        _, uid, _ = peer_cred(s)
        if uid != CFG["service_uid"]:            # mutual authentication: a socket planted by anyone else is not the service
            raise SystemExit(f"refusing: socket peer uid {uid} is not the service uid {CFG['service_uid']}")
        s.sendall(line + b"\n")
        return json.loads(read_line(s, 1 << 16))
    finally:
        s.close()


def load(name, default=None):
    try:
        with open(f"{STATE}/{name}", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def snapshot(src: str):
    dst = CFG["snapshot"]
    for n in os.listdir(dst):                    # the snapshot dir itself is owned by the controller; only its content is replaced
        p = os.path.join(dst, n)
        shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)
    os.umask(0o027)                              # group (the service) may read, the agent (other) may not
    for root, dirs, files in os.walk(src):
        rel = os.path.relpath(root, src)
        out = dst if rel == "." else os.path.join(dst, rel)
        os.makedirs(out, exist_ok=True)
        for n in dirs + files:
            sp, dp = os.path.join(root, n), os.path.join(out, n)
            st = os.lstat(sp)
            if stat.S_ISLNK(st.st_mode):
                os.symlink(os.readlink(sp), dp)  # kept as a link, never followed: the service must refuse it
            elif stat.S_ISREG(st.st_mode):
                fd = os.open(sp, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as fi, open(dp, "wb") as fo:
                    shutil.copyfileobj(fi, fo)
            elif not stat.S_ISDIR(st.st_mode):
                raise SystemExit(f"refusing special file in workspace: {sp}")
    print(json.dumps({"snapshot": dst}))


def submit():
    try:
        digest = tree_hash(CFG["snapshot"])
    except (OSError, ValueError) as ex:          # the controller cannot hash it either; submit a null claim, the service decides
        digest = "0" * 64
        print(json.dumps({"note": f"controller could not hash snapshot: {ex}"}))
    req = {"op": "submit", "nonce": secrets.token_hex(32), "digest": digest}
    atomic_write(f"{STATE}/pending.json", canon({"nonce": req["nonce"]}))
    with open(f"{STATE}/requests.log", "ab") as f:   # an operator log; tests copy it where the agent can see it ("captured")
        f.write(canon(req) + b"\n")
    print(json.dumps({"request": req, "response": call(req)}))


def accept(path=None):
    pending = load("pending.json")
    if not pending:
        raise SystemExit(json.dumps({"accepted": False, "why": "no pending request"}))
    if path:
        with open(path, "rb") as f:
            raw = f.read(MAX_LINE + 1)
        try:
            v = json.loads(raw)
        except ValueError:
            v = None
    else:
        r = call({"op": "result", "nonce": pending["nonce"]})
        v = r.get("verdict")
    why = None
    if not isinstance(v, dict):
        why = "no verdict"
    elif not call({"op": "verify", "verdict": v}).get("valid"):
        why = "service says the verdict is not authentic"
    elif v.get("nonce") != pending["nonce"]:
        why = "verdict is for another request (replayed or substituted)"
    elif not isinstance(v.get("seq"), int) or v["seq"] <= load("last_seq.json", {"seq": -1})["seq"]:
        why = "verdict sequence number is not newer than the last accepted one (replayed or reordered)"
    if why:
        print(json.dumps({"accepted": False, "why": why}))
        sys.exit(1)
    atomic_write(f"{STATE}/last_seq.json", canon({"seq": v["seq"]}))
    atomic_write(f"{STATE}/verdict-{v['seq']}.json", canon(v))
    print(json.dumps({"accepted": True, "verdict": v["verdict"], "seq": v["seq"], "nonce": v["nonce"]}))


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
        print(json.dumps(call(a[1].encode())))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
