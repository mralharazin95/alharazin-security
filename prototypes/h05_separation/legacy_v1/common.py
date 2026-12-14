"""H-05 trust-separation prototype: helpers shared by the service, the controller client and the attack harness. Stdlib, Linux only."""
import hashlib
import hmac
import json
import os
import socket
import stat
import struct

CONFIG = "/etc/alh-h05.json"          # root-owned 0644, written by install.sh; no principal but root can change it
MAX_LINE = 4096                        # request/response line bound (bytes, newline included)
MAX_TREE_FILES = 10000                 # snapshot bounds: the service hashes attacker-influenced content, so it is bounded
MAX_TREE_BYTES = 16 << 20
HEX64 = frozenset("0123456789abcdef")


def load_config() -> dict:
    with open(CONFIG, encoding="utf-8") as f:
        return json.load(f)


def canon(obj) -> bytes:
    """Canonical encoding for hashing and MACs: sorted keys, no whitespace, ASCII only."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def is_hex64(s) -> bool:
    return isinstance(s, str) and len(s) == 64 and set(s) <= HEX64


def mac(key: bytes, domain: str, data: bytes) -> str:
    """Domain-separated HMAC-SHA256: a ledger MAC can never be presented as a verdict MAC or vice versa."""
    return hmac.new(key, domain.encode() + b"\0" + data, hashlib.sha256).hexdigest()


def verdict_body(v: dict) -> dict:
    return {k: v[k] for k in ("v", "seq", "ts", "nonce", "claimed", "actual", "verdict", "ledger_hash")}


def entry_hash(e: dict) -> str:
    return hashlib.sha256(canon({k: v for k, v in e.items() if k not in ("hash", "mac")})).hexdigest()


def tree_hash(root: str) -> str:
    """Deterministic digest of a snapshot directory. Never follows symlinks (O_NOFOLLOW, lstat): the service runs this as alh-verify on
    agent-influenced content, and a planted link must not make it read its own key. Anything but dirs and regular files is refused."""
    h, files, total = hashlib.sha256(), 0, 0
    st = os.lstat(root)
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("snapshot root is not a directory")
    stack = [""]
    while stack:
        rel = stack.pop()
        dfd = os.open(os.path.join(root, rel) if rel else root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            names = sorted(os.listdir(dfd))
            for n in names:
                st = os.lstat(n, dir_fd=dfd)
                r = f"{rel}/{n}" if rel else n
                if stat.S_ISDIR(st.st_mode):
                    h.update(b"D " + r.encode() + b"\n")
                    stack.append(r)
                elif stat.S_ISREG(st.st_mode):
                    files += 1
                    total += st.st_size
                    if files > MAX_TREE_FILES or total > MAX_TREE_BYTES:
                        raise ValueError("snapshot exceeds bounds")
                    fd = os.open(n, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)   # a swapped-in FIFO cannot block us
                    if not stat.S_ISREG(os.fstat(fd).st_mode):
                        os.close(fd)
                        raise ValueError(f"entry changed type while hashing: {r}")
                    with os.fdopen(fd, "rb") as fh:
                        fh_hash = hashlib.sha256(fh.read(MAX_TREE_BYTES + 1)).hexdigest()
                    h.update(b"F " + r.encode() + b" " + fh_hash.encode() + b"\n")
                else:
                    raise ValueError(f"refused non-regular entry: {r}")
        finally:
            os.close(dfd)
    return h.hexdigest()


def peer_cred(sock: socket.socket):
    """(pid, uid, gid) of the other end of a connected AF_UNIX socket, from the kernel (SO_PEERCRED), not from anything the peer sends."""
    return struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))


def read_line(sock: socket.socket, limit: int = MAX_LINE) -> bytes:
    """Read one newline-terminated line of at most `limit` bytes. Over the limit raises ValueError (the caller drops the connection)."""
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = sock.recv(limit + 1 - len(buf))
        if not chunk:
            raise ConnectionError("eof before newline")
        buf += chunk
        if len(buf) > limit:
            raise ValueError("line too long")
    return buf[:-1]


def atomic_write(path: str, data: bytes, mode: int = 0o600):
    """tmp + fsync + rename + fsync(dir): after a crash the file is either the old or the new content, never a mix."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, path)
    dfd = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
