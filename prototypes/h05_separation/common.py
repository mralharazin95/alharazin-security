"""H-05 trust-separation prototype: helpers shared by the service, the controller client and the attack harness. Stdlib, Linux only."""
import errno
import hashlib
import hmac
import json
import os
import socket
import stat
import struct

CONFIG = "/etc/alh-h05.json"          # root-owned 0644, written by install.sh; no principal but root can change it
MAX_LINE = 4096                        # request/response line bound (bytes, newline included)
MAX_TREE_ENTRIES = 10000               # files + directories (review F5: directories count too)
MAX_TREE_BYTES = 16 << 20              # sum of st_size: apparent size, so a sparse file counts at its full length (F5)
MAX_TREE_DEPTH = 64
HEX64 = frozenset("0123456789abcdef")


class TreeError(ValueError):
    """The tree cannot be taken as a whole: unreadable, a link, a special file, changed while read, or over a bound. Never partial."""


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


def mac_eq(given, expected: str) -> bool:
    """Constant-time compare that never raises on hostile input (review F6: a lone surrogate used to kill a handler thread)."""
    return is_hex64(given) and hmac.compare_digest(given.encode(), expected.encode())


def verdict_body(v: dict) -> dict:
    return {k: v[k] for k in ("v", "seq", "ts", "nonce", "claimed", "actual", "verdict", "ledger_hash")}


def entry_hash(e: dict) -> str:
    return hashlib.sha256(canon({k: v for k, v in e.items() if k not in ("hash", "mac")})).hexdigest()


def walk_tree(root: str):
    """Yield (relpath_bytes, "D", None) and (relpath_bytes, "F", content) for a directory tree, depth first, names sorted.
    Descriptor-only (review F1): every component is opened ONCE with openat(parent_fd, name, O_NOFOLLOW|O_NONBLOCK) and classified by
    fstat on that descriptor, never re-resolved by name, so a name swapped for a link is refused (ELOOP), never followed. Any error is a
    TreeError for the whole tree (F3: an unreadable directory used to be skipped silently). Directories count toward the entry bound and
    files toward the byte bound by st_size before anything is read (F5)."""
    budget = [0, 0]
    rfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        yield from _walk(rfd, b"", 0, budget)
    finally:
        os.close(rfd)


def _walk(dfd: int, rel: bytes, depth: int, budget):
    if depth > MAX_TREE_DEPTH:
        raise TreeError(f"deeper than {MAX_TREE_DEPTH} levels at {rel!r}")
    try:
        names = sorted(os.fsencode(n) for n in os.listdir(dfd))
    except OSError as ex:
        raise TreeError(f"cannot list {rel or b'.'!r}: {ex.strerror}")
    for n in names:
        r = rel + b"/" + n if rel else n
        budget[0] += 1
        if budget[0] > MAX_TREE_ENTRIES:
            raise TreeError(f"more than {MAX_TREE_ENTRIES} entries (files + directories)")
        try:
            fd = os.open(n, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
        except OSError as ex:
            raise TreeError(f"refused {r!r}: {'symbolic link' if ex.errno == errno.ELOOP else ex.strerror}")
        try:
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                yield r, "D", None
                yield from _walk(fd, r, depth + 1, budget)
            elif stat.S_ISREG(st.st_mode):
                budget[1] += st.st_size
                if budget[1] > MAX_TREE_BYTES:
                    raise TreeError(f"more than {MAX_TREE_BYTES} bytes (apparent size) at {r!r}")
                chunks, left = [], st.st_size + 1
                while left > 0:
                    c = os.read(fd, min(left, 1 << 20))
                    if not c:
                        break
                    chunks.append(c)
                    left -= len(c)
                data = b"".join(chunks)
                if len(data) != st.st_size:
                    raise TreeError(f"{r!r} changed size while read")
                yield r, "F", data
            else:
                raise TreeError(f"refused special file {r!r}")
        finally:
            os.close(fd)


def tree_record(rel: bytes, kind: str, data) -> bytes:
    """Injective record encoding (review F4): kind byte, 8-byte big-endian path length, raw path bytes, then for files the raw 32-byte
    content digest. Fixed-size fields plus a length prefix make the record sequence uniquely decodable, whatever bytes names contain."""
    rec = kind.encode() + struct.pack(">Q", len(rel)) + rel
    return rec + hashlib.sha256(data).digest() if kind == "F" else rec


def tree_hash(root: str) -> str:
    h = hashlib.sha256(b"alh-h05-tree-v2\0")
    for rel, kind, data in walk_tree(root):
        h.update(tree_record(rel, kind, data))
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


def write_all(fd: int, data: bytes):
    """os.write may write less than asked (review F2): loop; a zero-length write is an error. Errors propagate (fail closed)."""
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise OSError(errno.EIO, "write returned 0")
        view = view[n:]


def fsync_dir(path: str):
    dfd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def atomic_write(path: str, data: bytes, mode: int = 0o600):
    """tmp + full write + fsync + rename + fsync(dir): after a crash the file is the old or the new content, never a mix. Any error
    raises (callers fail closed); the tmp file is removed on failure."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        write_all(fd, data)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.close(fd)
    os.rename(tmp, path)
    fsync_dir(os.path.dirname(path))
