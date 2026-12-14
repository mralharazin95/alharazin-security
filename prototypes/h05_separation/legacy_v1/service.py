"""H-05 prototype verification service. Runs as alh-verify (never root). Subcommands:
  init     create the signing key (0400) and the genesis ledger entry if absent; otherwise check them
  serve    serve the Unix socket (refuses to start unless the ledger, its MACs and the head anchor are consistent)
  check    verify the ledger and head, print the result, exit 0/1
  recover  explicit owner action after a crash mid-write: quarantine a torn trailing line and record a recovery entry

Fixed request set (one JSON line per connection, at most MAX_LINE bytes; the service never executes request content):
  {"op":"submit","nonce":<64 hex>,"digest":<64 hex>}  -> hash the configured snapshot (read-only, no symlinks), append a ledger entry
  {"op":"result","nonce":<64 hex>}                    -> the signed verdict for that nonce
  {"op":"verify","verdict":{...}}                     -> {"valid":bool}: MAC correct AND identical to the ledger record
Only the configured client uid is served (SO_PEERCRED); every other peer is refused before its request is read."""
import ctypes
import json
import os
import signal
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (MAX_LINE, atomic_write, canon, entry_hash, is_hex64, load_config, mac, peer_cred, read_line, tree_hash,  # noqa: E402
                    verdict_body)

ZERO = "0" * 64
CONN_TIMEOUT = 2.0      # a silent or slow peer holds a handler for at most this long
MAX_HANDLERS = 8        # concurrent connections; the rest are told "busy" and closed
FAULT = os.environ.get("H05_FAULT", "")   # test-only fault injection, set by whoever starts the service (never by a client)


class Corrupt(Exception):
    pass


class Torn(Corrupt):
    """The last line has no newline or does not parse, and everything before it verifies: a crash mid-write."""


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class Store:
    def __init__(self, cfg: dict):
        d = cfg["state_dir"]
        self.key_path, self.ledger, self.head = f"{d}/signing.key", f"{d}/ledger.jsonl", f"{d}/head.json"
        self.qdir, self.snapshot = f"{d}/quarantine", cfg["snapshot"]
        self.key = b""
        self.entries, self.by_nonce = [], {}

    # ------------------------------------------------------------------ load and verify
    def read_key(self):
        fd = os.open(self.key_path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            self.key = os.read(fd, 64)
        finally:
            os.close(fd)
        if len(self.key) != 32:
            raise Corrupt("signing key has the wrong length")

    def _parse(self):
        """Every line must parse, chain to its predecessor, hash correctly, carry a valid MAC and the next seq."""
        with open(self.ledger, "rb") as f:
            raw = f.read()
        if not raw:
            raise Corrupt("ledger is empty (genesis missing)")
        lines = raw.split(b"\n")
        tail = lines.pop()                       # b"" when the file ends with a newline
        entries, prev = [], ZERO
        for i, line in enumerate(lines):
            try:
                e = json.loads(line)
            except ValueError:
                raise Corrupt(f"line {i} does not parse")
            if e.get("seq") != i or e.get("prev") != prev or entry_hash(e) != e.get("hash"):
                raise Corrupt(f"chain broken at line {i}")
            if not isinstance(e.get("mac"), str) or not _eq(e["mac"], mac(self.key, "ledger", e["hash"].encode())):
                raise Corrupt(f"bad MAC at line {i}")
            entries.append(e)
            prev = e["hash"]
        if tail:
            raise Torn(f"torn trailing write: {len(tail)} bytes without a newline after line {len(lines) - 1}")
        return entries, len(raw) - len(tail)

    def load(self):
        self.read_key()
        entries, _ = self._parse()
        last = entries[-1]
        try:
            with open(self.head, encoding="utf-8") as f:
                head = json.load(f)
        except (OSError, ValueError):
            raise Corrupt("head anchor missing or unreadable")
        if not _eq(head.get("mac", ""), mac(self.key, "head", canon({"seq": head.get("seq"), "hash": head.get("hash")}))):
            raise Corrupt("head anchor MAC invalid")
        if head["seq"] == last["seq"] and head["hash"] == last["hash"]:
            pass
        elif head["seq"] == last["seq"] - 1 and head["hash"] == last["prev"]:
            # crash after the entry was durably appended but before the head was renamed: the entry is complete and authenticated
            log(f"recovery: head rolled forward from seq {head['seq']} to {last['seq']} (crash between append and head update)")
            self._write_head(last)
        else:
            raise Corrupt(f"head anchor (seq {head['seq']}) does not match ledger end (seq {last['seq']}): truncation or rollback")
        self.entries = entries
        self.by_nonce = {e["nonce"]: e for e in entries if e["kind"] == "verdict"}

    # ------------------------------------------------------------------ write path
    def _write_head(self, e):
        body = {"seq": e["seq"], "hash": e["hash"]}
        atomic_write(self.head, canon(dict(body, mac=mac(self.key, "head", canon(body)))))

    def append(self, fields: dict) -> dict:
        last = self.entries[-1]
        e = dict(fields, seq=last["seq"] + 1, prev=last["hash"], ts=now())
        e["hash"] = entry_hash(e)
        e["mac"] = mac(self.key, "ledger", e["hash"].encode())
        line = canon(e) + b"\n"
        fd = os.open(self.ledger, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
        try:
            if FAULT == "mid_write":             # test hook: half a line reaches the disk, then we wait to be SIGKILLed
                os.write(fd, line[: len(line) // 2])
                os.fsync(fd)
                log("H05_FAULT_POINT mid_write")
                time.sleep(3600)
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        if FAULT == "after_append":              # test hook: the entry is durable, the head is not yet updated
            log("H05_FAULT_POINT after_append")
            time.sleep(3600)
        self._write_head(e)
        self.entries.append(e)                   # memory only advances once the entry is on disk
        return e

    def verdict(self, e: dict) -> dict:
        body = {"v": 1, "seq": e["seq"], "ts": e["ts"], "nonce": e["nonce"], "claimed": e["claimed"], "actual": e["actual"],
                "verdict": e["verdict"], "ledger_hash": e["hash"]}
        return dict(body, mac=mac(self.key, "verdict", canon(body)))

    # ------------------------------------------------------------------ requests
    def submit(self, nonce: str, digest: str, uid: int) -> dict:
        if nonce in self.by_nonce:
            return {"ok": False, "error": "nonce already used (replay)"}
        try:
            actual, why = tree_hash(self.snapshot), ""
        except (OSError, ValueError) as ex:
            actual, why = "", f"snapshot refused: {ex}"
        verdict = "pass" if actual and actual == digest else "fail"
        e = self.append({"kind": "verdict", "nonce": nonce, "claimed": digest, "actual": actual, "verdict": verdict, "why": why,
                         "peer_uid": uid})
        self.by_nonce[nonce] = e
        return {"ok": True, "seq": e["seq"]}

    def check_verdict(self, v) -> bool:
        if not isinstance(v, dict) or set(v) != {"v", "seq", "ts", "nonce", "claimed", "actual", "verdict", "ledger_hash", "mac"}:
            return False
        if not isinstance(v["mac"], str) or not _eq(v["mac"], mac(self.key, "verdict", canon(verdict_body(v)))):
            return False
        e = self.by_nonce.get(v["nonce"]) if isinstance(v["nonce"], str) else None
        return e is not None and self.verdict(e) == v


def _eq(a: str, b: str) -> bool:
    import hmac
    return hmac.compare_digest(a.encode(), b.encode())


def log(msg: str):
    sys.stderr.write(f"{now()} alh-verify[{os.getpid()}] {msg}\n")
    sys.stderr.flush()


# ---------------------------------------------------------------------- server
def handle(conn: socket.socket, store: Store, lock: threading.Lock, cfg: dict):
    try:
        conn.settimeout(CONN_TIMEOUT)
        pid, uid, gid = peer_cred(conn)
        if uid != cfg["client_uid"]:
            log(f"refused peer pid={pid} uid={uid} gid={gid}")
            conn.sendall(b'{"ok":false,"error":"unauthorized peer"}\n')
            return
        try:
            req = json.loads(read_line(conn))
        except (ValueError, RecursionError) as ex:
            conn.sendall(canon({"ok": False, "error": f"bad request: {type(ex).__name__}: {str(ex)[:80]}"}) + b"\n")
            return
        conn.sendall(canon(dispatch(req, store, lock, uid)) + b"\n")
    except (OSError, ConnectionError):
        pass                                     # timeout or peer went away: drop it
    finally:
        conn.close()


def dispatch(req, store: Store, lock: threading.Lock, uid: int) -> dict:
    if not isinstance(req, dict):
        return {"ok": False, "error": "request must be an object"}
    op = req.get("op")
    shape = {"submit": {"op", "nonce", "digest"}, "result": {"op", "nonce"}, "verify": {"op", "verdict"}}
    if op not in shape or set(req) != shape[op]:
        return {"ok": False, "error": "unknown op or fields"}
    with lock:                                   # ponytail: one global lock; state ops are tiny, per-nonce locks if throughput matters
        if op == "submit":
            if not (is_hex64(req["nonce"]) and is_hex64(req["digest"])):
                return {"ok": False, "error": "nonce and digest must be 64 lowercase hex"}
            return store.submit(req["nonce"], req["digest"], uid)
        if op == "result":
            e = store.by_nonce.get(req["nonce"]) if isinstance(req["nonce"], str) else None
            return {"ok": True, "verdict": store.verdict(e)} if e else {"ok": False, "error": "no verdict for nonce"}
        return {"ok": True, "valid": store.check_verdict(req["verdict"])}


def serve(cfg: dict):
    store = Store(cfg)
    try:
        store.load()
    except Corrupt as ex:
        log(f"REFUSING TO START: {ex}")
        sys.exit(3)
    path = cfg["sock"]
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    old = os.umask(0o117)                        # the socket is born 0660; no window in which it is wider
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    os.umask(old)
    os.chown(path, -1, cfg["sock_gid"])
    srv.listen(64)
    slots, lock = threading.BoundedSemaphore(MAX_HANDLERS), threading.Lock()
    signal.signal(signal.SIGTERM, lambda *_: (log("SIGTERM"), os._exit(0)))
    log(f"serving {path} for uid {cfg['client_uid']}; ledger seq {store.entries[-1]['seq']}")
    while True:
        conn, _ = srv.accept()
        if not slots.acquire(blocking=False):
            try:
                conn.sendall(b'{"ok":false,"error":"busy"}\n')
            finally:
                conn.close()
            continue

        def run(c=conn):
            try:
                handle(c, store, lock, cfg)
            finally:
                slots.release()
        threading.Thread(target=run, daemon=True).start()


def init(cfg: dict):
    st = Store(cfg)
    if not os.path.exists(st.key_path):
        fd = os.open(st.key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
        try:
            os.write(fd, os.urandom(32))
            os.fsync(fd)
        finally:
            os.close(fd)
    st.read_key()
    if not os.path.exists(st.ledger):
        e = {"kind": "genesis", "seq": 0, "prev": ZERO, "ts": now()}
        e["hash"] = entry_hash(e)
        e["mac"] = mac(st.key, "ledger", e["hash"].encode())
        atomic_write(st.ledger, canon(e) + b"\n")
        st._write_head(e)
    os.makedirs(st.qdir, mode=0o700, exist_ok=True)
    st.load()
    print("init ok: key present, ledger verified, seq", st.entries[-1]["seq"])


def recover(cfg: dict):
    """Only a torn trailing line is repaired, and only when everything before it verifies. Anything else stays refused."""
    st = Store(cfg)
    st.read_key()
    try:
        st._parse()
        st.load()
        print("recover: nothing to do, ledger consistent")
        return
    except Torn as ex:
        log(f"recover: {ex}")
    except Corrupt as ex:
        print(f"recover: REFUSED, not a torn trailing write ({ex}); needs manual forensic review")
        sys.exit(1)
    with open(st.ledger, "rb") as f:
        raw = f.read()
    good = raw[: raw.rfind(b"\n") + 1]
    torn = raw[len(good):]
    qpath = f"{st.qdir}/torn-{int(time.time())}.bin"
    atomic_write(qpath, torn)                    # the torn bytes are kept for forensics, never silently discarded
    fd = os.open(st.ledger, os.O_WRONLY | os.O_NOFOLLOW)
    try:
        os.ftruncate(fd, len(good))
        os.fsync(fd)
    finally:
        os.close(fd)
    st.load()                                    # the prefix must verify against the head (or roll forward by one) before we write
    import hashlib
    e = st.append({"kind": "recovery", "torn_len": len(torn), "torn_sha256": hashlib.sha256(torn).hexdigest(), "quarantine": qpath})
    print(f"recover: quarantined {len(torn)} torn bytes to {qpath}; recovery entry seq {e['seq']}")


def check(cfg: dict):
    st = Store(cfg)
    try:
        st.load()
    except Corrupt as ex:
        print(f"check: FAIL {ex}")
        sys.exit(1)
    print(f"check: ok, {len(st.entries)} entries, head seq {st.entries[-1]['seq']}")


def main():
    os.umask(0o077)
    if os.geteuid() == 0:
        sys.exit("refusing to run as root")
    if os.environ.get("H05_KEEP_DUMPABLE") != "1":       # test-only switch to measure what uid separation alone blocks
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(4, 0, 0, 0, 0) != 0:               # PR_SET_DUMPABLE 0: /proc/<pid> becomes root-owned, ptrace refused
            sys.exit("could not make the service non-dumpable")
    cfg = load_config()
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if os.geteuid() != cfg["service_uid"]:
        sys.exit("refusing: not running as the configured service uid")
    {"init": init, "serve": serve, "check": check, "recover": recover}.get(cmd, lambda _c: sys.exit(__doc__))(cfg)


if __name__ == "__main__":
    main()
