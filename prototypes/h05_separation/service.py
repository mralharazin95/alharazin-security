"""H-05 prototype verification service. Runs as alh-verify (never root). Subcommands:
  init     create the signing key (0400) and the genesis ledger entry if absent; otherwise check them
  serve    serve the Unix socket (refuses to start unless the ledger, its MACs and the head anchor are consistent)
  check    verify the ledger and head, print the result, exit 0/1 (read-only: never writes, review F7)
  recover  explicit owner action after a crash or write error: set aside whatever follows the longest verified prefix (torn line,
           duplicate seq after a lost head update, uncommitted garbage) into quarantine and record a recovery entry. Refused when any
           entry the head anchor committed is missing or altered.
Exit codes: 3 = refused to start (any inconsistency or unreadable state), 4 = fail-stop after a write error (review F2/F7).

Fixed request set (one JSON line per connection, at most MAX_LINE bytes; the service never executes request content):
  {"op":"submit","nonce":<64 hex>,"digest":<64 hex>}  -> hash the configured snapshot (read-only, descriptor walk, no links), append a
                                                         ledger entry
  {"op":"result","nonce":<64 hex>}                    -> the signed verdict for that nonce
  {"op":"verify","verdict":{...}}                     -> {"valid":bool}: MAC correct AND identical to the ledger record
Only the configured client uid is served (SO_PEERCRED); every other peer is refused before its request is read."""
import ctypes
import hashlib
import json
import os
import signal
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (atomic_write, canon, entry_hash, fsync_dir, is_hex64, load_config, mac, mac_eq, peer_cred, read_line,  # noqa: E402
                    tree_hash, verdict_body, write_all)

ZERO = "0" * 64
CONN_TIMEOUT = 2.0      # a silent or slow peer holds a handler for at most this long
MAX_HANDLERS = 8        # concurrent connections; the rest are told "busy" and closed
FAULT = os.environ.get("H05_FAULT", "")   # test-only fault injection, set by whoever starts the service (never by a client)
EXIT_REFUSED, EXIT_FAILSTOP = 3, 4


class Corrupt(Exception):
    pass


class Torn(Corrupt):
    """The ledger ends in bytes without a newline after a verified prefix: a crash mid-write."""


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def log(msg: str):
    sys.stderr.write(f"{now()} alh-verify[{os.getpid()}] {msg}\n")
    sys.stderr.flush()


def fail_stop(msg: str):
    log(f"STOPPING (fail-stop, exit {EXIT_FAILSTOP}): {msg}")
    os._exit(EXIT_FAILSTOP)


class Store:
    def __init__(self, cfg: dict):
        d = cfg["state_dir"]
        self.key_path, self.ledger, self.head = f"{d}/signing.key", f"{d}/ledger.jsonl", f"{d}/head.json"
        self.qdir, self.snapshot = f"{d}/quarantine", cfg["snapshot"]
        self.key = b""
        self.entries, self.by_nonce, self.note = [], {}, ""

    # ------------------------------------------------------------------ load and verify
    def read_key(self):
        fd = os.open(self.key_path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            self.key = os.read(fd, 64)
        finally:
            os.close(fd)
        if len(self.key) != 32:
            raise Corrupt("signing key has the wrong length")

    def scan(self):
        """Longest verified prefix of the ledger: (entries, prefix_len, rest_bytes, why). Every entry must be a JSON object that parses,
        chains to its predecessor, hashes correctly, carries a valid MAC and the next seq. `rest` is whatever follows the prefix."""
        fd = os.open(self.ledger, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            parts = []
            while True:
                c = os.read(fd, 1 << 20)
                if not c:
                    break
                parts.append(c)
        finally:
            os.close(fd)
        raw = b"".join(parts)
        entries, prev, pos = [], ZERO, 0
        while pos < len(raw):
            i, nl = len(entries), raw.find(b"\n", pos)
            if nl < 0:
                return entries, pos, raw[pos:], f"torn trailing write: {len(raw) - pos} bytes without a newline after line {i - 1}"
            try:
                e = json.loads(raw[pos:nl])
            except (ValueError, RecursionError):
                return entries, pos, raw[pos:], f"line {i} does not parse"
            if not isinstance(e, dict) or e.get("seq") != i or e.get("prev") != prev or not is_hex64(e.get("hash")) \
                    or entry_hash(e) != e["hash"]:
                return entries, pos, raw[pos:], f"chain broken at line {i}"
            if not mac_eq(e.get("mac"), mac(self.key, "ledger", e["hash"].encode())):
                return entries, pos, raw[pos:], f"bad MAC at line {i}"
            entries.append(e)
            prev, pos = e["hash"], nl + 1
        return entries, pos, b"", ""

    def read_head(self) -> dict:
        try:
            with open(self.head, "rb") as f:
                head = json.loads(f.read(4096))
        except (OSError, ValueError):
            raise Corrupt("head anchor missing or unreadable")
        if not isinstance(head, dict) or type(head.get("seq")) is not int or not is_hex64(head.get("hash")) or \
                not mac_eq(head.get("mac"), mac(self.key, "head", canon({"seq": head["seq"], "hash": head["hash"]}))):
            raise Corrupt("head anchor malformed or MAC invalid")
        return head

    def load(self, write: bool = True):
        """Verify everything. With write=False (check) nothing is written; a pending head roll-forward is only reported."""
        self.read_key()
        entries, _, rest, why = self.scan()
        if rest or not entries:
            raise (Torn if why.startswith("torn") else Corrupt)(why or "ledger is empty (genesis missing)")
        head, last = self.read_head(), entries[-1]
        self.note = ""
        if head["seq"] == last["seq"] and head["hash"] == last["hash"]:
            pass
        elif head["seq"] == last["seq"] - 1 and head["hash"] == last["prev"]:
            # crash or write error after the entry was durably appended but before the head was renamed: the entry is complete and MAC'd
            self.note = f"head behind by one (seq {head['seq']} -> {last['seq']})"
            if write:
                self._write_head(last)           # raises on failure: serve() then refuses (exit 3); logged only once durable
                log(f"recovery: head rolled forward from seq {head['seq']} to {last['seq']} (crash between append and head update)")
        else:
            raise Corrupt(f"head anchor (seq {head['seq']}) does not match ledger end (seq {last['seq']}): truncation or rollback")
        self.entries = entries
        self.by_nonce = {e["nonce"]: e for e in entries if e.get("kind") == "verdict"}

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
        try:
            fd = os.open(self.ledger, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
            try:
                if FAULT == "mid_write":         # test hook: half a line reaches the disk, then we wait to be SIGKILLed
                    write_all(fd, line[: len(line) // 2])
                    os.fsync(fd)
                    log("H05_FAULT_POINT mid_write")
                    time.sleep(3600)
                write_all(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
            if FAULT == "after_append":          # test hook: the entry is durable, the head is not yet updated
                log("H05_FAULT_POINT after_append")
                time.sleep(3600)
            self._write_head(e)
        except OSError as ex:
            # review F2: disk and memory may now disagree (an entry may be durable without its head). Never keep serving from a state
            # we cannot vouch for: stop; the next start re-verifies from disk (roll forward by one, or refuse and require recover).
            fail_stop(f"ledger/head write failed at seq {e['seq']}: {ex}")
        self.entries.append(e)                   # memory only advances once entry and head are on disk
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
        except (OSError, ValueError) as ex:      # TreeError is a ValueError: any unreadable/oversized/linked entry refuses the whole tree
            actual, why = "", f"snapshot refused: {ex}"
        verdict = "pass" if actual and actual == digest else "fail"
        e = self.append({"kind": "verdict", "nonce": nonce, "claimed": digest, "actual": actual, "verdict": verdict, "why": why,
                         "peer_uid": uid})
        self.by_nonce[nonce] = e
        return {"ok": True, "seq": e["seq"]}

    def check_verdict(self, v) -> bool:
        """Strict shape and type checks before any hashing (review F6): hostile input returns False, never raises."""
        if not isinstance(v, dict) or set(v) != {"v", "seq", "ts", "nonce", "claimed", "actual", "verdict", "ledger_hash", "mac"}:
            return False
        if v["v"] != 1 or type(v["seq"]) is not int or not (isinstance(v["ts"], str) and v["ts"].isascii() and len(v["ts"]) <= 40):
            return False
        if not all(is_hex64(v[k]) for k in ("nonce", "claimed", "ledger_hash")) or not (v["actual"] == "" or is_hex64(v["actual"])):
            return False
        if v["verdict"] not in ("pass", "fail") or not mac_eq(v["mac"], mac(self.key, "verdict", canon(verdict_body(v)))):
            return False
        e = self.by_nonce.get(v["nonce"])
        return e is not None and self.verdict(e) == v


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
    except (OSError, ConnectionError) as ex:     # timeout or peer went away: logged, not hidden (review F2)
        log(f"connection dropped: {type(ex).__name__}: {str(ex)[:120]}")
    except Exception as ex:                      # never let hostile input kill a handler silently (review F6)
        log(f"handler error: {type(ex).__name__}")
    finally:
        conn.close()


def dispatch(req, store: Store, lock: threading.Lock, uid: int) -> dict:
    try:
        return _dispatch(req, store, lock, uid)
    except Exception as ex:                      # typed error to the client; a write error never gets here (fail_stop exits first)
        log(f"request error: {type(ex).__name__}: {str(ex)[:120]}")
        return {"ok": False, "error": f"internal error: {type(ex).__name__}"}


def _dispatch(req, store: Store, lock: threading.Lock, uid: int) -> dict:
    if not isinstance(req, dict):
        return {"ok": False, "error": "request must be an object"}
    op = req.get("op")
    shape = {"submit": {"op", "nonce", "digest"}, "result": {"op", "nonce"}, "verify": {"op", "verdict"}}
    if not isinstance(op, str) or op not in shape or set(req) != shape[op]:
        return {"ok": False, "error": "unknown op or fields"}
    with lock:                                   # ponytail: one global lock; state ops are tiny, per-nonce locks if throughput matters
        if op == "submit":
            if not (is_hex64(req["nonce"]) and is_hex64(req["digest"])):
                return {"ok": False, "error": "nonce and digest must be 64 lowercase hex"}
            return store.submit(req["nonce"], req["digest"], uid)
        if op == "result":
            e = store.by_nonce.get(req["nonce"]) if is_hex64(req["nonce"]) else None
            return {"ok": True, "verdict": store.verdict(e)} if e else {"ok": False, "error": "no verdict for nonce"}
        return {"ok": True, "valid": store.check_verdict(req["verdict"])}


def serve(cfg: dict):
    store = Store(cfg)
    try:
        store.load()
    except Exception as ex:                      # any inconsistency or unreadable/unwritable state: refuse with 3, never crash-loop (F7)
        log(f"REFUSING TO START: {ex if isinstance(ex, Corrupt) else type(ex).__name__ + ': ' + str(ex)}")
        sys.exit(EXIT_REFUSED)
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
            write_all(fd, os.urandom(32))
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
    """Repairs only what lies BEYOND the committed head: the longest verified prefix must end at the head anchor or one entry after it
    (a durable entry whose head update was lost). Whatever follows that prefix (torn line, a duplicate seq written after a lost head
    update by the pre-fix service, garbage) is moved to quarantine with its sha256 and recorded in a recovery entry, never accepted
    silently. If any committed entry is missing or altered, recover refuses: that needs forensic review, not repair."""
    st = Store(cfg)
    try:
        st.read_key()
        entries, plen, rest, why = st.scan()
        head = st.read_head()
    except (Corrupt, OSError) as ex:
        print(f"recover: REFUSED ({ex}); needs manual forensic review")
        sys.exit(1)
    last = entries[-1] if entries else None
    committed_intact = last is not None and (
        (head["seq"] == last["seq"] and head["hash"] == last["hash"]) or
        (head["seq"] == last["seq"] - 1 and head["hash"] == last["prev"]))
    if not committed_intact:
        print(f"recover: REFUSED: committed entries (head seq {head['seq']}) are not intact ({why or 'ledger ends before the head'}); "
              "needs manual forensic review")
        sys.exit(1)
    if not rest:
        st.load()                                # at most rolls the head forward by one (logged)
        print(f"recover: nothing to set aside, ledger consistent{' (' + st.note + ', rolled forward)' if st.note else ''}")
        return
    qpath = f"{st.qdir}/set-aside-{time.time_ns()}-{os.getpid()}.bin"
    fd = os.open(qpath, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)   # unique name, never overwrites (F7)
    try:
        write_all(fd, rest)
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(st.qdir)
    fd = os.open(st.ledger, os.O_WRONLY | os.O_NOFOLLOW)
    try:
        os.ftruncate(fd, plen)
        os.fsync(fd)
    finally:
        os.close(fd)
    st.load()                                    # the prefix must verify against the head (or roll forward by one) before we write
    e = st.append({"kind": "recovery", "reason": why, "set_aside_len": len(rest), "set_aside_sha256": hashlib.sha256(rest).hexdigest(),
                   "quarantine": qpath})
    print(f"recover: set aside {len(rest)} bytes ({why}) to {qpath}; recovery entry seq {e['seq']}")


def check(cfg: dict):
    st = Store(cfg)
    try:
        st.load(write=False)
    except Exception as ex:
        print(f"check: FAIL {ex}")
        sys.exit(1)
    print(f"check: ok, {len(st.entries)} entries, ledger end seq {st.entries[-1]['seq']}{'; ' + st.note if st.note else ''}")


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
