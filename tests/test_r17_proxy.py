"""NEW-12 (TLS/SNI verification) and NEW-13 (consumption limits) for r17/egress_proxy.py.
Local fixtures only: a throwaway test CA generated with openssl, loopback TLS/HTTP servers, dummy credentials. No real provider, no network egress.
Does not need bubblewrap, so it runs everywhere openssl exists."""
import http.server, json, os, shutil, socket, ssl, subprocess, sys, tempfile, threading, time, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "r17"))
from alharazin_security import _io
import egress_proxy as EP

DUMMY = "dummy-provider-key-NOT-REAL"
HAVE_OPENSSL = shutil.which("openssl") is not None


def mk_ca(d):
    def sh(*a):
        subprocess.run(a, cwd=d, check=True, capture_output=True)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=r17 test CA", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    return sh


def mk_leaf(d, sh, name, san):
    _io.owrite("subjectAltName=" + san + "\nauthorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\nbasicConstraints=critical,CA:FALSE\n", os.path.join(d, name + ".ext"), "w")   # AKI: RFC 5280 leaf, required by VERIFY_X509_STRICT (Python >= 3.13)
    sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", name + ".key", "-out", name + ".csr", "-subj", "/CN=" + name)
    sh("openssl", "x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", name + ".pem", "-days", "2", "-extfile", name + ".ext")


class Up(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    seen = []

    def log_message(self, *a):
        pass

    def _do(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        Up.seen.append({"m": self.command, "p": self.path, "auth": self.headers.get("Authorization"), "host": self.headers.get("Host"), "n": len(body)})
        if self.path.startswith("/big"):
            out = b"x" * (3 << 20)
        elif self.path.startswith("/stream"):
            self.send_response(200); self.end_headers()
            for i in range(5):
                self.wfile.write(b"data: %d\n\n" % i); self.wfile.flush(); time.sleep(0.02)
            return
        elif self.path.startswith("/slowstream"):
            self.send_response(200); self.end_headers()
            for i in range(8):
                self.wfile.write(b"data: %d\n\n" % i); self.wfile.flush(); time.sleep(0.5)
            return
        elif self.path.startswith("/slow"):
            time.sleep(3); out = b"late"
        elif self.path.startswith("/redir"):
            self.send_response(302); self.send_header("Location", "http://127.0.0.1:1/"); self.send_header("Content-Length", "0"); self.end_headers(); return
        else:
            out = b"ok"
        self.send_response(200); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)

    do_GET = do_POST = do_PUT = do_DELETE = _do


def via_proxy(sock_path, raw, timeout=10):
    s = socket.socket(socket.AF_UNIX); s.settimeout(timeout)
    buf = b""
    try:
        s.connect(sock_path); s.sendall(raw)
        while True:
            c = s.recv(65536)
            if not c:
                break
            buf += c
    except socket.timeout:
        pass
    finally:
        s.close()
    head, _, body = buf.partition(b"\r\n\r\n")
    code = int(head.split()[1]) if head else 0
    return code, body


def burst(n, fn):
    """R17-CI-1: run fn() in n threads released together. Returns (results, errors). A thread that raises is an ERROR the test must see,
    never a silently missing result (the CI log of run 49014468302 showed EAGAIN in client threads while the tests still passed)."""
    out, errs, lock, gate = [], [], threading.Lock(), threading.Barrier(n)
    def run():
        try:
            gate.wait(10); r = fn()
            with lock:
                out.append(r)
        except BaseException as e:  # noqa: BLE001 - recorded and asserted by the caller
            with lock:
                errs.append(repr(e))
    ts = [threading.Thread(target=run) for _ in range(n)]
    [t.start() for t in ts]; [t.join(60) for t in ts]
    return out, errs


def req(method, path, body=b"", extra=""):
    return (f"{method} {path} HTTP/1.0\r\nContent-Length: {len(body)}\r\n{extra}\r\n").encode() + body


class Base(unittest.TestCase):
    limits = {}
    scheme = "http"
    upstream_extra = {}

    @classmethod
    def start_upstream(cls):
        Up.seen = []
        cls.up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Up)
        threading.Thread(target=cls.up.serve_forever, daemon=True).start()
        return cls.up.server_address[1]

    @classmethod
    def start_proxy(cls, base, extra=None, limits=None):
        sec = os.path.join(cls.tmp, "k"); _io.owrite(DUMMY, sec, "w")
        pol = os.path.join(cls.tmp, "pol.json")
        u = {"base": base, "allow_private": True, "secret_file": sec, "methods": ["GET", "POST"], "path_allow": [r"/v1/.*", r"/big", r"/stream", r"/slow", r"/slowstream", r"/redir"]}
        u.update(extra or {})
        _io.jdump({"limits": limits or {}, "upstreams": {"p": u}}, pol, "w")
        cls.sock = os.path.join(cls.tmp, "e.sock")
        cls.proxy = EP.serve(pol, cls.sock, os.path.join(cls.tmp, "e.log"))
        threading.Thread(target=cls.proxy.serve_forever, daemon=True).start()

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="r17p-")

    @classmethod
    def tearDownClass(cls):
        for a in ("proxy", "up"):
            if hasattr(cls, a):
                getattr(cls, a).shutdown(); getattr(cls, a).server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)


class Limits(Base):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        port = cls.start_upstream()
        cls.start_proxy(f"http://127.0.0.1:{port}", limits={"max_request_bytes": 1000, "max_response_bytes": 1 << 20, "read_timeout": 1,
                                                            "rate_per_minute": 1000, "max_concurrent": 2})

    def setUp(self):
        Up.seen.clear()

    def test_allowed_request_gets_injected_credential_and_agent_credential_is_dropped(self):
        c, b = via_proxy(self.sock, req("POST", "/p/v1/messages", b"{}", "Authorization: Bearer AGENT-OWN\r\nX-Api-Key: AGENT-KEY\r\nCookie: a=b\r\n"))
        self.assertEqual((c, b), (200, b"ok"))
        self.assertEqual(Up.seen[0]["auth"], "Bearer " + DUMMY)
        self.assertEqual(Up.seen[0]["host"], "127.0.0.1")

    def test_method_and_path_restrictions(self):
        for m, p in (("DELETE", "/p/v1/x"), ("PUT", "/p/v1/x"), ("GET", "/p/admin"), ("GET", "/p/v2/messages"), ("GET", "/p/v1/../admin"), ("GET", "/p/")):
            c, _ = via_proxy(self.sock, req(m, p))
            self.assertIn(c, (400, 403, 405), (m, p, c))
        self.assertEqual(Up.seen, [])

    def test_request_size_limit_and_malformed_content_length(self):
        self.assertEqual(via_proxy(self.sock, req("POST", "/p/v1/m", b"x" * 1001))[0], 413)
        for cl in ("-1", "+5", "0x10", "1e3", "5 5", "99999999999999999999", "abc", ""):
            raw = f"POST /p/v1/m HTTP/1.0\r\nContent-Length: {cl}\r\n\r\nhello".encode()
            c, _ = via_proxy(self.sock, raw)
            self.assertEqual(c, 400 if cl != "" else 400, cl)
        self.assertEqual(Up.seen, [])

    def test_chunked_and_duplicate_framing_rejected(self):
        c, _ = via_proxy(self.sock, b"POST /p/v1/m HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        self.assertEqual(c, 400)
        c, _ = via_proxy(self.sock, b"POST /p/v1/m HTTP/1.0\r\nContent-Length: 2\r\nContent-Length: 50\r\n\r\nab")
        self.assertEqual(c, 400)
        self.assertEqual(Up.seen, [])

    def test_truncated_body_is_rejected_not_forwarded(self):
        s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(self.sock)
        s.sendall(b"POST /p/v1/m HTTP/1.0\r\nContent-Length: 100\r\n\r\nshort"); s.shutdown(socket.SHUT_WR)
        data = s.recv(4096); s.close()
        self.assertTrue(data.startswith(b"HTTP/1.0 400") or data == b"")
        self.assertEqual(Up.seen, [])

    def test_slow_client_times_out(self):
        s = socket.socket(socket.AF_UNIX); s.settimeout(6); s.connect(self.sock)
        s.sendall(b"POST /p/v1/m HTTP/1.0\r\nContent-Length: 10\r\n\r\nab")   # never completes
        t0 = time.time()
        try:
            s.recv(100)
        except socket.timeout:
            self.fail("proxy did not time the slow client out")
        finally:
            s.close()
        self.assertLess(time.time() - t0, 5)
        self.assertEqual(Up.seen, [])

    def test_upstream_read_timeout_fails_closed(self):
        c, b = via_proxy(self.sock, req("GET", "/p/slow"))
        self.assertEqual(c, 502)

    def test_redirects_are_not_followed_or_relayed(self):
        c, b = via_proxy(self.sock, req("GET", "/p/redir"))
        self.assertEqual(c, 502); self.assertEqual(len(Up.seen), 1)

    def test_streaming_response_is_relayed(self):
        c, b = via_proxy(self.sock, req("GET", "/p/stream"))
        self.assertEqual(c, 200); self.assertIn(b"data: 4", b)

    def test_unknown_limit_key_or_missing_path_allow_fails_closed(self):
        for pol in ({"limits": {"bogus": 1}, "upstreams": {}}, {"limits": {"max_concurrent": 0}, "upstreams": {}}, {"limits": {"rate_per_minute": True}, "upstreams": {}},
                    {"upstreams": {"p": {"base": "http://127.0.0.1:9"}}}):
            p = os.path.join(self.tmp, "bad.json"); _io.jdump(pol, p, "w")
            with self.assertRaises(ValueError):
                EP.load_policy(p)


class Budgets(Base):
    def make(self, **lim):
        port = self.start_upstream()
        self.addCleanup(lambda s=self.up: (s.shutdown(), s.server_close()))
        self.start_proxy(f"http://127.0.0.1:{port}", limits=lim)
        self.addCleanup(self.proxy.shutdown)
        Up.seen.clear()

    @classmethod
    def setUpClass(cls):
        super().setUpClass()

    def test_total_request_count_cannot_be_exceeded_even_by_retrying(self):
        self.make(max_total_requests=3, rate_per_minute=1000)
        codes = [via_proxy(self.sock, req("GET", "/p/v1/x"))[0] for _ in range(8)]
        self.assertEqual(codes[:3], [200] * 3); self.assertEqual(set(codes[3:]), {429}); self.assertEqual(len(Up.seen), 3)

    def test_rate_limit(self):
        self.make(rate_per_minute=2, max_total_requests=100)
        codes = [via_proxy(self.sock, req("GET", "/p/v1/x"))[0] for _ in range(5)]
        self.assertEqual(codes, [200, 200, 429, 429, 429])

    def test_total_request_bytes_budget(self):
        self.make(max_total_request_bytes=100, max_request_bytes=60, rate_per_minute=1000)
        codes = [via_proxy(self.sock, req("POST", "/p/v1/x", b"y" * 50))[0] for _ in range(4)]
        self.assertEqual(codes[:2], [200, 200]); self.assertTrue(all(c in (413, 429) for c in codes[2:]), codes)

    def test_response_size_cap_cuts_the_stream(self):
        self.make(max_response_bytes=1000)
        c, b = via_proxy(self.sock, req("GET", "/p/big"))
        self.assertLessEqual(len(b), 1000); self.assertNotEqual(len(b), 3 << 20)

    def test_total_response_budget_exhausts(self):
        self.make(max_response_bytes=100, max_total_response_bytes=100, rate_per_minute=1000)
        self.assertEqual(via_proxy(self.sock, req("GET", "/p/v1/x"))[0], 200)
        for _ in range(3):
            via_proxy(self.sock, req("GET", "/p/v1/x"))
        self.assertLessEqual(self.proxy.budget.rs, 100)

    def test_wall_clock_budget_is_final(self):
        self.make(max_total_seconds=1, rate_per_minute=1000)
        time.sleep(1.2)
        self.assertEqual(via_proxy(self.sock, req("GET", "/p/v1/x"))[0], 429); self.assertEqual(Up.seen, [])

    def test_concurrency_cap(self):
        self.make(max_concurrent=2, rate_per_minute=1000, read_timeout=5, max_total_requests=100)
        out, errs = burst(6, lambda: via_proxy(self.sock, req("GET", "/p/slow"), timeout=8)[0])
        self.assertEqual(errs, []); self.assertEqual(len(out), 6)
        self.assertGreaterEqual(out.count(429), 4, out)
        self.assertLessEqual(len(Up.seen), 2)

    def test_budget_is_shared_across_connections_so_parallel_agents_cannot_bypass_it(self):
        self.make(max_total_requests=5, rate_per_minute=1000, max_concurrent=8)
        out, errs = burst(20, lambda: via_proxy(self.sock, req("GET", "/p/v1/x"))[0])
        self.assertEqual(errs, []); self.assertEqual(len(out), 20)                       # every agent got an HTTP answer, none was refused at connect()
        self.assertEqual(out.count(200), 5); self.assertEqual(out.count(429), 15); self.assertEqual(len(Up.seen), 5)


class StreamDeadline(Base):
    """RR-10: a slowly progressing upstream stream cannot hold a slot past the wall-clock budget."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        port = cls.start_upstream()
        cls.start_proxy(f"http://127.0.0.1:{port}", limits={"max_total_seconds": 1, "rate_per_minute": 1000, "read_timeout": 5})

    def test_stream_is_cut_when_the_wall_clock_budget_is_spent(self):
        t = time.time()
        code, body = via_proxy(self.sock, req("GET", "/p/slowstream"), timeout=10)
        self.assertEqual(code, 200)
        self.assertLess(time.time() - t, 3.5)                                            # the 8 x 0.5 s stream would take 4 s
        self.assertLess(body.count(b"data:"), 8)


class AcceptQueue(Base):
    """R17-CI-1 regression tests. Root cause: UServer kept socketserver's default listen backlog (5); on Linux a burst of parallel agents was refused
    at connect() with EAGAIN before reaching the budget, and each accepted connection spawned an unbounded handler thread."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        port = cls.start_upstream()
        cls.start_proxy(f"http://127.0.0.1:{port}", limits={"rate_per_minute": 100000, "max_concurrent": 4, "max_total_requests": 100000, "read_timeout": 2})

    def test_listen_backlog_is_not_the_default_five(self):
        self.assertGreaterEqual(EP.UServer.request_queue_size, 128)

    def test_burst_of_96_simultaneous_connections_all_get_an_http_answer(self):
        Up.seen.clear()
        out, errs = burst(96, lambda: via_proxy(self.sock, req("GET", "/p/v1/x"), timeout=20)[0])
        self.assertEqual(errs, []); self.assertEqual(len(out), 96)
        self.assertTrue(set(out) <= {200, 429, 503}, out)                                  # admitted, over the concurrency cap, or over the connection cap
        self.assertGreaterEqual(out.count(200), 1); self.assertEqual(len(Up.seen), out.count(200))
        self.assertEqual(self.proxy.budget.reqs, len(Up.seen))                          # accounting: one request counted per upstream call, none lost

    def test_connection_cap_fails_closed_with_a_bare_503_and_recovers(self):
        self.proxy.conn_slots = threading.BoundedSemaphore(8); self.addCleanup(setattr, self.proxy, "conn_slots", threading.BoundedSemaphore(EP.MAX_CONNECTIONS))
        idle = []
        for _ in range(8):                                                               # 8 silent clients hold every handler slot
            s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(self.sock); idle.append(s)
        time.sleep(0.3)
        before = len(Up.seen)
        try:
            got = via_proxy(self.sock, req("GET", "/p/v1/x"), timeout=5)
        except (BrokenPipeError, ConnectionResetError):
            got = "reset"                                                                # the proxy closed before our request was written
        self.assertIn(got, [(503, b""), "reset"])                                        # fail closed either way: no upstream call, no detail
        self.assertEqual(len(Up.seen), before)
        for s in idle:
            s.close()
        deadline = time.time() + 5
        while time.time() < deadline and via_proxy(self.sock, req("GET", "/p/v1/x"), timeout=5)[0] != 200:
            time.sleep(0.1)
        self.assertEqual(len(Up.seen), before + 1)                                       # slots were released: the proxy serves again
        with open(os.path.join(self.tmp, "e.log")) as f:
            self.assertIn("connection cap", f.read())

    def test_dripping_clients_cannot_hold_the_slots_past_the_request_deadline(self):
        # independent review (P1): 8 clients send one header byte at a time below the per-recv timeout; the whole-request deadline
        # (read_timeout = 2 s here) must free their slots so that a normal agent is served again
        self.proxy.conn_slots = threading.BoundedSemaphore(8); self.addCleanup(setattr, self.proxy, "conn_slots", threading.BoundedSemaphore(EP.MAX_CONNECTIONS))
        stop = threading.Event(); socks = []
        def drip():
            s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(self.sock); socks.append(s)
            try:
                while not stop.is_set():
                    s.sendall(b"G"); time.sleep(0.5)
            except OSError:
                pass                                                                     # disconnected by the deadline: expected
        ts = [threading.Thread(target=drip, daemon=True) for _ in range(8)]
        [t.start() for t in ts]; self.addCleanup(stop.set)
        time.sleep(3.5)                                                                  # past the 2 s deadline, still dripping
        Up.seen.clear()
        self.assertEqual(via_proxy(self.sock, req("GET", "/p/v1/x"), timeout=5)[0], 200)
        stop.set(); [t.join(5) for t in ts]; [s.close() for s in socks]

    def test_handler_threads_are_released_after_the_burst(self):
        base = threading.active_count()
        burst(40, lambda: via_proxy(self.sock, req("GET", "/p/v1/x"), timeout=20)[0])
        deadline = time.time() + 10
        while time.time() < deadline and threading.active_count() > base + 2:
            time.sleep(0.1)
        self.assertLessEqual(threading.active_count(), base + 2)


@unittest.skipUnless(HAVE_OPENSSL, "openssl not available: TLS tests NOT executed")
class TLS(Base):
    """Real TLS handshakes against loopback servers with a throwaway test CA. Proves hostname + SNI verification of the authorized name, while the TCP
    connection goes to the validated IP."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        sh = mk_ca(cls.tmp)
        mk_leaf(cls.tmp, sh, "good", "DNS:localhost")
        mk_leaf(cls.tmp, sh, "wrongname", "DNS:other.example")
        mk_leaf(cls.tmp, sh, "ipsan", "IP:127.0.0.1")
        cls.sni = []

    def tls_upstream(self, leaf):
        Up.seen.clear(); self.sni.clear()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Up)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(self.tmp, leaf + ".pem"), os.path.join(self.tmp, leaf + ".key"))
        ctx.sni_callback = lambda sock, name, c: self.sni.append(name)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda s=srv: (s.shutdown(), s.server_close()))
        return srv.server_address[1]

    def proxy_for(self, port, **extra):
        self.start_proxy(f"https://localhost:{port}", extra=extra, limits={"read_timeout": 5, "rate_per_minute": 1000})
        self.addCleanup(self.proxy.shutdown)

    def test_valid_cert_for_authorized_hostname_succeeds_and_sni_is_the_hostname_not_the_ip(self):
        port = self.tls_upstream("good")
        self.proxy_for(port, ca_file=os.path.join(self.tmp, "ca.pem"))
        c, b = via_proxy(self.sock, req("POST", "/p/v1/messages", b"{}"))
        self.assertEqual((c, b), (200, b"ok"))
        self.assertEqual(self.sni, ["localhost"])
        self.assertEqual(Up.seen[0]["auth"], "Bearer " + DUMMY)

    def test_certificate_for_a_different_hostname_is_rejected_and_nothing_reaches_the_upstream(self):
        port = self.tls_upstream("wrongname")
        self.proxy_for(port, ca_file=os.path.join(self.tmp, "ca.pem"))
        c, _ = via_proxy(self.sock, req("POST", "/p/v1/messages", b"{}"))
        self.assertEqual(c, 502); self.assertEqual(Up.seen, [])

    def test_ip_only_certificate_is_rejected_for_a_hostname_upstream(self):
        port = self.tls_upstream("ipsan")
        self.proxy_for(port, ca_file=os.path.join(self.tmp, "ca.pem"))
        self.assertEqual(via_proxy(self.sock, req("POST", "/p/v1/messages", b"{}"))[0], 502); self.assertEqual(Up.seen, [])

    def test_untrusted_ca_is_rejected(self):
        port = self.tls_upstream("good")
        self.proxy_for(port)                          # no ca_file: system trust store only, which does not contain the test CA
        self.assertEqual(via_proxy(self.sock, req("POST", "/p/v1/messages", b"{}"))[0], 502); self.assertEqual(Up.seen, [])

    def _last_log(self):
        with open(os.path.join(self.tmp, "e.log"), encoding="utf-8") as fh:
            return json.loads(fh.read().strip().splitlines()[-1])

    def test_tls_failure_reason_is_logged_for_the_operator_but_never_sent_to_the_client(self):
        # TLS-1: every TLS failure is a bare 502 for the client; the operator log says WHY (wrong name vs untrusted CA).
        port = self.tls_upstream("wrongname")
        self.proxy_for(port, ca_file=os.path.join(self.tmp, "ca.pem"))
        code, body = via_proxy(self.sock, req("POST", "/p/v1/messages", b"{}"))
        self.assertEqual((code, body), (502, b""))
        rec = self._last_log()
        self.assertEqual(rec["status"], 502); self.assertTrue(rec["reason"].startswith("tls_verify: "), rec)
        self.assertIn("hostname", rec["reason"].lower())
        port = self.tls_upstream("good")
        self.proxy_for(port)  # system trust store only: the test CA is unknown
        code, body = via_proxy(self.sock, req("POST", "/p/v1/messages", b"{}"))
        self.assertEqual((code, body), (502, b""))
        rec = self._last_log()
        self.assertTrue(rec["reason"].startswith("tls_verify: "), rec); self.assertNotIn("hostname", rec["reason"].lower())
        self.assertNotIn(DUMMY, json.dumps(rec))

    def test_the_credential_is_never_sent_when_verification_fails(self):
        port = self.tls_upstream("wrongname")
        self.proxy_for(port, ca_file=os.path.join(self.tmp, "ca.pem"))
        via_proxy(self.sock, req("POST", "/p/v1/messages", b"{}"))
        self.assertTrue(all(s["auth"] is None for s in Up.seen)); self.assertEqual(Up.seen, [])

    def test_verification_cannot_be_disabled_through_policy_or_context(self):
        ctx = EP.tls_context()
        self.assertTrue(ctx.check_hostname); self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
        src = _io.oread(EP.__file__)
        self.assertNotIn("CERT_NONE", src); self.assertNotIn("_create_unverified_context", src); self.assertNotIn("check_hostname = False", src)


if __name__ == "__main__":
    unittest.main()
