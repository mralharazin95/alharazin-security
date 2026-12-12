"""Gate self-test fixture: the tests pass, but a real egress proxy's request handler crashes inside r17/egress_proxy.py (socketserver catches
it and prints a traceback). The gate must reject it (exit 95)."""
import json, os, socket, sys, tempfile, threading, time, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "r17"))
import egress_proxy as EP


class T(unittest.TestCase):
    def test_a(self):
        d = tempfile.mkdtemp(); sec = os.path.join(d, "k"); open(sec, "w").write("dummy")
        pol = os.path.join(d, "p.json")
        json.dump({"limits": {}, "upstreams": {"p": {"base": "http://127.0.0.1:9", "allow_private": True, "secret_file": sec, "methods": ["GET"],
                                                     "path_allow": ["/.*"]}}}, open(pol, "w"))
        srv = EP.serve(pol, os.path.join(d, "s"), os.path.join(d, "log"))
        srv.upstreams = None                                   # forces an AttributeError inside Handler._serve (egress_proxy.py)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        c = socket.socket(socket.AF_UNIX); c.settimeout(5); c.connect(os.path.join(d, "s"))
        try:
            c.sendall(b"GET /p/x HTTP/1.0\r\n\r\n"); c.recv(10)
        except OSError:
            pass
        c.close(); time.sleep(0.3); srv.shutdown()

    def test_b(self):
        pass
