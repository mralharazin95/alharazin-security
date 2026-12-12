"""Gate self-test fixture: the tests pass, but the egress proxy's request handler crashes (socketserver catches it and prints a traceback).
The gate must reject it (exit 95)."""
import os, socket, sys, tempfile, threading, time, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "r17"))
import egress_proxy as EP


class T(unittest.TestCase):
    def test_a(self):
        d = tempfile.mkdtemp(); sock = os.path.join(d, "s")
        srv = EP.UServer(sock, type("Boom", (EP.Handler,), {"handle": lambda self: 1 / 0}), bind_and_activate=True)
        srv.conn_slots = threading.BoundedSemaphore(4)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        c = socket.socket(socket.AF_UNIX); c.connect(sock); c.sendall(b"GET / HTTP/1.0\r\n\r\n"); c.recv(10); c.close()
        time.sleep(0.3); srv.shutdown()

    def test_b(self):
        pass
