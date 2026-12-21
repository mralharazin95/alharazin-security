"""Egress container entry: r17/egress_proxy.py (unchanged) on a Unix socket in a tmpfs, plus a TCP front on the internal network that only
relays bytes to that socket (uds_forward.pipe). All allow-listing, credential injection and budget enforcement stay in egress_proxy.

argv: POLICY LOG_PATH [PORT]. The policy's secret_file is a read-only mount only this container sees."""
import os, socket, sys, threading

sys.path.insert(0, "/r17")
import egress_proxy, uds_forward  # noqa: E402

SOCK = "/run/egress/egress.sock"


def main(policy, log_path, port="8080"):
    os.makedirs(os.path.dirname(SOCK), exist_ok=True)
    srv = egress_proxy.serve(policy, SOCK, log_path)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", int(port)))
    ls.listen(64)
    print("egress ready", flush=True)
    while True:
        try:
            c, _ = ls.accept()
        except OSError:
            continue
        u = socket.socket(socket.AF_UNIX)
        try:
            u.settimeout(10); u.connect(SOCK); u.settimeout(None)
        except OSError:
            for x in (c, u):
                x.close()
            continue
        for a, b in ((c, u), (u, c)):
            threading.Thread(target=uds_forward.pipe, args=(a, b), daemon=True).start()


if __name__ == "__main__":
    main(*sys.argv[1:4])
