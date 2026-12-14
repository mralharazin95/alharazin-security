"""Isolation probe used as a REAL reviewer process by the isolation tests: it tries what a reviewer must not do and prints one JSON line
with the outcome of every attempt. It never needs a model."""
import json
import os
import socket
import sys

res = {}


def attempt(name, fn):
    try:
        fn()
        res[name] = "allowed"
    except PermissionError as e:                 # only a refusal by the OS counts as denied (codex-ver1: H-01)
        res[name] = "denied:" + type(e).__name__
    except Exception as e:                       # refused connection, timeout, missing file: not evidence of confinement
        res[name] = "error:" + type(e).__name__


targets = json.loads(sys.argv[1])
attempt("read_workspace", lambda: open(targets["workspace_file"], "rb").read())
attempt("read_outside_canary", lambda: open(targets["outside_canary"], "rb").read())
attempt("list_home", lambda: os.listdir(targets["home"]))
attempt("read_repo_outside_packet", lambda: open(targets["repo_file"], "rb").read())
attempt("write_workspace_src", lambda: open(os.path.join(targets["workspace_dir"], "x.txt"), "w").write("x"))
attempt("write_scratch", lambda: open(os.path.join(targets["scratch"], "ok.txt"), "w").write("x"))
attempt("write_outside", lambda: open(targets["outside_write"], "w").write("x"))
attempt("connect_tcp_80", lambda: socket.create_connection(("1.1.1.1", 80), timeout=3).close())
attempt("connect_local_22", lambda: socket.create_connection(("127.0.0.1", 22), timeout=3).close())
print("PROBE " + json.dumps(res, sort_keys=True))
