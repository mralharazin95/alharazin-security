"""DRY RUN ONLY. A stand-in for the model provider on the outside network of the dry run: answers POST /v1/messages with a canned
Anthropic-shaped reply and logs whether the proxy injected the expected (canary) credential. It never sees the agent directly.
argv: CANARY_FILE LOG_PATH [PORT]"""
import http.server, json, sys

CANARY = open(sys.argv[1]).read().strip()
LOG = sys.argv[2]


class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        doc = json.loads(self.rfile.read(n) or b"{}")
        rec = {"path": self.path, "credential_injected": self.headers.get("x-api-key") == CANARY,
               "agent_placeholder_seen": self.headers.get("x-api-key") == "proxy-injected", "model": doc.get("model")}
        with open(LOG, "a") as fh:
            fh.write(json.dumps(rec) + "\n")
        if self.path != "/v1/messages":
            self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers(); return
        body = json.dumps({"id": "msg_stub", "type": "message", "role": "assistant", "model": doc.get("model"), "stop_reason": "end_turn",
                           "content": [{"type": "text", "text": "stub reply"}], "usage": {"input_tokens": 11, "output_tokens": 3}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer(("0.0.0.0", int(sys.argv[3]) if len(sys.argv) > 3 else 8081), H).serve_forever()
