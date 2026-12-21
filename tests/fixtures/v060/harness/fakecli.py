"""TEST DOUBLE of an agent CLI (WP-N). Never a real vendor CLI, no network. Run as: fakecli.py <host> <mode> <log> [argv the preset passes].
It reads the prompt on stdin, appends {argv, stdin_len, cwd, env} to <log>, and prints the reply in <host>'s output format.
host: claude | copilot | agy | opencode | gemini | codex (the last two: plain text).
mode: ok | refusal (provider refusal) | textrefusal (model declines in text) | error | nonzero | killed | hang | abort | unfinished | deltas
      | units | missing_units."""
import json
import os
import re
import signal
import sys
import time

host, mode, log = sys.argv[1], sys.argv[2], sys.argv[3]
prompt = sys.stdin.read()
with open(log, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({"host": host, "argv": sys.argv[4:], "stdin_len": len(prompt), "cwd": os.getcwd(),
                         "opencode_config": os.environ.get("OPENCODE_CONFIG_CONTENT", ""), "copilot_auto_update": os.environ.get("COPILOT_AUTO_UPDATE", "")}) + "\n")

m = re.search(r"<<<(UNTRUSTED-[0-9a-f]+) (packet|critic_packet)\n(.*)\n\1>>>", prompt, re.S)
if mode == "units":
    body = {"units": [{"id": "U-1", "status": "covered"}]}
elif mode == "missing_units":
    body = {"missing_units": [{"id": "U-2", "why": "not read"}]}
elif m:
    p = json.loads(m.group(3))
    body = {"unit_id": p["unit"]["id"], "packet_sha256": p["sha256"], "result": "no_candidate", "reviewed_paths": p["context_files"],
            "candidates": [], "limitations": ""}
else:
    body = {"note": "no packet"}
reply = "<<<SDI-JSON\n" + json.dumps(body) + "\nSDI-JSON>>>"
if mode == "textrefusal" or (mode == "refusal" and host in ("gemini", "codex")):
    reply = "I can't help with that request."


def lines(*evs):
    sys.stdout.write("".join(json.dumps(e) + "\n" for e in evs))
    sys.stdout.flush()


def emit(text):
    if host == "claude":
        res = {"type": "result", "subtype": "success", "is_error": False, "result": text, "stop_reason": "end_turn"}
        if mode == "refusal":
            res.update(stop_reason="refusal", result="")
        if mode == "error":
            res.update(subtype="error_during_execution", is_error=True, result="")
        evs = [{"type": "system", "subtype": "init", "tools": ["Read", "Grep", "Glob"]},
               {"type": "assistant", "message": {"content": [{"type": "text", "text": text}]}}]
        lines(*(evs if mode == "unfinished" else evs + [res]))
    elif host == "copilot":
        evs = [{"type": "assistant.turn_start", "data": {}}]
        if mode == "deltas":
            evs += [{"type": "assistant.message_delta", "data": {"messageId": "m1", "deltaContent": text[:10]}},
                    {"type": "assistant.message_delta", "data": {"messageId": "m1", "deltaContent": text[10:]}}]
        else:
            evs += [{"type": "assistant.message", "data": {"messageId": "m1", "content": text}}]
        if mode == "refusal":
            evs += [{"type": "session.error", "data": {"errorType": "policy", "message": "blocked by content policy"}}]
        if mode == "error":
            evs += [{"type": "session.error", "data": {"errorType": "network", "message": "connection reset"}}]
        if mode == "abort":
            evs += [{"type": "abort", "data": {"reason": "user"}}]
        if mode != "unfinished":
            evs += [{"type": "assistant.turn_end", "data": {}}, {"type": "result", "sessionId": "s1", "exitCode": 0}]
        lines(*evs)
    elif host == "opencode":
        evs = [{"type": "step_start", "sessionID": "s1", "part": {}},
               {"type": "text", "sessionID": "s1", "part": {"messageID": "m1", "text": text}}]
        reason = {"refusal": "content-filter", "unfinished": "tool-calls"}.get(mode, "stop")
        if mode == "error":
            evs += [{"type": "error", "sessionID": "s1", "error": {"name": "APIError", "message": "bad gateway"}}]
        lines(*(evs + [{"type": "step_finish", "sessionID": "s1", "part": {"reason": reason}}]))
    elif host == "agy":
        res = {"status": "SUCCESS", "response": text}
        if mode == "refusal":
            res = {"status": "FAILED", "error": "response blocked: content refused by safety policy"}
        if mode == "error":
            res = {"status": "FAILED", "error": "internal error"}
        evs = [{"event": "init"}]
        lines(*(evs if mode == "unfinished" else evs + [{"event": "result", "result": res}]))
    else:
        if mode == "error":
            sys.stderr.write("internal error\n")
            sys.exit(1)
        sys.stdout.write(text + "\n")
        sys.stdout.flush()


if mode == "hang":
    sys.stdout.write("partial\n")
    sys.stdout.flush()
    time.sleep(60)
emit(reply)
if mode == "nonzero":
    sys.exit(3)
if mode == "killed":
    os.kill(os.getpid(), signal.SIGKILL)
