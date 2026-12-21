"""WP-N (0.6.0): agent CLI presets, reply parsing and installer targets (matrix rows 8, 12, 45).
Every CLI here is tests/fixtures/v060/harness/fakecli.py behind a wrapper named like the vendor binary on a temporary PATH: no real vendor
CLI, no network, no login. Upstream reference (text only): cloudflare/security-audit-skill ff8913c delegate/run-agents.cjs,
diff-review/gate.cjs; commits 8c9881c, 1a5ad72, 0f8d276."""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from alharazin_security import orchestrate as O  # noqa: E402
from alharazin_security import unitreview as U  # noqa: E402

FIX = os.path.join(HERE, "fixtures", "orchestrator_app")
FAKE = os.path.join(HERE, "fixtures", "v060", "harness", "fakecli.py")
HOSTS = ("claude", "copilot", "agy", "gemini", "opencode", "codex")
REPLY = '<<<SDI-JSON\n{"units": [{"id": "U-1"}]}\nSDI-JSON>>>'


def jl(*evs):
    return "".join(json.dumps(e) + "\n" for e in evs)


class Parsers(unittest.TestCase):
    """The final reply of each CLI's output; refused, failed and unfinished runs give no reply."""

    def test_claude_result_event(self):
        ok = jl({"type": "system", "subtype": "init"}, {"type": "result", "subtype": "success", "is_error": False, "result": REPLY})
        self.assertEqual(U.reply_text(ok, "claude"), (REPLY, ""))
        self.assertEqual(U.reply_format(ok), "claude")
        t, why = U.reply_text(jl({"type": "result", "subtype": "success", "result": "", "stop_reason": "refusal"}), "claude")
        self.assertIsNone(t)
        self.assertTrue(why.startswith(O.REFUSED))
        self.assertIsNone(U.reply_text(jl({"type": "result", "subtype": "error_max_turns", "is_error": True}), "claude")[0])
        self.assertIsNone(U.reply_text(jl({"type": "assistant", "message": {}}), "claude")[0])    # no result event: did not finish

    def test_copilot_jsonl(self):
        base = [{"type": "assistant.turn_start", "data": {}}, {"type": "assistant.message", "data": {"messageId": "m", "content": REPLY}},
                {"type": "assistant.turn_end", "data": {}}, {"type": "result", "sessionId": "s", "exitCode": 0}]
        self.assertEqual(U.reply_text(jl(*base), "copilot"), (REPLY, ""))
        self.assertEqual(U.reply_format(jl(*base)), "copilot")
        deltas = [base[0], {"type": "assistant.message_delta", "data": {"messageId": "m", "deltaContent": REPLY[:7]}},
                  {"type": "assistant.message_delta", "data": {"messageId": "m", "deltaContent": REPLY[7:]}}, {"type": "session.idle", "data": {}}]
        self.assertEqual(U.reply_text(jl(*deltas), "copilot"), (REPLY, ""))
        chunks = [base[0], {"type": "assistant.message", "data": {"messageId": "a", "apiCallId": "c", "chunkCount": 2, "content": REPLY[:9]}},
                  {"type": "assistant.message", "data": {"messageId": "b", "apiCallId": "c", "chunkCount": 2, "content": REPLY[9:]}}, base[2]]
        self.assertEqual(U.reply_text(jl(*chunks), "copilot"), (REPLY, ""))
        pol = U.reply_text(jl(*base[:2], {"type": "session.error", "data": {"errorCode": "cyber_policy", "message": "x"}}), "copilot")
        self.assertIsNone(pol[0])
        self.assertTrue(pol[1].startswith(O.REFUSED))
        for bad in ([*base[:2], {"type": "session.error", "data": {"errorType": "network"}}],
                    [*base[:2], {"type": "abort", "data": {"reason": "user"}}],
                    [*base[:3], {"type": "result", "sessionId": "s", "exitCode": 1}],              # launcher ok, Copilot itself failed
                    base[:2],                                                                     # no turn_end/idle: did not finish
                    [base[0], {"type": "assistant.message", "data": {"messageId": "m", "content": REPLY, "toolRequests": [{"toolCallId": "t"}]}}, base[2]]):
            t, why = U.reply_text(jl(*bad), "copilot")
            self.assertIsNone(t, why)
            self.assertFalse(why.startswith(O.REFUSED), why)
        sub = [base[0], {"type": "assistant.message", "agentId": "sub", "data": {"messageId": "x", "content": "subagent text"}},
               {"type": "assistant.message", "data": {"messageId": "m", "content": REPLY}}, base[2]]
        self.assertEqual(U.reply_text(jl(*sub), "copilot")[0], REPLY)                            # a subagent's message is not the reply

    def test_opencode_events(self):
        ev = [{"type": "text", "sessionID": "s", "part": {"messageID": "m", "text": REPLY}}, {"type": "step_finish", "sessionID": "s", "part": {"reason": "stop"}}]
        self.assertEqual(U.reply_text(jl(*ev), "opencode"), (REPLY, ""))
        self.assertEqual(U.reply_format(jl(*ev)), "opencode")
        self.assertEqual(U.reply_text(jl(ev[0]), "opencode"), (REPLY, ""))                       # 2.x: no step_finish after the last text
        t, why = U.reply_text(jl(ev[0], {"type": "step_finish", "sessionID": "s", "part": {"reason": "content-filter"}}), "opencode")
        self.assertTrue(t is None and why.startswith(O.REFUSED))
        self.assertIsNone(U.reply_text(jl(ev[0], {"type": "step_finish", "sessionID": "s", "part": {"reason": "tool-calls"}}), "opencode")[0])
        self.assertIsNone(U.reply_text(jl(ev[0], {"type": "error", "sessionID": "s", "error": {"name": "APIError"}}), "opencode")[0])

    def test_agy_result_event(self):
        ok = jl({"event": "init"}, {"event": "result", "result": {"status": "SUCCESS", "response": REPLY}})
        self.assertEqual(U.reply_text(ok, "agy"), (REPLY, ""))
        self.assertEqual(U.reply_format(ok), "agy")
        t, why = U.reply_text(jl({"event": "result", "result": {"status": "FAILED", "error": "blocked by safety policy refusal"}}), "agy")
        self.assertTrue(t is None and why.startswith(O.REFUSED))
        self.assertIsNone(U.reply_text(jl({"event": "result", "result": {"status": "FAILED", "error": "boom"}}), "agy")[0])
        self.assertIn("permission denied", U.reply_text(jl({"event": "result", "result": {"status": "SUCCESS", "response": "",
                                                                                          "denied_actions": [{"action": "write_file"}]}}), "agy")[1])
        self.assertIsNone(U.reply_text(jl({"event": "init"}), "agy")[0])

    def test_six_phase_result_objects_are_never_events(self):
        """0f8d276: a hunter (`units`) or critic (`missing_units`) result object is a reply, never mistaken for an event."""
        for obj in ({"units": [], "type": "result", "subtype": "success"}, {"missing_units": [], "type": "text", "sessionID": "s"},
                    {"units": [], "type": "assistant.message", "data": {}}):
            raw = "<<<SDI-JSON\n" + json.dumps(obj) + "\nSDI-JSON>>>"
            self.assertEqual(U.reply_format(raw), "text")
            self.assertEqual(O.extract_json(U.reply_text(raw)[0]), obj)
        for field in ("units", "missing_units"):
            inner = '<<<SDI-JSON\n{"%s": [{"id": "U-1"}]}\nSDI-JSON>>>' % field
            for raw in (jl({"type": "result", "subtype": "success", "result": inner}),
                        jl({"event": "result", "result": {"status": "SUCCESS", "response": inner}})):
                self.assertEqual(O.extract_json(U.reply_text(raw)[0]), {field: [{"id": "U-1"}]})

    def test_plain_text_is_unchanged(self):
        self.assertEqual(U.reply_text("hello " + REPLY), ("hello " + REPLY, ""))


class Presets(unittest.TestCase):
    def test_command_construction(self):
        for name in U.PRESETS:
            ad = U.preset_adapter(name, model="m-1")
            self.assertEqual(os.path.basename(ad.argv[0]), name)
            self.assertIn("m-1", ad.argv)
            self.assertTrue(ad.keep_home)
            self.assertNotIn("{prompt_file}", " ".join(ad.argv))                   # the prompt is never on the command line
            self.assertEqual(ad.flags.startswith("unverified flags"), name != "codex")
        cl = U.preset_adapter("claude").argv
        self.assertIn("dontAsk", cl)
        self.assertIn("Bash", cl[cl.index("--disallowedTools") + 1].split(","))
        self.assertEqual(cl[cl.index("--tools") + 1], "Read,Grep,Glob")
        cp = U.preset_adapter("copilot").argv
        self.assertTrue({"--deny-tool=shell", "--deny-tool=write", "--deny-tool=url", "--available-tools=view,grep,rg,glob"} <= set(cp))
        ag = U.preset_adapter("agy").argv
        self.assertIn("--sandbox", ag)
        self.assertIn("write_file(*)", json.loads(ag[ag.index("--settings") + 1].replace("{workdir_json}", "/w"))["permissions"]["deny"])
        self.assertEqual(U.preset_adapter("gemini").argv[1:3], ["--approval-mode", "plan"])
        self.assertEqual(U.preset_adapter("codex", model="x").argv[:4], ["codex", "exec", "-m", "x"])

    def test_opencode_agent_config_denies_and_disables_user_mcp(self):
        cfgdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, cfgdir, True)
        os.makedirs(os.path.join(cfgdir, "opencode"))
        with open(os.path.join(cfgdir, "opencode", "opencode.json"), "w") as fh:
            fh.write('// comment\n{"mcp": {"aws": {"type": "local", "command": ["x"]}, "web": {"type": "remote", "url": "https://e.invalid"}}}')
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": cfgdir}):
            cfg = json.loads(U.preset_adapter("opencode").set_env["OPENCODE_CONFIG_CONTENT"])
        perm = cfg["agent"]["alharazin-reader"]["permission"]
        self.assertEqual(perm["*"], "deny")
        self.assertEqual({k for k, v in perm.items() if v == "allow"}, {"read", "glob", "grep", "list"})
        self.assertEqual({k: v["enabled"] for k, v in cfg["mcp"].items()}, {"aws": False, "web": False})

    def test_omp_is_host_dispatch_only_and_os_sandbox_is_codex_only(self):
        with self.assertRaisesRegex(ValueError, "host-dispatch"):
            U.preset_adapter("omp")
        with self.assertRaisesRegex(ValueError, "codex preset only"):
            U.preset_adapter("claude", isolation="os-sandbox")
        with self.assertRaises(ValueError):
            U.preset_adapter("nosuch")


class FakeCliRuns(unittest.TestCase):
    """End to end through U.execute: preset adapter -> fake CLI on PATH -> parser -> contract validation -> unit state."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(lambda: (subprocess.run(["chmod", "-R", "u+rwx", self.tmp]), shutil.rmtree(self.tmp, ignore_errors=True)))
        self.repo = os.path.join(self.tmp, "repo")
        shutil.copytree(FIX, self.repo)
        self.bin = os.path.join(self.tmp, "bin")
        os.mkdir(self.bin)
        self.log = os.path.join(self.tmp, "argv.jsonl")
        p = mock.patch.dict(os.environ, {"PATH": self.bin + os.pathsep + os.environ.get("PATH", ""), "XDG_CONFIG_HOME": os.path.join(self.tmp, "cfg")})
        p.start()
        self.addCleanup(p.stop)

    def run_host(self, host, mode, timeout=60):
        exe = os.path.join(self.bin, host)
        with open(exe, "w") as fh:
            fh.write(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE}" {host} {mode} "{self.log}" "$@"\n')
        os.chmod(exe, 0o755)
        out = os.path.join(self.tmp, f"out-{host}-{mode}")
        st = U.plan(self.repo, out, "quick")
        uid = next(u["id"] for u in st["units"] if u["state"] == "not_run")
        U.execute(st, "reviewer", U.preset_adapter(host, model="m-1"), parallel=1, only=[uid], timeout=timeout, out=out)
        return st, uid

    def last_call(self):
        with open(self.log) as fh:
            return json.loads(fh.read().splitlines()[-1])

    def test_ok_reply_is_parsed_and_prompt_is_on_stdin_only(self):
        for host in HOSTS:
            st, uid = self.run_host(host, "ok")
            self.assertEqual(st["results"][uid]["state"], U.CLEAN, (host, st["results"][uid]))
            call = self.last_call()
            self.assertGreater(call["stdin_len"], 1000, host)
            self.assertFalse(any(st["packets"][uid]["sha256"] in a or "UNTRUSTED-" in a for a in call["argv"]), host)
            self.assertFalse(any("{workdir" in a for a in call["argv"]), host)          # placeholders are filled per invocation
            if host == "claude":
                self.assertIn(f"Read(/{call['cwd']}/**)", call["argv"])                    # reads limited to the workspace copy
            if host == "agy":
                s = json.loads(call["argv"][call["argv"].index("--settings") + 1])
                self.assertEqual(s["permissions"]["allow"], [f"read_file({call['cwd']})"])
            if host == "opencode":
                self.assertEqual(json.loads(call["opencode_config"])["agent"]["alharazin-reader"]["permission"]["*"], "deny")
            if host == "copilot":
                self.assertEqual(call["copilot_auto_update"], "false")

    def test_copilot_deltas(self):
        st, uid = self.run_host("copilot", "deltas")
        self.assertEqual(st["results"][uid]["state"], U.CLEAN)

    def test_provider_refusal_is_refused_not_retried(self):
        for host in HOSTS:
            for mode in ("refusal", "textrefusal"):
                st, uid = self.run_host(host, mode)
                self.assertEqual(st["results"][uid]["state"], "refused", (host, mode, st["results"][uid]))
                self.assertTrue(st["results"][uid]["errors"][0].startswith(O.REFUSED))
                self.assertNotIn(uid, U.pending(st, "reviewer"))                         # never retried (and never rephrased)

    def test_error_nonzero_killed_abort_unfinished_give_no_reply(self):
        cases = [(h, m) for h in HOSTS for m in ("error", "nonzero", "killed")] + [("copilot", "abort")] + \
                [(h, "unfinished") for h in ("claude", "copilot", "opencode", "agy")]
        for host, mode in cases:
            st, uid = self.run_host(host, mode)
            r = st["results"][uid]
            self.assertEqual(r["state"], "failed", (host, mode, r))                      # a valid reply was printed for nonzero/killed
            self.assertEqual(r["candidates"], [])

    def test_hang_is_killed_at_the_time_limit(self):
        for host in ("claude", "copilot", "gemini"):
            st, uid = self.run_host(host, "hang", timeout=2)
            self.assertEqual(st["results"][uid]["state"], "timeout", host)


class Ingest(unittest.TestCase):
    """Host-dispatch: a raw reply saved as an event stream is read the same way; a refusal saved there is refused."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(lambda: (subprocess.run(["chmod", "-R", "u+rwx", self.tmp]), shutil.rmtree(self.tmp, ignore_errors=True)))
        self.repo = os.path.join(self.tmp, "repo")
        shutil.copytree(FIX, self.repo)
        self.out = os.path.join(self.tmp, "out")

    def ingest(self, make):
        st = U.plan(self.repo, self.out, "quick")
        uid = next(u["id"] for u in st["units"] if u["state"] == "not_run")
        st["units"] = [u if u["id"] == uid else dict(u, state="not_selected") for u in st["units"]]
        U.dispatch(st, self.out, "reviewer")
        pk = st["packets"][uid]
        good = "<<<SDI-JSON\n" + json.dumps({"unit_id": uid, "packet_sha256": pk["sha256"], "result": "no_candidate",
                                             "reviewed_paths": pk["context_files"], "candidates": [], "limitations": ""}) + "\nSDI-JSON>>>"
        with open(os.path.join(self.out, "dispatch", "reviewer", uid, "reply.txt"), "w") as fh:
            fh.write(make(good))
        U.ingest(st, self.out, "reviewer")
        return st["results"][uid]

    def test_streams(self):
        self.assertEqual(self.ingest(lambda g: jl({"type": "result", "subtype": "success", "is_error": False, "result": g}))["state"], U.CLEAN)
        self.assertEqual(self.ingest(lambda g: g)["state"], U.CLEAN)
        self.assertEqual(self.ingest(lambda g: jl({"type": "assistant.turn_start", "data": {}}, {"type": "assistant.message", "data": {"content": g}},
                                                  {"type": "session.error", "data": {"errorType": "policy"}}))["state"], "refused")
        self.assertEqual(self.ingest(lambda g: "I'm unable to assist with this request.")["state"], "refused")
        self.assertEqual(self.ingest(lambda g: jl({"type": "text", "sessionID": "s", "part": {"messageID": "m", "text": g}},
                                                  {"type": "step_finish", "sessionID": "s", "part": {"reason": "tool-calls"}}))["state"], "failed")


class Installer(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("inst_wpn", os.path.join(os.path.dirname(HERE), "skills", "install.py"))
        self.I = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.I)
        self.h = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.h, True)

    def test_omp_user_scope_only_and_agy_alias(self):
        got = self.I.install("omp", "user", self.h, self.h)
        self.assertEqual(sorted(os.path.relpath(g, self.h) for g in got), sorted(os.path.join(".omp", "agent", "skills", s) for s in self.I.SKILLS))
        self.assertEqual(len(self.I.uninstall("omp", "user", self.h, self.h)), 4)
        with self.assertRaises(SystemExit):
            self.I.install("omp", "project", self.h, self.h)
        for scope in ("user", "project"):
            self.assertEqual(self.I.plan("agy", scope, self.h, self.h), self.I.plan("antigravity", scope, self.h, self.h))
        for host, user in (("copilot", ".copilot/skills"), ("gemini", ".gemini/skills"), ("opencode", ".config/opencode/skills"),
                           ("cursor", ".cursor/skills"), ("antigravity", ".gemini/config/skills")):
            self.assertEqual(self.I.HOSTS[host][1], user)
        r = subprocess.run([sys.executable, os.path.join(os.path.dirname(HERE), "skills", "install.py"), "--agent", "agy", "--scope", "user",
                            "--home", self.h, "--dry-run"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(os.path.join(".gemini", "config", "skills", "alharazin-security"), r.stdout)


if __name__ == "__main__":
    unittest.main()
