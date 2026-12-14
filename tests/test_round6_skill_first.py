"""Round 6: skill-first packaging, doctor readiness and install behaviour. These are STRUCTURAL and ENGINE-LEVEL tests.
They do NOT run Claude Code or Codex, so they cannot show that a host agent picks the skill from a sentence or follows it: that is owner-run
(docs/native/ROUND6_OWNER_PROTOCOL.md). Platform coverage: Linux executed here; macOS paths are exercised through the `system` parameter
and path logic only, not on a Mac."""
import json, os, re, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "skills"))
from alharazin_security import _io, doctor, cli
import install as I
import tests.fake_docker as FD

SKILLS = os.path.join(ROOT, "skills")


def frontmatter(path):
    t = _io.oread(path, encoding="utf-8")
    m = re.match(r"---\n(.*?)\n---\n", t, re.S)
    assert m, path
    return dict(l.split(": ", 1) for l in m.group(1).split("\n") if ": " in l), t


class Packaging(unittest.TestCase):
    def test_plugin_manifest_and_marketplace_are_valid_json_with_required_name(self):
        pm = _io.jload(os.path.join(ROOT, ".claude-plugin", "plugin.json"), encoding="utf-8")
        self.assertEqual(pm["name"], "alharazin-security"); self.assertRegex(pm["name"], r"^[a-z0-9-]+$")
        mk = _io.jload(os.path.join(ROOT, ".claude-plugin", "marketplace.json"), encoding="utf-8")
        self.assertEqual(mk["plugins"][0]["name"], pm["name"]); self.assertEqual(mk["plugins"][0]["source"], "./")

    def test_every_version_source_states_the_same_release(self):
        # __version__ is the source of truth (PEP 440, e.g. 0.5.0rc1); plugin manifests carry its SemVer form (0.5.0-rc.1)
        from alharazin_security import __version__ as v, auditemit
        m = re.fullmatch(r"(\d+\.\d+\.\d+)(?:rc(\d+))?", v)
        self.assertTrue(m, v)
        semver = m.group(1) + (f"-rc.{m.group(2)}" if m.group(2) else "")
        self.assertIn(f'\nversion = "{v}"\n', _io.oread(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8"))
        self.assertEqual(auditemit.VERSION, v)
        ef = _io.oread(os.path.join(SKILLS, "alharazin-security-audit", "scripts", "emit_findings.py"), encoding="utf-8")
        self.assertEqual(re.search(r'^VERSION = "([^"]+)"', ef, re.M).group(1), v)    # standalone script: cannot import the package
        for d in (".claude-plugin", ".codex-plugin"):
            self.assertEqual(_io.jload(os.path.join(ROOT, d, "plugin.json"), encoding="utf-8")["version"], semver, d)

    def test_every_skill_has_matching_name_and_a_trigger_description(self):
        for n in I.SKILLS:
            fm, _ = frontmatter(os.path.join(SKILLS, n, "SKILL.md"))
            self.assertEqual(fm["name"], n); self.assertGreater(len(fm["description"]), 60)

    def test_entry_skill_discovers_the_requested_sentences(self):
        fm, body = frontmatter(os.path.join(SKILLS, "alharazin-security", "SKILL.md"))
        d = fm["description"].lower()
        for phrase in ("audit", "security assessment", "owasp", "verify", "fix", "regressions", "security report", "ready to deploy"):
            self.assertIn(phrase, d, phrase)

    def test_skills_only_reference_real_commands_and_real_skills(self):
        subs = set(re.search(r"\{([^}]*)\}", cli.argparse.ArgumentParser.format_help(_parser())).group(1).split(","))
        for n in I.SKILLS:
            t = _io.oread(os.path.join(SKILLS, n, "SKILL.md"), encoding="utf-8")
            for m in re.finditer(r"`alharazin-security ([a-z][a-z-]+)", t):
                if m.group(1) in ("is", "manual"):
                    continue
                self.assertIn(m.group(1), subs, (n, m.group(1)))
            for m in re.finditer(r"`(sdi-[a-z-]+)` skill", t):
                self.assertTrue(os.path.isdir(os.path.join(SKILLS, m.group(1))), (n, m.group(1)))

    def test_entry_skill_keeps_the_hard_rules(self):
        t = _io.oread(os.path.join(SKILLS, "alharazin-security", "SKILL.md"), encoding="utf-8").lower()
        for must in ("read-only", "explicit", "never merge, push, deploy", "never say a project is secure", "do not try another route",
                     "synthetic", "needs_your_approval", "not a security certification", "without confirmed evidence"):
            self.assertIn(must, t, must)
        self.assertNotRegex(t, r"(?m)^\s*(pip|brew|apt|npm) install")  # the skill never tells the agent to install silently

    def test_entry_skill_has_no_business_logic_duplicates(self):
        t = _io.oread(os.path.join(SKILLS, "alharazin-security", "SKILL.md"), encoding="utf-8")
        self.assertLess(len(t.splitlines()), 70)  # a router, not a second copy of the audit procedure


def _parser():
    import argparse
    captured = {}
    orig = argparse.ArgumentParser.parse_args
    def grab(self, a=None, ns=None):
        captured["p"] = self; raise SystemExit(0)
    argparse.ArgumentParser.parse_args = grab
    try:
        cli.main(["doctor"])
    except SystemExit:
        pass
    finally:
        argparse.ArgumentParser.parse_args = orig
    return captured["p"]


class Doctor(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.t, True)
        self.home = os.path.join(self.t, "home"); os.makedirs(self.home)

    def snapshot(self, d):
        return sorted((os.path.relpath(os.path.join(r, f), d)) for r, _, fs in os.walk(d) for f in fs)

    def test_report_is_read_only_and_structured(self):
        before = self.snapshot(self.home)
        rep = doctor.check(home=self.home, repo=self.t)
        self.assertEqual(self.snapshot(self.home), before)
        self.assertEqual(rep["schema"], "sdi-doctor/1"); self.assertTrue(rep["read_only"]); self.assertIn("NO-GO", rep["release_status"])
        names = {i["name"] for i in rep["items"]}
        self.assertTrue({"python", "git", "docker", "semgrep", "skills"} <= names)

    def test_missing_docker_limits_claims_in_plain_language(self):
        rep = doctor.check(home=self.home, repo=self.t, docker_binary="docker-does-not-exist-r6")
        d = [i for i in rep["items"] if i["name"] == "docker"][0]
        self.assertEqual(d["status"], "missing"); self.assertIn("needs_your_approval", d)
        self.assertFalse(rep["capabilities"]["confirm_vulnerabilities"]); self.assertFalse(rep["capabilities"]["isolated_repair"])
        self.assertIn("cannot be confirmed", rep["summary"])

    def test_docker_present_enables_confirmation_capability(self):
        b = os.path.join(self.t, "bin"); FD.install(b)
        rep = doctor.check(home=self.home, repo=self.t, docker_binary=os.path.join(b, "docker"))
        self.assertTrue(rep["capabilities"]["confirm_vulnerabilities"])  # the EMULATOR answers `info`; a real Docker is owner-run

    def test_skill_integrity_ok_modified_and_missing(self):
        I.install("claude", "user", self.home, self.t)
        rep = doctor.check(home=self.home, repo=self.t)
        st = {i["name"]: i["status"] for i in rep["items"] if i["name"].startswith("skill:")}
        self.assertTrue(st and all(v == "ok" for v in st.values()), st)
        _io.owrite("\nedited", os.path.join(self.home, ".claude/skills/alharazin-security/SKILL.md"), "a")
        rep = doctor.check(home=self.home, repo=self.t)
        self.assertEqual({i["name"]: i["status"] for i in rep["items"]}["skill:claude:user:alharazin-security"], "modified")

    def test_no_skills_reports_install_needs_approval(self):
        rep = doctor.check(home=self.home, repo=self.t)
        s = [i for i in rep["items"] if i["name"] == "skills"][0]
        self.assertEqual(s["status"], "missing"); self.assertIn("needs_your_approval", s)

    def test_platform_label_is_reported_for_linux_and_macos(self):
        for sysname in ("Linux", "Darwin"):
            self.assertEqual(doctor.check(home=self.home, repo=self.t, system=sysname)["system"], sysname)

    def test_cli_doctor_runs_and_json_parses(self):
        p = subprocess.run([sys.executable, "-m", "alharazin_security", "doctor", "--json", "--home", self.home, "--repo", self.t], capture_output=True, text=True, cwd=ROOT)
        self.assertIn(p.returncode, (0, 1)); json.loads(p.stdout)


class Install(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)

    def test_existing_user_settings_and_other_skills_are_preserved(self):
        os.makedirs(os.path.join(self.d, ".claude", "skills", "my-own")); settings = os.path.join(self.d, ".claude", "settings.json")
        _io.owrite('{"permissions": {"deny": ["Bash(rm *)"]}}', settings); _io.owrite("mine", os.path.join(self.d, ".claude/skills/my-own/SKILL.md"))
        I.install("claude", "user", self.d, self.d)
        self.assertEqual(_io.oread(settings), '{"permissions": {"deny": ["Bash(rm *)"]}}')
        self.assertEqual(_io.oread(os.path.join(self.d, ".claude/skills/my-own/SKILL.md")), "mine")

    def test_install_is_idempotent_and_includes_entry_skill(self):
        first = I.install("all", "user", self.d, self.d)
        self.assertEqual(len(first), 2 * len(I.SKILLS)); self.assertIn("alharazin-security", I.SKILLS)
        self.assertEqual(I.install("all", "user", self.d, self.d), [])

    def test_install_touches_only_skill_folders(self):
        I.install("codex", "project", self.d, self.d)
        self.assertEqual(sorted(os.listdir(self.d)), [".agents"])


class InterruptedAndPartial(unittest.TestCase):
    def test_report_before_any_audit_input_refuses_and_writes_nothing(self):
        """A session that stopped before submitting anything must not yield a report that looks complete."""
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        subprocess.run(["git", "init", "-q", d], check=True)
        _io.owrite("x = 1\n", os.path.join(d, "a.py"))
        p = subprocess.run([sys.executable, "-m", "alharazin_security", "audit-report", "--repo", d], capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(p.returncode, 2); self.assertIn("nothing was written", p.stderr)
        self.assertFalse(os.path.exists(os.path.join(d, "sdi-drift-out", "audit")))

    def test_invalid_candidate_submission_is_rejected_whole(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        subprocess.run(["git", "init", "-q", d], check=True)
        p = subprocess.run([sys.executable, "-m", "alharazin_security", "audit-submit", "--repo", d, "--kind", "candidates"], input="[{}]", capture_output=True, text=True, cwd=ROOT)
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(d, "sdi-drift-out", "audit", "candidates.json")))


if __name__ == "__main__":
    unittest.main()
