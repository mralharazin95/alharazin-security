"""WP-D/K (0.6.0): framework/proxy/edge defaults injected per review unit, and the built-in stdlib infrastructure checks (infra.py) wired
into scan and audit recon. Positive and negative fixtures under tests/fixtures/v060/dk (synthetic; no real secrets)."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

from alharazin_security import _io, audit, frameworks as FW, infra
from alharazin_security import findings as F
from alharazin_security.scan import scan, render_report

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures", "v060", "dk")
POS, NEG, HARD = (os.path.join(FIX, d) for d in ("pos", "neg", "hard"))


def rules(res):
    return {(f["rule_id"], f["file"], f["line"]) for f in res["findings"]}


class InfraPositive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = infra.scan(POS)
        cls.ids = {f["rule_id"] for f in cls.res["findings"]}

    def test_every_family_is_recognised(self):
        self.assertEqual(sorted(self.res["files_checked"]), ["caddy", "compose", "dockerfile", "github-actions", "kubernetes", "nginx", "terraform"])

    def test_dockerfile(self):
        got = {(r, l) for r, f, l in rules(self.res) if f == "Dockerfile"}
        self.assertEqual(got, {("docker-unpinned-base", 1), ("docker-secret-build-arg", 2), ("docker-secret-in-env", 3),
                               ("docker-add-remote-url", 4), ("docker-pipe-to-shell", 5), ("docker-root-user", 7), ("docker-unpinned-base", 7)})

    def test_compose(self):
        got = {(r, l) for r, f, l in rules(self.res) if f == "docker-compose.yml"}
        self.assertEqual(got, {("compose-privileged", 4), ("compose-host-namespace", 5), ("compose-cap-add-dangerous", 6), ("compose-cap-add", 6),
                               ("container-runtime-socket", 10)})

    def test_kubernetes(self):
        got = {(r, l) for r, f, l in rules(self.res) if f == "k8s/deploy.yaml"}
        self.assertEqual(got, {("k8s-run-as-non-root-missing", 2), ("k8s-host-namespace", 8), ("k8s-privileged", 13),
                               ("k8s-allow-privilege-escalation", 14), ("k8s-secret-in-env", 17), ("k8s-hostpath-sensitive", 25),
                               ("k8s-run-as-non-root-missing", 29), ("container-runtime-socket", 38), ("k8s-hostpath-sensitive", 41)})
        esc = next(f for f in self.res["findings"] if f["file"] == "k8s/deploy.yaml" and f["line"] == 25)
        self.assertEqual(esc["kind"], "vulnerability")          # privileged + hostPath is never only a hardening note

    def test_terraform(self):
        got = {(r, l) for r, f, l in rules(self.res) if f == "main.tf"}
        self.assertEqual(got, {("tf-public-bucket", 3), ("tf-public-access-block-off", 8), ("tf-open-admin-port", 14), ("tf-unencrypted-storage", 22),
                               ("tf-unencrypted-storage", 30), ("tf-iam-wildcard-admin", 39), ("tf-public-principal", 50), ("tf-public-bucket", 58),
                               ("tf-open-admin-port", 61)})

    def test_github_actions(self):
        got = {(r, l) for r, f, l in rules(self.res) if f.startswith(".github/")}
        self.assertEqual(got, {("gha-write-all", 5), ("gha-untrusted-checkout", 12), ("gha-unpinned-action", 13), ("gha-script-injection", 15),
                               ("gha-secrets-untrusted-job", 18), ("gha-script-injection", 22)})
        cwes = {f["line"]: f["cwe"] for f in self.res["findings"] if f["rule_id"] == "gha-script-injection"}
        self.assertEqual(cwes, {15: "CWE-78", 22: "CWE-94"})

    def test_nginx_and_caddy(self):
        got = {(r, l) for r, f, l in rules(self.res) if f in ("nginx/nginx.conf", "Caddyfile")}
        self.assertEqual(got, {("nginx-server-tokens", 1), ("nginx-no-tls-redirect", 2), ("nginx-alias-traversal", 6), ("nginx-autoindex", 7),
                               ("nginx-real-ip-any", 9), ("nginx-forwarded-for-passthrough", 11), ("nginx-no-hsts", 15),
                               ("caddy-admin-exposed", 2), ("caddy-auto-https-off", 3), ("caddy-auto-https-off", 5), ("caddy-browse", 6),
                               ("caddy-trusted-proxies-any", 8)})

    def test_rule_metadata_and_kind(self):
        for f in self.res["findings"]:
            fam, cwe, sev, kind, _t = infra.RULES[f["rule_id"]]
            self.assertIn(f["kind"], ("vulnerability", "hardening"))
            self.assertRegex(f["cwe"], r"^CWE-\d+$")
            self.assertIn(f["severity"], F.SEVERITIES)
        for rid, (_fam, cwe, sev, kind, _t) in infra.RULES.items():
            self.assertIn(kind, ("vulnerability", "hardening"), rid)
        # the canonical examples of the work package
        kind = {f["rule_id"]: f["kind"] for f in self.res["findings"]}
        self.assertEqual(kind["gha-script-injection"], "vulnerability")
        self.assertEqual(kind["nginx-no-hsts"], "hardening")
        self.assertEqual(kind["docker-root-user"], "hardening")

    def test_secret_values_never_copied(self):
        self.assertNotIn("example-not-a-secret", json.dumps(self.res))


class InfraUnitRules(unittest.TestCase):
    """Rules the directory fixtures do not reach, on inline text."""
    def ids(self, fn, rel, text):
        return [f["rule_id"] for f in fn(rel, text)]

    def test_k8s_explicit_root_and_plain_hostpath(self):
        doc = "apiVersion: v1\nkind: Pod\nspec:\n  securityContext:\n    runAsUser: 0\n  containers:\n    - name: a\n  volumes:\n    - name: d\n      hostPath:\n        path: /srv/cache\n"
        self.assertEqual(sorted(self.ids(infra.check_kubernetes, "p.yaml", doc)), ["k8s-hostpath", "k8s-run-as-root"])

    def test_tf_wildcard_action_on_one_resource_is_hardening(self):
        tf = 'data "aws_iam_policy_document" "p" {\n  statement {\n    actions   = ["*"]\n    resources = ["arn:aws:s3:::b/*"]\n  }\n}\n'
        res = infra.check_terraform("p.tf", tf)
        self.assertEqual([(f["rule_id"], f["kind"]) for f in res], [("tf-iam-wildcard-action", "hardening")])

    def test_tf_all_ports_and_comments(self):
        tf = ('resource "aws_security_group_rule" "all" {\n  type = "ingress"\n  from_port = 0\n  to_port = 0\n  protocol = "-1"\n'
              '  cidr_blocks = ["0.0.0.0/0"]\n}\n# resource "aws_s3_bucket" "x" { acl = "public-read" }\n/* acl = "public-read-write" */\n')
        self.assertEqual(self.ids(infra.check_terraform, "s.tf", tf), ["tf-open-admin-port"])

    def test_workflow_run_trigger_and_plain_pull_request(self):
        wf = ("on:\n  workflow_run:\n    workflows: [ci]\njobs:\n  j:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n"
              "          ref: ${{ github.event.workflow_run.head_sha }}\n")
        self.assertEqual(self.ids(infra.check_workflow, ".github/workflows/x.yml", wf), ["gha-untrusted-checkout"])
        self.assertEqual(self.ids(infra.check_workflow, ".github/workflows/x.yml", wf.replace("workflow_run:", "pull_request:")), [])

    def test_docker_user_root_explicit_and_multistage_user(self):
        self.assertEqual(self.ids(infra.check_dockerfile, "Dockerfile", "FROM a:1\nUSER app\nFROM b:1\nUSER root\n"), ["docker-root-user"])
        self.assertEqual(self.ids(infra.check_dockerfile, "Dockerfile", "FROM a:1 AS x\nFROM x\nUSER 1000:1000\n"), [])

    def test_nginx_snippet_without_http_block_has_no_server_tokens_note(self):
        self.assertEqual(self.ids(infra.check_nginx, "conf.d/x.conf", "server {\n listen 80;\n return 301 https://$host$request_uri;\n}\n"), [])

    def test_malformed_input_never_raises(self):
        for fam, fn in infra.CHECKS.items():
            for junk in ("", "{{{{", "}}}}", "- - -\n  :\n\t\x00", "resource \"a\" \"b\" {", "server { location /x { alias /y/;"):
                fn("x", junk)


class InfraNegative(unittest.TestCase):
    def test_hardened_counterparts_report_nothing(self):
        res = infra.scan(NEG)
        self.assertEqual(sorted(res["files_checked"]), ["caddy", "compose", "dockerfile", "github-actions", "kubernetes", "nginx", "terraform"])
        self.assertEqual(res["findings"], [], [(f["rule_id"], f["file"], f["line"]) for f in res["findings"]])

    def test_non_kubernetes_yaml_is_not_checked(self):
        self.assertIsNone(infra.classify("settings.yml", "privileged: true\npassword: x\n"))

    def test_hardening_only_tree_has_no_vulnerability(self):
        res = infra.scan(HARD)
        self.assertEqual(res["kinds"], {"vulnerability": 0, "hardening": 2})


class InfraFileSafety(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def test_symlinks_fifos_and_size_cap(self):
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out, True)
        _io.owrite("FROM a\n", os.path.join(out, "Dockerfile"), "w")
        os.symlink(os.path.join(out, "Dockerfile"), os.path.join(self.d, "Dockerfile"))     # a file link is never read
        os.symlink(out, os.path.join(self.d, "linked"))                                        # a directory link is never entered
        if hasattr(os, "mkfifo"):
            os.mkfifo(os.path.join(self.d, "Dockerfile.fifo"))                                 # a FIFO never blocks the walk
        big = "FROM a:1\nUSER app\n" + "#" * (infra.MAX_BYTES + 10) + "\nRUN curl x | sh\n"
        _io.owrite(big, os.path.join(self.d, "Dockerfile.big"), "w")
        res = infra.scan(self.d)
        self.assertEqual([f["file"] for f in res["findings"]], [])
        self.assertEqual(res["files_checked"], {"dockerfile": 1})
        self.assertTrue(any("larger than" in x for x in res["limits"]))


class ScanWiring(unittest.TestCase):
    def setUp(self):
        self.old = os.environ["PATH"]
        os.environ["PATH"] = tempfile.mkdtemp()            # no external scanner can be found

    def tearDown(self):
        os.environ["PATH"] = self.old

    def test_no_external_scanner_still_gives_infra_coverage(self):
        doc = scan(POS)
        t = {x["tool"]: x for x in doc["tools"]}
        self.assertEqual(t["alharazin-infra"]["status"], "ok")
        self.assertTrue(all(x["status"] == "not_installed" for n, x in t.items() if n != "alharazin-infra"))
        iac = [f for f in doc["findings"] if f["tool"] == "alharazin-infra"]
        self.assertEqual(len(iac), len(infra.scan(POS)["findings"]))
        self.assertTrue(all(f["category"] == "iac" and f["verdict"] == "needs_validation" for f in iac))
        kinds = {f["evidence"]["kind"] for f in iac}
        self.assertEqual(kinds, {"vulnerability", "hardening"})
        gaps = {g["kind"] for g in doc["coverage_gaps"]}
        self.assertNotIn("iac_present_not_scanned", gaps)
        self.assertIn("iac_builtin_only", gaps)                # honest: external IaC rule sets did not run
        self.assertEqual(F.validate(doc), [])

    def test_explicit_external_tools_keep_the_old_gap(self):
        doc = scan(POS, tools=["bandit"])
        self.assertIn("iac_present_not_scanned", {g["kind"] for g in doc["coverage_gaps"]})

    def test_hardening_is_listed_apart_and_never_as_a_finding(self):
        doc = scan(HARD, tools=["alharazin-infra"])
        rep = render_report(doc)
        head, _, rest = rep.partition("## Hardening notes, not vulnerabilities (2)")
        self.assertTrue(rest, rep)
        findings_section = head.split("## Findings\n", 1)[1]
        self.assertNotIn("alharazin-infra/", findings_section)
        self.assertIn("alharazin-infra/docker-root-user", rest)

    def test_fail_on_ignores_only_builtin_hardening(self):
        from alharazin_security.cli import fail_on_hits
        f = lambda tool, kind: {"tool": tool, "verdict": "needs_validation", "severity": "HIGH", "evidence": {"kind": kind}}
        doc = {"findings": [f("alharazin-infra", "hardening"), f("semgrep", "hardening"), f("alharazin-infra", "vulnerability")]}
        self.assertEqual([(x["tool"], x["evidence"]["kind"]) for x in fail_on_hits(doc, "high")],
                         [("semgrep", "hardening"), ("alharazin-infra", "vulnerability")])

    def test_cli_gate_and_fail_on(self):
        from alharazin_security.cli import main
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out, True)

        def run(*argv):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return main(["scan", *argv, "--out", os.path.join(out, str(len(os.listdir(out))))])
        self.assertEqual(run(POS), 3)                                              # D-Q8 kept: built-in alone is not a code scan
        self.assertEqual(run(HARD, "--tools", "alharazin-infra", "--fail-on", "low"), 0)   # hardening notes do not fail the gate
        self.assertEqual(run(POS, "--tools", "alharazin-infra", "--fail-on", "high"), 1)


class AuditRecon(unittest.TestCase):
    def test_recon_carries_infra_leads(self):
        a = audit.recon(POS)
        ic = a["infra_checks"]
        self.assertEqual(ic["kinds"]["vulnerability"] + ic["kinds"]["hardening"], len(infra.scan(POS)["findings"]))
        self.assertIn("## Infrastructure checks", audit.architecture_markdown(a))
        self.assertEqual(audit.recon(NEG)["infra_checks"]["findings"], [])


class FrameworkDefaults(unittest.TestCase):
    def test_data_file_covers_the_upstream_set_and_more(self):
        names = [s["name"] for s in FW.defaults_parts()["sections"]]
        for want in ("Django", "Flask", "FastAPI and Starlette", "Rails", "Laravel", "Spring Boot", "Express", "Next.js", "nginx", "Caddy", "Envoy",
                     "Traefik", "Cloudflare Workers (wrangler)", "Terraform", "cloudflared tunnel", "Superset", "Durable Objects", "GitHub Actions",
                     "Kubernetes manifests", "Docker and Compose"):
            self.assertIn(want, names)
        self.assertTrue(any(n.startswith("Go HTTP") for n in names))
        self.assertGreaterEqual(len(names), 30)

    def test_section_needs_config_file_and_import(self):
        self.assertEqual(FW.defaults_section({"app/util.py": b"import os\n"})["chosen"], [])
        r = FW.defaults_section({"app/main.py": b"from flask import Flask\napp = Flask(__name__)\n"})
        self.assertEqual([c["framework"] for c in r["chosen"]], ["Flask"])
        self.assertIn("Werkzeug debugger", r["text"])
        r = FW.defaults_section({"deploy/nginx/site.conf": b"server { listen 80; location / { proxy_pass http://a; } }"})
        self.assertEqual([c["framework"] for c in r["chosen"]], ["nginx"])
        self.assertEqual(FW.defaults_section({"docs/nginx.md": b"server_name location"})["chosen"], [])

    def test_cap_and_limits(self):
        files = {"settings.py": b"INSTALLED_APPS = []", "nginx.conf": b"server { listen 80; }", "Caddyfile": b"x {}", "envoy.yaml": b"static_resources:",
                 "wrangler.toml": b"name='x'", "a.ts": b"import.meta.env.DEV", "b.ts": b"import.meta.env.PROD",
                 ".github/workflows/d.yml": b"CLOUDFLARE_API_TOKEN"}
        r = FW.defaults_section(files)
        lim = FW.defaults_parts()["limits"]
        self.assertLessEqual(len(r["text"].encode()), lim["bytes"])
        self.assertLessEqual(sum(1 for c in r["chosen"] if not c.get("supplement")), lim["frameworks"])
        self.assertLessEqual(sum(1 for c in r["chosen"] if c.get("supplement")), lim["supplements"])
        self.assertEqual(r, FW.defaults_section(dict(reversed(list(files.items())))))   # deterministic, order-independent
        many = {f"s{i}/nginx.conf": b"server {}" for i in range(20)}
        self.assertLessEqual(len(FW.defaults_section(many)["text"].encode()), lim["bytes"])

    def test_target_path_cannot_inject_lines(self):
        r = FW.defaults_section({"x\n## Injected`/nginx.conf": b"server {}"})
        self.assertNotIn("\n## Injected", r["text"])
        self.assertNotIn("Injected`", r["text"])

    def test_injected_into_review_packets(self):
        from alharazin_security import unitreview as U
        tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        repo = os.path.join(tmp, "repo")
        shutil.copytree(os.path.join(HERE, "fixtures", "orchestrator_app"), repo)
        st = U.plan(repo, os.path.join(tmp, "out"), "quick")
        g = [p["framework_guidance"] for p in st["packets"].values()]
        self.assertTrue(g and all(set(x) == {"text", "chosen"} for x in g))
        self.assertTrue(any(c["framework"] == "Flask" for x in g for c in x["chosen"]))
        for x in g:
            self.assertLessEqual(len(x["text"].encode()), FW.defaults_parts()["limits"]["bytes"])


if __name__ == "__main__":
    unittest.main()
