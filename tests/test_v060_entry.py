"""0.6.0 WP-E: lexical entry-point inventory (JS/TS, Go, Java, PHP, Ruby) feeding the entry peer-outlier and lifecycle passes.

Fixtures under tests/fixtures/v060/entry/<lang>/ are synthetic, project-owned and never executed. Each holds positive cases (a route
missing a guard its peers have) and negative cases (consistently guarded, public by design, guarded by router-level middleware)."""
import os
import shutil
import tempfile
import time
import unittest

from alharazin_security import arch as AR, audit as A, passes as P
from alharazin_security.lang import entries as E

FX = os.path.join(os.path.dirname(__file__), "fixtures", "v060", "entry")


def files_of(root):
    return sorted(os.path.relpath(os.path.join(d, f), root) for d, _, fs in os.walk(root) for f in fs)


def inventory(lang):
    root = os.path.join(FX, lang)
    return {(e["method"], e["route_path"]): e for e in E.extract(root, files_of(root))["entries"]}


def outliers(lang):
    arch = A.recon(os.path.join(FX, lang))
    units = P.entry_inconsistency(arch)
    return units, {(o["at"], o["method"], tuple(o["missing"])) for u in units for o in u["pass_context"]["outliers"]}


class Masking(unittest.TestCase):
    def test_routes_in_comments_and_strings_are_not_entries(self):
        js, go, php, java, rb = (inventory(x) for x in ("js", "go", "php", "java", "ruby"))
        self.assertNotIn(("PUT", "/items/{id}"), js)              # // comment
        self.assertNotIn(("PATCH", "/items/{id}"), js)            # string literal
        self.assertNotIn(("PUT", "/accounts/{id}"), go)           # // comment
        self.assertNotIn(("DELETE", "/keys/{id}"), go)            # string literal
        self.assertNotIn(("PUT", "/posts/{post}"), php)           # // comment
        self.assertNotIn(("PATCH", "/posts/{post}"), php)         # # comment
        self.assertNotIn(("DELETE", "/api/items/purge"), java)    # // comment
        self.assertFalse(any("/secret" in p for _, p in rb))     # ruby # comment

    def test_mask_keeps_line_numbers_and_php_attributes(self):
        code, strs = E.mask("a = 'x\ny' # c\n#[Route('/z')]\n", "php")
        self.assertEqual(code.count("\n"), 3)
        self.assertIn("#[Route(", code)
        self.assertIn("/z", strs)


class Extraction(unittest.TestCase):
    def test_javascript_entries_carry_file_line_method_path_handler_and_guards(self):
        inv = inventory("js")
        e = inv[("GET", "/items")]
        self.assertEqual((e["file"], e["line"], e["handler"]), ("src/items.js", 5, "listItems"))
        self.assertEqual([(g["name"], g["via"]) for g in e["guards"]], [("requireAuth", "middleware")])
        self.assertEqual([g["via"] for g in inv[("DELETE", "/orders/{id}")]["guards"]], ["router-level"])
        self.assertEqual(inv[("POST", "/reports")]["guards"][0]["via"], "explicit-check")            # if (!req.user)
        self.assertEqual(inv[("GET", "/invoices")]["guards"][0]["name"], "fastify.authenticate")    # fastify preHandler option
        self.assertEqual(inv[("DELETE", "/tickets/{id}")]["framework"], "express/koa/fastify")     # koa router.del
        self.assertEqual(inv[("GET", "/api/projects")]["guards"][0]["name"], "getServerSession")    # Next.js app router, in-body check
        self.assertEqual(inv[("ANY", "/api/admin/stats")]["guards"][0]["name"], "next.js middleware")  # middleware.ts matcher

    def test_go_frameworks(self):
        inv = inventory("go")
        self.assertEqual(inv[("GET", "/accounts")]["framework"], "gin")
        self.assertEqual([g["via"] for g in inv[("DELETE", "/admin/users/{id}")]["guards"]], ["router-level"])   # r.Group("/admin", AdminOnly())
        self.assertEqual(inv[("PUT", "/notes/{id}")]["guards"][0]["name"], "requireLogin")                       # echo: middleware after handler
        self.assertEqual(inv[("GET", "/profile")]["guards"][0]["name"], "jwtauth.Authenticator")                 # chi Group + Use
        self.assertEqual(inv[("DELETE", "/profile")]["guards"][0]["name"], "requireAdmin")                       # chi With
        self.assertEqual((inv[("DELETE", "/files/{id}")]["handler"], inv[("GET", "/files")]["handler"]), ("deleteFile", "listFiles"))
        self.assertEqual(inv[("GET", "/keys")]["guards"][0]["via"], "explicit-check")                            # ctx.Value(userKey)

    def test_spring_annotations_and_filter_chain(self):
        inv = inventory("java")
        self.assertEqual(inv[("POST", "/api/items")]["guards"][0]["class"], "authorization")
        self.assertEqual(inv[("GET", "/api/items")]["guards"][0]["class"], "authentication")
        self.assertEqual(inv[("DELETE", "/api/accounts/{id}")]["guards"][0]["via"], "class-annotation")
        self.assertEqual(inv[("DELETE", "/api/reports/{id}")]["guards"][0]["via"], "router-level")
        self.assertEqual(inv[("DELETE", "/api/items/{id}")]["handler"], "delete")

    def test_laravel_and_symfony(self):
        inv = inventory("php")
        self.assertEqual(inv[("DELETE", "/billing/invoices/{id}")]["guards"][0]["name"], "auth:sanctum")         # group middleware + prefix
        self.assertEqual(inv[("POST", "/comments")]["guards"][0]["via"], "controller-middleware")
        self.assertEqual(inv[("POST", "/comments")]["handler_file"], "app/Http/Controllers/CommentController.php")
        self.assertEqual(inv[("DELETE", "/admin/users/{id}")]["guards"][0]["via"], "class-attribute")            # #[IsGranted] on class
        self.assertEqual(inv[("PUT", "/docs/{id}")]["guards"][0]["via"], "explicit-check")                       # denyAccessUnlessGranted
        self.assertEqual(inv[("GET", "/status/details")]["guards"][0]["via"], "router-level")                    # security.yaml access_control

    def test_rails_routes_and_controllers(self):
        inv = inventory("ruby")
        e = inv[("DELETE", "/articles/{id}")]
        self.assertEqual((e["file"], e["line"], e["handler"], e["route_at"]), ("app/controllers/articles_controller.rb", 12, "articles#destroy", "config/routes.rb:2"))
        self.assertEqual(inv[("DELETE", "/admin/users/{id}")]["guards"][0]["name"], "require_admin")            # inherited from Admin::BaseController
        self.assertIn("authorize", [g["name"] for g in inv[("DELETE", "/projects/{id}")]["guards"]])


class PeerOutlier(unittest.TestCase):
    EXPECTED = {
        "js": {("app/api/projects/route.ts:7", "POST", ("authentication",)), ("src/invites.js:4", "POST", ("authentication",)),
               ("src/invoices.js:4", "DELETE", ("authentication",)), ("src/items.js:7", "DELETE", ("authentication",)),
               ("src/tickets.js:5", "DELETE", ("authentication",))},
        "go": {("echo_notes.go:8", "DELETE", ("authentication",)), ("gin_accounts.go:10", "DELETE", ("authentication",)),
               ("nethttp_files.go:8", "DELETE", ("authentication",))},
        "java": {("src/main/java/demo/ItemController.java:19", "DELETE", ("authentication", "authorization"))},
        "php": {("routes/web.php:8", "DELETE", ("authentication",)), ("routes/web.php:22", "PUT", ("authorization",)),
                ("src/Controller/DocController.php:11", "DELETE", ("authentication", "authorization"))},
        "ruby": {("app/controllers/articles_controller.rb:12", "DELETE", ("authentication",))},
    }

    def test_positive_exactly_the_routes_missing_a_peer_guard(self):
        for lang, want in self.EXPECTED.items():
            with self.subTest(lang=lang):
                self.assertEqual(outliers(lang)[1], want)

    def test_negative_consistent_public_and_router_level_groups_produce_no_unit(self):
        quiet = {"js": {"src:order", "src:report", "src:catalog", "app:admin", "pages:admin"}, "go": {"(root):admin", "(root):profile", "(root):key"},
                 "java": {"src:account", "src:catalog", "src:report"}, "php": {"routes:billing", "routes:comment", "src:admin", "src:statu"},
                 "ruby": {"app:project", "app:admin", "app:session"}}
        for lang, names in quiet.items():
            with self.subTest(lang=lang):
                arch = A.recon(os.path.join(FX, lang))
                groups = {(e["file"].split("/")[0] if "/" in e["file"] else "(root)") + ":" + P._resource_lex(e["route_path"], e["function"])
                          for e in arch["entry_points_lexical"]}
                self.assertLessEqual(names, groups)                  # each negative group really exists (not a vacuous check)
                got = {u["entry_point"] for u in P.entry_inconsistency(arch)}
                self.assertFalse(got & names, got & names)

    def test_outlier_is_a_needs_validation_candidate_with_evidence(self):
        units, _ = outliers("go")
        u = next(x for x in units if x["entry_point"] == "(root):account")
        o = u["pass_context"]["outliers"][0]
        self.assertEqual((o["verdict"], o["state"], o["method"], o["path"], o["handler"]), ("needs_validation", "candidate", "DELETE", "/accounts/{id}", "deleteAccount"))
        self.assertIn("gin_accounts.go:8 GET /accounts by AuthRequired", o["peers_with_control"])
        self.assertEqual((u["pass"], u["attack_class"], u["status"]), ("entry-inconsistency", "authentication-authorization", "planned"))

    def test_router_level_guard_files_are_in_the_unit_context(self):
        arch = {"entry_points_lexical": [
            E._entry("routes/a.php", 1, "php", "laravel", "GET", "/x", "C@a", [{"name": "auth", "class": "authentication", "via": "router-level", "at": "conf/sec.yaml:3"}]),
            E._entry("routes/a.php", 2, "php", "laravel", "DELETE", "/x/{id}", "C@b", [])]}
        u = P.entry_inconsistency(arch)[0]
        self.assertEqual(u["files"], ["conf/sec.yaml", "routes/a.php"])


class PublicByDesign(unittest.TestCase):
    def test_reasons_are_recorded_and_entries_are_not_compared(self):
        js, go, java, php, rb = (inventory(x) for x in ("js", "go", "java", "php", "ruby"))
        self.assertIn("listed in PUBLIC_ROUTES", js[("GET", "/catalog")]["public"])
        self.assertIn("conventional public path", go[("GET", "/healthz")]["public"])
        self.assertIn("@PermitAll", java[("GET", "/api/catalog")]["public"])
        self.assertIn("withoutMiddleware('auth')", php[("GET", "/pages")]["public"])
        self.assertIn("excepts 'index'", php[("GET", "/comments")]["public"])
        self.assertIn("except: :show", rb[("GET", "/projects/{id}")]["public"])
        self.assertIn("allow_unauthenticated_access", rb[("POST", "/session")]["public"])
        units, _ = outliers("php")
        pages = next(u for u in units if u["entry_point"] == "routes:page")
        self.assertEqual([p["path"] for p in pages["pass_context"]["public"]], ["/pages"])

    def test_catch_all_permit_all_is_not_a_public_decision(self):
        self.assertIsNone(inventory("java")[("DELETE", "/api/items/{id}")]["public"])   # anyRequest().permitAll() is a default

    def test_only_list_is_not_an_allow(self):
        e = inventory("ruby")[("DELETE", "/articles/{id}")]   # before_action ... only: [:index, :create]: destroy left out, still compared
        self.assertIsNone(e["public"])
        self.assertEqual(e["guards"], [])


class Lifecycle(unittest.TestCase):
    def test_lexical_routes_feed_lifecycle_with_route_and_protection(self):
        root = os.path.join(FX, "js")
        lc = {u["pass_context"]["resource"]: u for u in P.lifecycle(root, A.recon(root))}
        ops = {o["function"]: o for o in lc["invite"]["pass_context"]["operations"]}
        self.assertEqual((ops["createInvite"]["route"], ops["createInvite"]["authenticated"]), (True, True))
        self.assertEqual((ops["acceptInvite"]["op"], ops["acceptInvite"]["route"], ops["acceptInvite"]["authenticated"]), ("use", True, False))
        self.assertIn("a state-changing step is less protected than another step of the same resource", lc["invite"]["pass_context"]["flags"])

    def test_route_derived_operations_for_conventional_actions(self):
        root = os.path.join(FX, "ruby")
        lc = {u["pass_context"]["resource"]: u for u in P.lifecycle(root, A.recon(root))}
        ops = {o["function"]: o for o in lc["article"]["pass_context"]["operations"]}
        self.assertEqual((ops["articles#destroy"]["op"], ops["articles#destroy"]["authenticated"]), ("delete", False))
        self.assertEqual(ops["articles#create"]["authenticated"], True)

    def test_public_routes_are_not_counted_as_unprotected_steps(self):
        root = os.path.join(FX, "ruby")
        lc = {u["pass_context"]["resource"]: u for u in P.lifecycle(root, A.recon(root))}
        self.assertNotIn("project", lc)       # index/show are public by except:, create/destroy guarded


class PythonUnchanged(unittest.TestCase):
    def test_python_only_arch_has_no_lexical_entries_and_old_unit_shape(self):
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write("@app.route('/x')\n@login_required\ndef get_x():\n    pass\n\n@app.route('/x', methods=['DELETE'])\ndef del_x():\n    pass\n")
            arch = A.recon(d)
            self.assertEqual(arch["entry_points_lexical"], [])
            u = P.entry_inconsistency(arch)
            self.assertEqual(u[0]["pass_context"]["basis"], "ast decorators (Python routes only)")
            self.assertEqual(set(u[0]["pass_context"]), {"resource", "basis", "protected", "unprotected"})
        finally:
            shutil.rmtree(d)


class Safety(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_symlinked_and_oversized_sources_are_not_read(self):
        os.symlink(os.path.join(FX, "js", "src", "items.js"), os.path.join(self.d, "link.js"))
        with open(os.path.join(self.d, "big.js"), "w") as fh:
            fh.write("app.get('/big', h);\n" + "x" * (E.MAX_BYTES + 10))
        r = E.extract(self.d, ["link.js", "big.js"])
        self.assertEqual(r["entries"], [])
        self.assertEqual(sorted(r["files_unread"]), ["big.js", "link.js"])

    def test_malformed_and_adversarial_input_is_bounded(self):
        with open(os.path.join(self.d, "bad.js"), "w") as fh:
            fh.write("app.get('/a', ((((( [[[ {{{ \n" + "router.get('/x', a, b, c, " * 4000 + "\n'unterminated\n`also")
        with open(os.path.join(self.d, "bad.go"), "w") as fh:
            fh.write("r.GET(\"/a\", " + "f(" * 3000 + "\n")
        os.mkdir(os.path.join(self.d, "config"))
        with open(os.path.join(self.d, "config", "routes.rb"), "w") as fh:
            fh.write("end\nend\n" + "resources :x do\n" * 500)
        t = time.time()
        r = E.extract(self.d, ["bad.js", "bad.go", "config/routes.rb"])
        self.assertTrue(any(e["file"] == "config/routes.rb" for e in r["entries"]))
        self.assertLess(time.time() - t, 10.0)

    def test_hostile_identifier_chains_and_wildcards_stay_linear(self):
        with open(os.path.join(self.d, "middleware.ts"), "w") as fh:          # whole-file explicit-check scan
            fh.write("const a = " + "a." * 150000 + "b;\nconst z = " + "q" * 150000 + ";\n")
        with open(os.path.join(self.d, "Sec.java"), "w") as fh:
            fh.write('class S { void c() { h.requestMatchers("' + "*a" * 40 + '/**/**/**/**").permitAll(); } }')
        with open(os.path.join(self.d, "C.java"), "w") as fh:
            fh.write('@RestController class C { @GetMapping("/' + "a" * 250 + 'b") public void g() {} }')
        t = time.time()
        E.extract(self.d, ["middleware.ts", "Sec.java", "C.java"])
        self.assertLess(time.time() - t, 10.0)

    def test_target_regex_is_never_compiled(self):
        self.assertEqual(E._pat_rx("^/(a+)+$").pattern, "/.*")                 # only the literal prefix of a target regex is used
        self.assertEqual(E._pat_rx("^/admin(?:x+)+").pattern, "/admin(?:/.*)?")


if __name__ == "__main__":
    unittest.main()
