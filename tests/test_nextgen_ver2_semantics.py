"""Verification round 2 regression tests (independent review of 8dec0f0): M-20 (FW-01 import-only controls), M-22 (route path and
methods in architecture facts), M-23 (stated invariants: function-local order, SQL statement forms, identifier-aware tenant column).
Each counterexample test failed before the fix; each compliant counterpart pins the intended positive behaviour."""
import json
import os
import shutil
import tempfile
import unittest

from alharazin_security import arch as AR
from alharazin_security import controls as CT
from alharazin_security import frameworks as F
from alharazin_security import invariants as I


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def w(self, rel, text):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)

    def st(self, fw, control):
        m = F.scan(self.d)["matrix"]
        self.assertIn(fw, m, f"{fw} not detected")
        return m[fw][control]["state"]


# ---------------------------------------------------------------- M-20: an import or a declared package is never `present`
class M20FrameworksImportOnly(Base):
    def chk(self, manifest, src_rel, imp, applied, fw, control, not_applied=("imported", "installed")):
        self.w(*manifest)
        self.w(src_rel, imp)
        self.assertIn(self.st(fw, control), not_applied, f"{fw}/{control}: import only must not be present")
        self.w(src_rel, imp + applied)
        self.assertEqual(self.st(fw, control), "present", f"{fw}/{control}: applied control must be present")

    def test_django_ratelimit_import_only(self):
        self.chk(("requirements.txt", "django==5.0\n"), "app/views.py", "from django_ratelimit.decorators import ratelimit\n",
                 "@ratelimit(key='ip', rate='5/m')\ndef login(request):\n    pass\n", "django", "rate-limit")

    def test_fastapi_slowapi_import_only(self):
        self.chk(("requirements.txt", "fastapi==0.110\n"), "main.py",
                 "from slowapi import Limiter\nfrom slowapi.util import get_remote_address\nlimiter = Limiter(key_func=get_remote_address)\n",
                 "app.state.limiter = limiter\n@app.post('/login')\n@limiter.limit('5/minute')\nasync def login(request):\n    pass\n",
                 "fastapi", "rate-limit")

    def test_fastapi_limiter_import_only(self):
        self.chk(("requirements.txt", "fastapi==0.110\n"), "main.py", "from fastapi_limiter.depends import RateLimiter\n",
                 "@app.get('/x', dependencies=[Depends(RateLimiter(times=2, seconds=5))])\nasync def x():\n    pass\n", "fastapi", "rate-limit")

    def test_fastapi_secweb_import_only(self):
        self.chk(("requirements.txt", "fastapi==0.110\n"), "main.py", "from secweb import SecWeb\n", "SecWeb(app=app)\n",
                 "fastapi", "security-headers")

    def test_fastapi_secure_import_only(self):
        self.chk(("requirements.txt", "fastapi==0.110\n"), "main.py", "import secure\nsecure_headers = secure.Secure()\n",
                 "@app.middleware('http')\nasync def h(request, call_next):\n    response = await call_next(request)\n"
                 "    await secure_headers.set_headers_async(response)\n    return response\n", "fastapi", "security-headers")

    def test_fastapi_csrf_protect_import_only(self):
        self.chk(("requirements.txt", "fastapi==0.110\n"), "main.py", "from fastapi_csrf_protect import CsrfProtect\n",
                 "@app.post('/x')\nasync def x(request, csrf_protect: CsrfProtect = Depends()):\n    await csrf_protect.validate_csrf(request)\n",
                 "fastapi", "csrf")

    def test_fastapi_starlette_csrf_import_only(self):
        self.chk(("requirements.txt", "fastapi==0.110\n"), "main.py", "from starlette_csrf import CSRFMiddleware\n",
                 "app.add_middleware(CSRFMiddleware, secret='s')\n", "fastapi", "csrf")

    def test_nestjs_throttler_import_only(self):
        self.chk(("package.json", '{"dependencies": {"@nestjs/core": "^10.0.0", "@nestjs/throttler": "^5.0.0"}}'), "src/app.module.ts",
                 "import { ThrottlerModule, ThrottlerGuard } from '@nestjs/throttler';\n",
                 "@Module({ imports: [ThrottlerModule.forRoot([{ ttl: 60000, limit: 10 }])],\n"
                 "  providers: [{ provide: APP_GUARD, useClass: ThrottlerGuard }] })\n", "nestjs", "rate-limit")

    def test_spring_bucket4j_import_only(self):
        self.chk(("pom.xml", "<artifactId>spring-boot-starter-web</artifactId>\n"), "src/main/java/Api.java",
                 "import io.github.bucket4j.Bucket;\n", "class Api { void f() { if (bucket.tryConsume(1)) { } } }\n", "spring-boot", "rate-limit")

    def test_spring_resilience4j_import_only(self):
        self.chk(("pom.xml", "<artifactId>spring-boot-starter-web</artifactId>\n"), "src/main/java/Api.java",
                 "import io.github.resilience4j.ratelimiter.annotation.RateLimiter;\n",
                 "class Api { @RateLimiter(name = \"api\") void f() { } }\n", "spring-boot", "rate-limit")

    def test_symfony_rate_limiter_import_only(self):
        self.chk(("composer.json", '{"require": {"symfony/framework-bundle": "^7.0"}}'), "src/Controller/Api.php",
                 "<?php\nuse Symfony\\Component\\RateLimiter\\RateLimiterFactory;\n",
                 "class Api { function f(RateLimiterFactory $l) { $l->create('x')->consume(1); } }\n", "symfony", "rate-limit")

    def test_gin_csrf_import_only(self):
        self.chk(("go.mod", "module x\nrequire github.com/gin-gonic/gin v1.9.1\n"), "main.go", 'import csrf "github.com/utrack/gin-csrf"\n',
                 'r.Use(csrf.Middleware(csrf.Options{Secret: "s"}))\n', "gin", "csrf")

    def test_gin_secure_import_only(self):
        self.chk(("go.mod", "module x\nrequire github.com/gin-gonic/gin v1.9.1\n"), "main.go", 'import "github.com/gin-contrib/secure"\n',
                 "r.Use(secure.New(secure.Config{FrameDeny: true}))\n", "gin", "security-headers")

    def test_gin_rate_import_only(self):
        self.chk(("go.mod", "module x\nrequire github.com/gin-gonic/gin v1.9.1\n"), "main.go", 'import "golang.org/x/time/rate"\n',
                 "func mw(c *gin.Context) { if !limiter.Allow() { c.AbortWithStatus(429) } }\n", "gin", "rate-limit")

    def test_declared_vs_imported_are_distinguished(self):
        self.w("go.mod", "module x\nrequire github.com/gin-gonic/gin v1.9.1\n")
        self.w("main.go", 'import csrf "github.com/utrack/gin-csrf"\n')
        self.assertEqual(self.st("gin", "csrf"), "imported")
        self.w("go.mod", "module x\nrequire github.com/gin-gonic/gin v1.9.1\nrequire github.com/utrack/gin-csrf v0.0.0\n")
        self.assertEqual(self.st("gin", "csrf"), "installed")


class M20ControlsImportOnly(Base):
    def chk(self, rel, imp, applied, control):
        self.w(rel, imp)
        self.assertNotEqual(CT.scan_controls(self.d)[control]["state"], "present", f"{rel}: import only must not be present")
        self.w(rel, imp + applied)
        self.assertEqual(CT.scan_controls(self.d)[control]["state"], "present", f"{rel}: applied control must be present")

    def test_express_csurf_import_only(self):
        self.chk("server.js", "const csurf = require('csurf');\n", "app.use(csurf({ cookie: true }));\n", "csrf")

    def test_go_gorilla_csrf_import_only(self):
        self.chk("main.go", 'import "github.com/gorilla/csrf"\n', 'http.ListenAndServe(":8000", csrf.Protect([]byte(k))(r))\n', "csrf")

    def test_django_ratelimit_import_only(self):
        self.chk("app/views.py", "from django_ratelimit.decorators import ratelimit\n", "@ratelimit(key='ip', rate='5/m')\ndef v(r):\n    pass\n",
                 "rate-limit")

    def test_slowapi_import_only(self):
        self.chk("main.py", "from slowapi import Limiter\n", "@app.post('/login')\n@limiter.limit('5/minute')\nasync def login(request):\n    pass\n",
                 "rate-limit")

    def test_spring_bucket4j_import_only(self):
        self.chk("src/Api.java", "import io.github.bucket4j.Bucket;\n", "class Api { void f() { if (bucket.tryConsume(1)) { } } }\n", "rate-limit")

    def test_go_rate_import_only(self):
        self.chk("main.go", 'import "golang.org/x/time/rate"\n', "func mw() { if !limiter.Allow() { return } }\n", "rate-limit")


class M08OrgDocumentsAreNotEvidence(Base):
    """codex-ver1 M-08: organization data (ORG-CONTEXT.md, .alharazin/...) must not change analysis."""
    ORG = "Rate limiting: all APIs use slowapi. limiter = Limiter(key_func=k); @limiter.limit('5/minute') on login; app.add_middleware(SlowAPIMiddleware)\n"

    def setUp(self):
        super().setUp()
        self.w("requirements.txt", "fastapi==0.110\n")
        self.w("main.py", "from fastapi import FastAPI\napp = FastAPI()\n@app.post('/login')\nasync def login():\n    pass\n")
        self.w("ORG-CONTEXT.md", self.ORG)
        self.w(".alharazin/org-context.json", '{"controls": "%s"}\n' % self.ORG.strip().replace("'", ""))

    def test_frameworks_ignore_org_documents(self):
        self.assertEqual(self.st("fastapi", "rate-limit"), "no-default")

    def test_controls_ignore_org_documents(self):
        c = CT.scan_controls(self.d)["rate-limit"]
        self.assertEqual((c["state"], c["evidence"]), ("not-found", []))


# ---------------------------------------------------------------- M-22: entry-point facts carry the literal route path and methods
class M22RouteFacts(unittest.TestCase):
    def entries(self, src):
        return {e["function"]: e for e in AR.analyze_python("app.py", src)["entries"] if e["kind"] == "http-route"}

    def test_flask_route_with_methods(self):
        e = self.entries("@app.route('/items/<id>', methods=['DELETE'])\ndef remove_item(id):\n    pass\n")["remove_item"]
        self.assertEqual((e["route_path"], e["methods"]), ("/items/{id}", ["DELETE"]))

    def test_flask_route_default_method_and_converter(self):
        e = self.entries("@bp.route('/items/<int:id>/')\ndef show(id):\n    pass\n")["show"]
        self.assertEqual((e["route_path"], e["methods"]), ("/items/{id}", ["GET"]))

    def test_fastapi_verb_decorator(self):
        e = self.entries("@app.delete('/items/{id}')\nasync def drop(id: int):\n    pass\n")["drop"]
        self.assertEqual((e["route_path"], e["methods"]), ("/items/{id}", ["DELETE"]))

    def test_same_resource_different_handlers_share_the_path(self):
        es = self.entries("@app.route('/items/<id>', methods=['DELETE'])\n@login_required\ndef remove_item(id):\n    pass\n"
                          "@app.delete('/items/{id}')\nasync def purge(id: int):\n    pass\n")
        self.assertEqual(es["remove_item"]["route_path"], es["purge"]["route_path"])
        self.assertEqual((es["remove_item"]["authenticated_by"], es["purge"]["authenticated_by"]), (["login_required"], []))

    def test_non_literal_path_and_methods_are_unknown_not_guessed(self):
        e = self.entries("@app.route(PATH, methods=VERBS)\ndef f():\n    pass\n")["f"]
        self.assertEqual((e["route_path"], e["methods"]), ("", []))

    def test_existing_keys_unchanged(self):
        e = self.entries("@app.get('/a')\ndef a():\n    pass\n")["a"]
        self.assertEqual(e["decorators"], ["app.get"])
        self.assertEqual(e["kind"], "http-route")


# ---------------------------------------------------------------- M-23: stated invariants
def run_inv(files):
    d = tempfile.mkdtemp()
    try:
        for rel, t in files.items():
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as fh:
                fh.write(t)
        return I.analyze(d, sorted(files))
    finally:
        shutil.rmtree(d, True)


MUST = json.dumps({"invariants": [{"id": "APP-1", "kind": "must_check_before_call", "call": "release_funds", "requires": ["verify_two_person"]}]})
TEN = json.dumps({"invariants": [{"id": "APP-2", "kind": "tenant_column", "tables": ["invoices"], "column": "org_id"}]})


def inv(r, iid):
    return [(c["function"], c["line"]) for c in r["candidates"] if c["kind"] == "INV:" + iid]


class M23Invariants(unittest.TestCase):
    def test_nested_function_check_does_not_satisfy_outer(self):
        r = run_inv({".sdi-invariants.json": MUST, "a.py": "def outer():\n    def helper():\n        verify_two_person()\n    release_funds()\n"})
        self.assertEqual(inv(r, "APP-1"), [("outer", 4)])

    def test_nested_class_and_lambda_check_does_not_satisfy_outer(self):
        r = run_inv({".sdi-invariants.json": MUST,
                     "a.py": "def outer():\n    class K:\n        x = verify_two_person()\n    f = lambda: verify_two_person()\n    release_funds()\n"})
        self.assertEqual(inv(r, "APP-1"), [("outer", 5)])

    def test_outer_check_before_call_is_compliant(self):
        r = run_inv({".sdi-invariants.json": MUST,
                     "a.py": "def outer():\n    def helper():\n        pass\n    verify_two_person()\n    release_funds()\n"})
        self.assertEqual(inv(r, "APP-1"), [])

    def test_nested_function_judged_on_its_own_body(self):
        r = run_inv({".sdi-invariants.json": MUST,
                     "a.py": "def outer():\n    verify_two_person()\n    def later():\n        release_funds()\n    return later\n"})
        self.assertEqual(inv(r, "APP-1"), [("later", 4)])

    def test_update_without_tenant_column(self):
        r = run_inv({".sdi-invariants.json": TEN, "a.py": "Q = 'UPDATE invoices SET paid = 1 WHERE id = ?'\n"})
        self.assertEqual(inv(r, "APP-2"), [("", 1)])

    def test_update_with_tenant_column_is_compliant(self):
        r = run_inv({".sdi-invariants.json": TEN, "a.py": "Q = 'UPDATE invoices SET paid = 1 WHERE id = ? AND org_id = ?'\n"})
        self.assertEqual(inv(r, "APP-2"), [])

    def test_substring_of_another_identifier_is_not_the_column(self):
        r = run_inv({".sdi-invariants.json": TEN, "a.py": "Q = 'select * from invoices where parent_org_id = ?'\n"})
        self.assertEqual(inv(r, "APP-2"), [("", 1)])

    def test_column_only_outside_where_does_not_filter(self):
        r = run_inv({".sdi-invariants.json": TEN, "a.py": "Q = 'select org_id, total from invoices where id = ?'\n"})
        self.assertEqual(inv(r, "APP-2"), [("", 1)])

    def test_delete_and_insert_forms(self):
        r = run_inv({".sdi-invariants.json": TEN, "a.py": "A = 'delete from invoices where id = ?'\nB = 'delete from invoices where i.org_id = ?'\n"
                     "C = 'insert into invoices (id, total) values (?, ?)'\nD = 'insert into invoices (id, org_id) values (?, ?)'\n"})
        self.assertEqual(inv(r, "APP-2"), [("", 1), ("", 3)])


if __name__ == "__main__":
    unittest.main()
