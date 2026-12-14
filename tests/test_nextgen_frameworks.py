"""Framework-default verification: positive and negative case for each of the 12 frameworks. Framework presence is never protection."""
import os
import shutil
import tempfile
import unittest

from alharazin_security import frameworks as F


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


class Detection(Base):
    def test_nothing_detected_in_empty_tree(self):
        self.assertEqual(F.scan(self.d)["frameworks"], {})

    def test_a_word_in_prose_is_not_a_framework(self):
        self.w("README.md", "We considered django and rails.\n")
        self.assertEqual(F.scan(self.d)["frameworks"], {})


class Frameworks(Base):
    def test_nextjs(self):
        self.w("package.json", '{"dependencies": {"next": "14.2.0"}}')
        self.assertEqual(self.st("nextjs", "csrf"), "inherited")
        self.assertEqual(self.st("nextjs", "security-headers"), "no-default")
        self.w("next.config.js", "module.exports = { experimental: { serverActions: { allowedOrigins: ['*.example.com'] } } }\n")
        self.assertEqual(self.st("nextjs", "csrf"), "overridden")

    def test_fastapi(self):
        self.w("requirements.txt", "fastapi==0.110\n")
        self.assertEqual(self.st("fastapi", "csrf"), "no-default")
        self.assertEqual(self.st("fastapi", "rate-limit"), "no-default")
        self.w("main.py", "from slowapi import Limiter\n")
        # was "present": that assertion encoded FW-01 (an import is not an applied control; codex ver2 M-20)
        self.assertEqual(self.st("fastapi", "rate-limit"), "imported")
        self.w("main.py", "from slowapi import Limiter\napp.state.limiter = limiter\n@app.get('/')\n@limiter.limit('5/minute')\nasync def r(request): pass\n")
        self.assertEqual(self.st("fastapi", "rate-limit"), "present")

    def test_aspnetcore(self):
        self.w("App.csproj", '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n')
        self.assertEqual(self.st("aspnetcore", "csrf"), "inherited")
        self.w("Program.cs", "builder.Services.AddAntiforgery();\n")
        self.assertEqual(self.st("aspnetcore", "csrf"), "ineffective")
        self.w("Program.cs", "builder.Services.AddAntiforgery();\napp.UseAntiforgery();\napp.UseHsts();\n")
        self.assertEqual(self.st("aspnetcore", "csrf"), "present")
        self.assertEqual(self.st("aspnetcore", "hsts"), "present")

    def test_gin(self):
        self.w("go.mod", "module x\nrequire github.com/gin-gonic/gin v1.9.1\n")
        self.assertEqual(self.st("gin", "csrf"), "no-default")
        self.w("main.go", 'import "github.com/utrack/gin-csrf"\n')
        # was "present": that assertion encoded FW-01 (an import is not an applied control; codex ver2 M-20)
        self.assertEqual(self.st("gin", "csrf"), "imported")
        self.w("main.go", 'import "github.com/utrack/gin-csrf"\nr.Use(csrf.Middleware(csrf.Options{Secret: "s"}))\n')
        self.assertEqual(self.st("gin", "csrf"), "present")

    def test_echo(self):
        self.w("go.mod", "module x\nrequire github.com/labstack/echo/v4 v4.11.0\n")
        self.assertEqual(self.st("echo", "csrf"), "no-default")
        self.w("main.go", "e.Use(middleware.CSRF())\ne.Use(middleware.SecureWithConfig(middleware.SecureConfig{HSTSMaxAge: 3600}))\n")
        self.assertEqual((self.st("echo", "csrf"), self.st("echo", "hsts")), ("present", "present"))

    def test_laravel(self):
        self.w("composer.json", '{"require": {"laravel/framework": "^11.0"}}')
        self.assertEqual(self.st("laravel", "csrf"), "inherited")
        self.w("bootstrap/app.php", "$middleware->validateCsrfTokens(except: ['stripe/*']);\n")
        self.assertEqual(self.st("laravel", "csrf"), "overridden")

    def test_symfony(self):
        self.w("composer.json", '{"require": {"symfony/framework-bundle": "^7.0"}}')
        self.assertEqual(self.st("symfony", "csrf"), "no-default")       # no security-csrf package: no default
        self.w("composer.json", '{"require": {"symfony/framework-bundle": "^7.0", "symfony/security-csrf": "^7.0"}}')
        self.assertEqual(self.st("symfony", "csrf"), "inherited")
        self.w("config/packages/framework.yaml", "framework:\n  csrf_protection: false\n")
        self.assertEqual(self.st("symfony", "csrf"), "disabled")

    def test_django(self):
        self.w("requirements.txt", "django==5.0\n")
        self.assertEqual(self.st("django", "csrf"), "no-default")        # present framework, middleware not listed: not protected
        self.w("proj/settings.py", "MIDDLEWARE = [\n  'django.middleware.csrf.CsrfViewMiddleware',\n]\n")
        self.assertEqual(self.st("django", "csrf"), "inherited")
        self.w("app/views.py", "@csrf_exempt\ndef hook(r): pass\n")
        self.assertEqual(self.st("django", "csrf"), "overridden")

    def test_django_ignored_setting_is_ineffective(self):
        self.w("requirements.txt", "django==5.0\n")
        self.w("proj/settings.py", "MIDDLEWARE_CLASSES = [\n  'django.middleware.csrf.CsrfViewMiddleware',\n]\n")
        self.assertEqual(self.st("django", "csrf"), "ineffective")

    def test_flask(self):
        self.w("app.py", "from flask import Flask\nfrom flask_wtf.csrf import CSRFProtect\napp = Flask(__name__)\n")
        self.assertEqual(self.st("flask", "csrf"), "ineffective")         # imported, never constructed
        self.w("app.py", "from flask import Flask\nfrom flask_wtf.csrf import CSRFProtect\napp = Flask(__name__)\nCSRFProtect(app)\n")
        self.assertEqual(self.st("flask", "csrf"), "present")
        self.w("config.py", "WTF_CSRF_ENABLED = False\n")
        self.assertEqual(self.st("flask", "csrf"), "disabled")

    def test_spring_boot(self):
        self.w("pom.xml", "<artifactId>spring-boot-starter-web</artifactId>\n")
        self.assertEqual(self.st("spring-boot", "csrf"), "no-default")     # web starter alone: no Spring Security defaults
        self.w("pom.xml", "<artifactId>spring-boot-starter-web</artifactId>\n<artifactId>spring-boot-starter-security</artifactId>\n")
        self.assertEqual(self.st("spring-boot", "csrf"), "inherited")
        self.w("src/Sec.java", "http.csrf(AbstractHttpConfigurer::disable);\n")
        self.assertEqual(self.st("spring-boot", "csrf"), "disabled")
        self.assertEqual(self.st("spring-boot", "security-headers"), "inherited")

    def test_express(self):
        self.w("package.json", '{"dependencies": {"express": "^4.19.0", "helmet": "^7.0.0"}}')
        self.w("server.js", "const helmet = require('helmet');\nconst app = require('express')();\n")
        self.assertEqual(self.st("express", "security-headers"), "ineffective")
        self.assertEqual(self.st("express", "csrf"), "no-default")
        self.w("server.js", "const helmet = require('helmet');\nconst app = require('express')();\napp.use(helmet());\n")
        self.assertEqual(self.st("express", "security-headers"), "present")

    def test_nestjs(self):
        self.w("package.json", '{"dependencies": {"@nestjs/core": "^10.0.0"}}')
        self.assertEqual(self.st("nestjs", "rate-limit"), "no-default")
        self.w("src/app.module.ts", "ThrottlerModule.forRoot([{ ttl: 60000, limit: 10 }])\n")
        self.assertEqual(self.st("nestjs", "rate-limit"), "present")

    def test_rails(self):
        self.w("Gemfile", "gem 'rails', '~> 7.1'\n")
        self.w("app/controllers/application_controller.rb", "class ApplicationController < ActionController::Base\nend\n")
        self.assertEqual(self.st("rails", "csrf"), "inherited")
        self.w("app/controllers/hooks_controller.rb", "class HooksController < ApplicationController\n  skip_forgery_protection\nend\n")
        self.assertEqual(self.st("rails", "csrf"), "overridden")

    def test_rails_api_only_has_no_csrf_default(self):
        self.w("Gemfile", "gem 'rails', '~> 7.1'\n")
        self.w("app/controllers/application_controller.rb", "class ApplicationController < ActionController::API\nend\n")
        self.assertEqual(self.st("rails", "csrf"), "no-default")


if __name__ == "__main__":
    unittest.main()
