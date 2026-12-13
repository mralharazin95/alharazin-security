"""Maturity round (bench4 diagnosis): osv-scanner adapter — exact manifest pins without a lockfile are scanned through a CycloneDX SBOM and
reported at the manifest line; duplicate groups produce one record; absolute paths are made relative with realpath on both sides."""
import json, os, shutil, tempfile, unittest

from alharazin_security import adapters as A, findings as F


class Pins(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)

    def w(self, rel, text):
        p = os.path.join(self.d, rel); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(text)

    def test_exact_pins_only_and_only_without_a_lockfile(self):
        self.w("Gemfile", "source 'https://rubygems.org'\ngem 'rails', '~> 7.0'\ngem 'nokogiri', '1.10.3'\ngem \"pg\", \"= 1.5.4\"\n")
        self.w("web/package.json", json.dumps({"dependencies": {"lodash": "4.17.15", "react": "^18.2.0"}, "devDependencies": {"jest": "29.7.0"}}, indent=1))
        self.w("shop/composer.json", json.dumps({"require": {"php": "^8.1", "guzzlehttp/guzzle": "7.4.0", "laravel/framework": "^10.0"}}, indent=1))
        self.w("locked/package.json", json.dumps({"dependencies": {"express": "4.17.1"}})); self.w("locked/package-lock.json", "{}")
        pins = A.manifest_pins(self.d)
        self.assertEqual(sorted(pins), ["pkg:composer/guzzlehttp/guzzle@7.4.0", "pkg:gem/nokogiri@1.10.3", "pkg:gem/pg@1.5.4",
                                        "pkg:npm/jest@29.7.0", "pkg:npm/lodash@4.17.15"])
        self.assertEqual((pins["pkg:gem/nokogiri@1.10.3"]["file"], pins["pkg:gem/nokogiri@1.10.3"]["line"]), ("Gemfile", 3))
        self.assertEqual(pins["pkg:npm/lodash@4.17.15"]["file"], "web/package.json")
        self.assertTrue(A.OsvScanner().targets_present(self.d))

    def test_parse_maps_sbom_results_to_the_manifest_dedups_and_fixes_paths(self):
        self.w("Gemfile", "gem 'nokogiri', '1.10.3'\n"); self.w("requirements.txt", "pyyaml==5.3.1\n")
        ad = A.OsvScanner(); out = os.path.join(self.d, "o.json")
        argv = ad.argv(self.d, out)
        self.assertIn("-L", argv); sbom = argv[argv.index("-L") + 1]
        self.assertEqual(json.load(open(sbom))["components"][0]["purl"], "pkg:gem/nokogiri@1.10.3")
        grp = {"ids": ["GHSA-x", "PYSEC-2021-142"]}
        vul = [{"id": "GHSA-x"}, {"id": "PYSEC-2021-142"}]
        doc = {"results": [
            {"source": {"path": os.path.realpath(sbom), "type": "sbom"}, "packages": [{"package": {"name": "nokogiri", "version": "1.10.3", "ecosystem": "RubyGems"}, "vulnerabilities": [{"id": "GHSA-n"}], "groups": [{"ids": ["GHSA-n"]}]}]},
            {"source": {"path": os.path.join(os.path.realpath(self.d), "requirements.txt")}, "packages": [
                {"package": {"name": "pyyaml", "version": "5.3.1", "ecosystem": "PyPI"}, "vulnerabilities": vul, "groups": [grp, grp]}]}]}
        json.dump(doc, open(out, "w"))
        res, _ = ad.parse(out, self.d)
        by = {f.evidence["package"]: f for f in res}
        self.assertEqual(len(res), 2)                                                      # the duplicated group is one record
        self.assertEqual((by["nokogiri"].file, by["nokogiri"].line), ("Gemfile", 1)); self.assertIn("no lockfile", by["nokogiri"].evidence["applicability"])
        self.assertEqual(by["pyyaml"].file, "requirements.txt")                           # not ../../../private/...
        self.assertEqual(len({f.id for f in res}), len(res))


if __name__ == "__main__":
    unittest.main()


class MorePins(unittest.TestCase):
    def test_gradle_nuget_cargo_exact_pins_only(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        open(os.path.join(d, "build.gradle.kts"), "w").write('dependencies {\n  implementation("org.yaml:snakeyaml:1.29")\n  implementation("io.ktor:ktor-server-core:2.+")\n}\n')
        open(os.path.join(d, "App.csproj"), "w").write('<Project>\n  <ItemGroup>\n    <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />\n    <PackageReference Include="Serilog" Version="[3.0,4.0)" />\n  </ItemGroup>\n</Project>\n')
        open(os.path.join(d, "Cargo.toml"), "w").write('[dependencies]\ntokio = "1.20"\nhyper = "=0.14.10"\nserde = { version = "=1.0.100", features = ["derive"] }\n')
        pins = A.manifest_pins(d)
        self.assertEqual(sorted(pins), ["pkg:cargo/hyper@0.14.10", "pkg:cargo/serde@1.0.100", "pkg:maven/org.yaml/snakeyaml@1.29", "pkg:nuget/Newtonsoft.Json@12.0.1"])
        self.assertEqual(pins["pkg:maven/org.yaml/snakeyaml@1.29"]["line"], 2)
