import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "container"))
import scan


class Parsing(unittest.TestCase):
    def test_packages(self):
        groups = [{"ids": ["GHSA-x", "CVE-1"], "max_severity": "9.8"}, {"ids": ["GHSA-y"], "max_severity": ""}, {"ids": ["CVE-2", "MAL-1"]}]
        report = {"results": [{"source": {"path": "/c/package-lock.json"}, "packages": [{"package": {"name": "a", "version": "1"}, "groups": groups}]}]}
        found = scan.parse_osv(report, Path("/c"))
        self.assertEqual([(item["id"], item["level"]) for item in found], [("GHSA-x", "critical"), ("CVE-2", "critical"), ("GHSA-y", "unknown")])
        self.assertEqual(found[0]["file"], "package-lock.json")

    def test_names_manifests_that_were_only_partly_checked(self):
        output = ("failed resolution for tmp/scan-1/clone/api/pom.xml: failed resolving {Maven:a:b[Concrete:1] {}}: no answer\n"
                  "Error running transitivedependency/pomxml enricher: failed resolution for tmp/scan-1/clone/api/pom.xml: failed\n")
        self.assertEqual(scan.unresolved_files(output, Path("/tmp/scan-1/clone")), ["api/pom.xml"])
        self.assertEqual(scan.unresolved_files("End status: 1 dirs visited", Path("/tmp/scan-1/clone")), [])

    def test_secrets_keep_no_value(self):
        leak = {"RuleID": "jwt", "File": "a.env", "StartLine": 2, "Commit": "f" * 40, "Date": "2026-01-01T00:00:00Z", "Secret": "S3CRET", "Line": "S3CRET"}
        found = scan.parse_gitleaks([leak, {**leak, "File": "old.env"}], [{**leak, "File": "/c/a.env", "Commit": ""}], Path("/c"))
        self.assertEqual([(item["file"], item["current"]) for item in found], [("a.env", True), ("old.env", False)])
        self.assertNotIn("S3CRET", str(found))

    def test_only_a_failed_clone_explains_itself(self):
        command = [sys.executable, "-c", "import sys; print('private'); sys.stderr.write('no access'); raise SystemExit(3)"]
        with self.assertRaisesRegex(RuntimeError, "^git clone exited 3: no access$"):
            scan.run("git clone", command)
        with self.assertRaisesRegex(RuntimeError, "^osv-scanner exited 3$"):
            scan.run("osv-scanner", command)


if __name__ == "__main__":
    unittest.main()
