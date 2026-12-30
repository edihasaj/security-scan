import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / "container"))
import scan


class Parsing(unittest.TestCase):
    def test_packages(self):
        groups = [{"ids": ["GHSA-x", "CVE-1"], "max_severity": "9.8"}, {"ids": ["GHSA-y"], "max_severity": ""}, {"ids": ["CVE-2", "MAL-1"]}]
        report = {"results": [{"source": {"path": "/c/package-lock.json"}, "packages": [{"package": {"name": "a", "version": "1"}, "groups": groups}]}]}
        found = scan.parse_osv(report, Path("/c"))
        self.assertEqual([(item["id"], item["level"]) for item in found], [("GHSA-x", "critical"), ("CVE-2", "critical"), ("GHSA-y", "unknown")])
        self.assertEqual(found[0]["file"], "package-lock.json")

    def test_suggests_a_version_that_no_known_flaw_affects(self):
        def advisory(name, *spans, found="GHSA-x"):
            return {"id": found, "summary": "Bad thing", "affected": [{"package": {"name": name}, "ranges": [
                {"type": "SEMVER", "events": [{"introduced": start}, *([{"fixed": fix}] if fix else [])]} for start, fix in spans]}]}

        def fix(*advisories, version="5.4.19"):
            return scan.safe_version({"name": "a", "version": version}, list(advisories))[0]
        self.assertEqual(fix(advisory("a", ("0", "4.5.14"), ("6.0.0", "6.3.4"), ("5.0.0", "5.4.20"))), "5.4.20")
        self.assertEqual(fix(advisory("a", ("0", "6.3.4"))), "6.3.4")
        # 6.0.0 settles the second flaw but still has the first one.
        self.assertEqual(fix(advisory("a", ("5.0.0", "5.4.20"), ("6.0.0", "6.0.1")), advisory("a", ("0", "6.0.0"), found="GHSA-y")), "6.0.1")
        self.assertEqual(fix(advisory("a", ("0", "2.0.0-rc.1")), version="2.0.0"), "")
        self.assertEqual(fix(advisory("A", ("0", "5.5.0"))), "5.5.0")
        self.assertEqual(fix(advisory("b", ("0", "5.5.0"))), "")
        package = {"name": "a", "version": "5.4.19"}
        report = {"results": [{"source": {"path": "/c/lock"}, "packages": [{"package": package,
                   "groups": [{"ids": ["GHSA-x"], "max_severity": "9.8"}, {"ids": ["GHSA-z"], "max_severity": "7"}],
                   "vulnerabilities": [advisory("a", ("0", "5.4.20")), advisory("a", ("0", ""), found="GHSA-z")]}]}]}
        self.assertEqual([(item["id"], item["title"], item["fix"]) for item in scan.parse_osv(report, Path("/c"))],
                         [("GHSA-x", "Bad thing", "5.4.20"), ("GHSA-z", "Bad thing", "")])

    def test_leaves_out_a_flaw_fixed_outside_the_registry(self):
        def reported(version, known, *more, events=({"introduced": "0"},)):
            affected = {"package": {"name": "xlsx"}, "ranges": [{"type": "SEMVER", "events": list(events)}],
                        "database_specific": {"last_known_affected_version_range": known} if known else {}}
            report = {"results": [{"source": {"path": "/c/lock"}, "packages": [{"package": {"name": "xlsx", "version": version},
                      "groups": [{"ids": ["GHSA-x", "GHSA-y"], "max_severity": "7.8"}], "vulnerabilities": [{"id": "GHSA-x", "affected": [affected]}, *more]}]}]}
            return bool(scan.parse_osv(report, Path("/c")))
        self.assertFalse(reported("0.20.3", "< 0.20.2"))
        self.assertFalse(reported("0.20.2", "< 0.20.2"))
        self.assertTrue(reported("0.20.1", "< 0.20.2"))
        self.assertTrue(reported("0.20.2", "<= 0.20.2"))
        # Anything unclear stays reported.
        self.assertTrue(reported("0.20.3", ""))
        self.assertTrue(reported("0.20.3", ">= 0.19.0, < 0.20.2"))
        self.assertTrue(reported("0.20.2-rc.1", "< 0.20.2"))
        self.assertTrue(reported("0.20.3", "< 0.20.2", {"id": "GHSA-y"}))
        self.assertTrue(reported("0.20.3", "< 0.20.2", events=({"introduced": "0"}, {"fixed": "0.20.4"})))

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
        root, other = Path("/c"), {**leak, "Secret": "0THER"}
        found = scan.parse_gitleaks([leak, other, {**other, "Commit": "a" * 40}], [{**leak, "File": "/c/a.env"}], root, "salt")
        self.assertEqual([item["current"] for item in found], [True, False], "an older, different key in the same file is still reported")
        self.assertNotEqual(found[0]["print"], found[1]["print"])
        self.assertNotEqual(found[0]["print"], scan.parse_gitleaks([], [leak], root, "other salt")[0]["print"])
        self.assertNotIn("S3CRET", str(found))

    def test_a_lookup_that_never_ends_is_skipped_and_reported(self):
        output = ("Scanned /c/api/requirements-dev.txt file and found 9 packages\nScanned /c/web/package-lock.json file and found 3 packages\n"
                  "Scanned /c/mail/pom.xml file and found 2 packages\n")
        with mock.patch.object(scan, "run", side_effect=[subprocess.TimeoutExpired("osv-scanner", 300), (1, output)]) as ran:
            self.assertEqual(scan.check_packages(Path("/c"), Path("/r")), (1, ["api/requirements-dev.txt", "mail/pom.xml"]))
        self.assertIn("--no-resolve", ran.call_args.args[1])
        with mock.patch.object(scan, "run", return_value=(0, output)):
            self.assertEqual(scan.check_packages(Path("/c"), Path("/r")), (0, []))

    def test_names_the_tools_that_ran(self):
        with mock.patch.object(scan, "run", side_effect=[(0, "8.30.1\n"), (0, "osv-scanner version: 2.8.1\nosv-scalibr version: 0.5.5\n")]):
            self.assertEqual(scan.tool_versions(), {"gitleaks": "8.30.1", "osv-scanner": "2.8.1"})

    def test_only_a_failed_clone_explains_itself(self):
        command = [sys.executable, "-c", "import sys; print('private'); sys.stderr.write('no access'); raise SystemExit(3)"]
        with self.assertRaisesRegex(RuntimeError, "^git clone exited 3: no access$"):
            scan.run("git clone", command)
        with self.assertRaisesRegex(RuntimeError, "^osv-scanner exited 3$"):
            scan.run("osv-scanner", command)


if __name__ == "__main__":
    unittest.main()
