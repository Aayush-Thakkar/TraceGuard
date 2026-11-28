import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

os.environ.setdefault("OFFLINE_MODE", "true")

sys.path.insert(0, str(Path(__file__).parent))

from fastapi.testclient import TestClient

import db
import intelligence
import main
from parsers import parse_manifest

DEMO_DIR = Path(__file__).resolve().parent.parent / "demo_manifests"


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test.db"
        db.DB_PATH = self.db_path
        db.init_db(self.db_path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse_requirements_demo(self):
        content = (DEMO_DIR / "outdated-python" / "requirements.txt").read_bytes()
        parsed = parse_manifest("requirements.txt", content)
        self.assertEqual(parsed["ecosystem"], "pypi")
        names = {n["name"]: n["version"] for n in parsed["tree"]["nodes"]}
        self.assertEqual(names["requests"], "2.25.0")
        self.assertEqual(names["urllib3"], "1.26.4")

    def test_parse_package_lock_unreachable_lodash(self):
        content = (DEMO_DIR / "unreachable-lodash" / "package-lock.json").read_bytes()
        parsed = parse_manifest("package-lock.json", content)
        self.assertEqual(parsed["ecosystem"], "npm")
        nodes = {n["name"]: n for n in parsed["tree"]["nodes"]}
        self.assertTrue(nodes["express"]["direct"])
        self.assertFalse(nodes["lodash"]["direct"])
        self.assertIn({"source": "mocha@10.2.0", "target": "lodash@4.17.15"}, parsed["tree"]["edges"])

    def test_parse_package_lock_typosquat(self):
        content = (DEMO_DIR / "typosquat-crossenv" / "package-lock.json").read_bytes()
        parsed = parse_manifest("package-lock.json", content)
        names = {n["name"] for n in parsed["tree"]["nodes"]}
        self.assertIn("cross-env", names)
        self.assertIn("crossenv", names)

    def test_scan_and_get_session_endpoints(self):
        with TestClient(main.app) as client:
            content = (DEMO_DIR / "outdated-python" / "requirements.txt").read_bytes()
            res = client.post("/api/scan", files={"file": ("requirements.txt", content, "text/plain")})
            self.assertEqual(res.status_code, 200)
            data = res.json()
            sid = data["session_id"]

            res2 = client.get(f"/api/sessions/{sid}")
            self.assertEqual(res2.status_code, 200)
            self.assertEqual(res2.json()["filename"], "requirements.txt")
            self.assertEqual(len(res2.json()["tree"]["nodes"]), 5)

            bad = client.post("/api/scan", files={"file": ("notes.md", b"hello", "text/plain")})
            self.assertEqual(bad.status_code, 400)

            missing = client.get("/api/sessions/doesnotexist")
            self.assertEqual(missing.status_code, 404)

            inv = client.post(
                "/api/investigate",
                json={"session_id": sid, "package": "requests", "mode": "explain"},
            )
            self.assertEqual(inv.status_code, 200)
            self.assertEqual(inv.json()["package"], "requests")
            self.assertTrue(len(inv.json()["evidence"]) > 0)

            rep = client.get(f"/api/report/{sid}")
            self.assertEqual(rep.status_code, 200)
            self.assertIn("1 investigations recorded", rep.json()["summary"])

            # Verify enriched fields and lowercase enums are exposed on /api/scan
            findings = data["findings"]
            self.assertTrue(len(findings) > 0)
            req_finding = next(f for f in findings if f["package"] == "requests")
            self.assertEqual(req_finding["type"], "cve")
            self.assertEqual(req_finding["severity"], "medium")
            self.assertEqual(req_finding["exposure_status"], "direct_prod")
            self.assertEqual(req_finding["fixed_version"], "2.31.0")
            self.assertTrue(len(req_finding["references"]) > 0)
            self.assertIn("aliases", req_finding["evidence"])

    def test_parse_package_lock_multi_version_and_dev_resolution(self):
        lock = {
            "name": "app",
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"pkg-a": "^1.0.0"}, "devDependencies": {"pkg-b": "^1.0.0"}},
                "node_modules/pkg-a": {"version": "1.0.0", "dependencies": {"lodash": "4.17.20"}},
                "node_modules/pkg-a/node_modules/lodash": {"version": "4.17.20"},
                "node_modules/pkg-b": {"version": "1.0.0", "dev": True, "dependencies": {"lodash": "4.17.21"}},
                "node_modules/lodash": {"version": "4.17.21", "dev": True},
            },
        }
        parsed = parse_manifest("package-lock.json", json.dumps(lock).encode("utf-8"))
        edges = {(e["source"], e["target"]) for e in parsed["tree"]["edges"]}
        self.assertIn(("pkg-a@1.0.0", "lodash@4.17.20"), edges)
        self.assertIn(("pkg-b@1.0.0", "lodash@4.17.21"), edges)
        self.assertNotIn(("pkg-a@1.0.0", "lodash@4.17.21"), edges)

        nodes = {n["id"]: n for n in parsed["tree"]["nodes"]}
        self.assertFalse(nodes["lodash@4.17.20"]["dev"])
        self.assertTrue(nodes["lodash@4.17.21"]["dev"])

        # Transitive prod lodash is reachable; dev-only lodash is not.
        findings = intelligence.analyze_packages("npm", parsed["tree"]["nodes"])
        lodash_finding = next(f for f in findings if f["package"] == "lodash")
        self.assertTrue(lodash_finding["reachable"])
        self.assertEqual(lodash_finding["exposure_status"], "transitive_prod")

    def test_osv_and_db_keyed_by_version_no_duplicates(self):
        lock = {
            "name": "app",
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"lodash": "4.17.21", "mocha": "^10.0.0"}},
                "node_modules/lodash": {"version": "4.17.21"},
                "node_modules/mocha": {"version": "10.2.0", "dependencies": {"lodash": "4.17.15"}},
                "node_modules/mocha/node_modules/lodash": {"version": "4.17.15"},
            },
        }
        with TestClient(main.app) as client:
            res = client.post(
                "/api/scan",
                files={"file": ("package-lock.json", json.dumps(lock).encode("utf-8"), "application/json")},
            )
            self.assertEqual(res.status_code, 200)
            data = res.json()
            lodash_findings = [f for f in data["findings"] if f["package"] == "lodash"]
            self.assertEqual(len(lodash_findings), 1)
            self.assertEqual(lodash_findings[0]["version"], "4.17.15")

            res2 = client.get(f"/api/sessions/{data['session_id']}")
            self.assertEqual(res2.status_code, 200)
            session_lodash = [f for f in res2.json()["findings"] if f["package"] == "lodash"]
            self.assertEqual(len(session_lodash), 1)

    def test_typosquat_false_positives_and_input_limits(self):
        for benign in ("debut", "reacts", "uuids"):
            self.assertIsNone(intelligence.detect_typosquat("npm", benign))
        self.assertIsNotNone(intelligence.detect_typosquat("npm", "crossenv"))

        with TestClient(main.app) as client:
            too_big = b"x" * (main.MAX_UPLOAD_BYTES + 1)
            res = client.post("/api/scan", files={"file": ("requirements.txt", too_big, "text/plain")})
            self.assertEqual(res.status_code, 413)

            bad_mode = client.post(
                "/api/investigate",
                json={"session_id": "abc", "package": "requests", "mode": "bogus"},
            )
            self.assertEqual(bad_mode.status_code, 422)


if __name__ == "__main__":
    unittest.main()

