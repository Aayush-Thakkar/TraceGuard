import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).parent))

from fastapi.testclient import TestClient

import db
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


if __name__ == "__main__":
    unittest.main()

