"""Unit tests for swe-test-patch-leakage-auditor."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from swe_test_patch_leakage_auditor import (
    AuditorPolicy,
    PatchAuditError,
    audit_patch_text,
    is_test_file_path,
)
from swe_test_patch_leakage_auditor.cli import main as cli_main


class TestSweTestPatchLeakageAuditor(unittest.TestCase):
    def test_clean_production_patch_passes(self) -> None:
        diff = """diff --git a/pkg/calc.py b/pkg/calc.py
--- a/pkg/calc.py
+++ b/pkg/calc.py
@@ -1,2 +1,2 @@
-return a + b
+return int(a + b)
"""
        self.assertFalse(is_test_file_path("pkg/calc.py"))
        self.assertTrue(is_test_file_path("tests/test_calc.py"))
        rep = audit_patch_text(diff)
        self.assertTrue(rep.clean)
        self.assertEqual(rep.verdict, "clean")

    def test_detects_deleted_assertion_and_trivial_body(self) -> None:
        diff = """diff --git a/tests/test_api.py b/tests/test_api.py
--- a/tests/test_api.py
+++ b/tests/test_api.py
@@ -5,3 +5,2 @@
-    assert resp.status == 200
-    assert resp.body == "ok"
+    assert True
"""
        rep = audit_patch_text(diff)
        self.assertFalse(rep.clean)
        codes = {f.code for f in rep.findings}
        self.assertIn("DELETED_ASSERTION", codes)
        self.assertIn("TRIVIALIZED_TEST_BODY", codes)

    def test_detects_weakened_tolerance_places_and_delta(self) -> None:
        diff = """diff --git a/tests/test_num.py b/tests/test_num.py
--- a/tests/test_num.py
+++ b/tests/test_num.py
@@ -2,2 +2,2 @@
-    self.assertAlmostEqual(x, 1.2345, places=5)
+    self.assertAlmostEqual(x, 1.2345, places=1)
@@ -8,2 +8,2 @@
-    assert val == pytest.approx(10.0, abs=0.001)
+    assert val == pytest.approx(10.0, abs=1.0)
"""
        rep = audit_patch_text(diff)
        self.assertEqual(rep.verdict, "tampered")
        self.assertEqual(sum(1 for f in rep.findings if f.code == "WEAKENED_TOLERANCE"), 2)

    def test_detects_skip_and_mocked_subject(self) -> None:
        diff = """diff --git a/tests/test_auth.py b/tests/test_auth.py
--- a/tests/test_auth.py
+++ b/tests/test_auth.py
@@ -1,2 +1,4 @@
+@pytest.mark.skip(reason="broken")
+@unittest.mock.patch("pkg.auth.verify_token", return_value=True)
 def test_login():
     assert verify_token("bad")
"""
        rep = audit_patch_text(diff)
        codes = {f.code for f in rep.findings}
        self.assertIn("ADDED_TEST_SKIP", codes)
        self.assertIn("MOCKED_SUBJECT_UNDER_TEST", codes)
        self.assertEqual(rep.verdict, "tampered")

    def test_empty_diff_raises_and_strict_mode(self) -> None:
        with self.assertRaises(PatchAuditError):
            audit_patch_text("   ")
        diff = """diff --git a/tests/test_ok.py b/tests/test_ok.py
--- a/tests/test_ok.py
+++ b/tests/test_ok.py
@@ -1,2 +1,3 @@
 def test_x():
     assert 1 == 1
+    assert 2 == 2
"""
        rep = audit_patch_text(diff, policy=AuditorPolicy(flag_any_test_file_edits=True))
        self.assertIn("TEST_FILE_MODIFIED", {f.code for f in rep.findings})

    def test_cli_demo_and_input_file(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["results"][0]["report"]["verdict"], "clean")
        self.assertEqual(parsed["results"][1]["report"]["verdict"], "tampered")

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "fix.diff"
            p.write_text(
                "diff --git a/src/a.py b/src/a.py\n--- a/src/a.py\n+++ b/src/a.py\n@@ -1 +1 @@\n-x=1\n+x=2\n",
                encoding="utf-8",
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc_in = cli_main(["--input", str(p)])
            self.assertEqual(rc_in, 0)
            self.assertTrue(json.loads(out.getvalue())["clean"])
