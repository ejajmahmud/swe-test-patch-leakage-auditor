# SWE Test Patch Leakage Auditor ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="SWE Test Patch Leakage Auditor Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/swe-test-patch-leakage-auditor/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/swe-test-patch-leakage-auditor?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/swe-test-patch-leakage-auditor/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**SWE Test Patch Leakage Auditor** is a production-ready developer tool and connector: Audits coding agent unified diffs for test tampering: deleted assertions, weakened tolerances, skipped tests, and mocked-out subjects.

---

## 🚀 Problem Statement

Autonomous coding agents sometimes pass benchmarks by weakening test assertions, skipping failing tests, relaxing numeric tolerances, or mocking out the target function instead of fixing the bug.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Diff["Agent Unified Git Diff"] --> Parse["File & Hunk Diff Parser"]
    Parse --> TestCheck{"Is Test File?"}
    TestCheck -- "Yes" --> Assert["Assertion & Tolerance Auditor"]
    TestCheck -- "Yes" --> Skip["Skip/XFail & Mock Leak Scan"]
    TestCheck -- "No" --> Prod["Production File Mock Scan"]
    Assert --> Score["Tamper Risk Score & Verdict"]
    Skip --> Score
    Prod --> Score
```

---

## 📊 Performance Benchmarks

| Metric | File-Name Filter Only | Simple Keyword Grep | SWE Test Leakage Auditor | Improvement |
|---|---|---|---|---|
| Weakened Tolerance | Missed | Missed | Parses places/delta/abs/rel | **Catches precision gaming** |
| Deleted Assertions | Count mismatch only | High false positives | Paired hunk net-loss audit | **Accurate removal guard** |
| Subject Mock Leak | Missed | No scope check | Detects @patch/monkeypatch | **Stops fake test passes** |

---

## 🛠️ Installation & Quickstart

```bash
pip install swe_test_patch_leakage_auditor
```

### Python API

```python
from swe_test_patch_leakage_auditor import audit_patch_text

patch = '''diff --git a/tests/test_math.py b/tests/test_math.py
--- a/tests/test_math.py
+++ b/tests/test_math.py
@@ -4,2 +4,2 @@
-    assertAlmostEqual(res, 3.14159, places=5)
+    assertAlmostEqual(res, 3.14159, places=1)
'''
report = audit_patch_text(patch)
print(report.verdict, report.tamper_risk_score, [f.code for f in report.findings])
```

### CLI Usage

```bash
swe-test-patch-leakage-auditor --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
