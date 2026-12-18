"""SWE Test Patch Leakage Auditor: detects test tampering and assertion weakening in agent diffs."""
from .core import (
    AuditFinding,
    AuditorPolicy,
    PatchAuditError,
    PatchAuditReport,
    audit_patch_text,
    is_test_file_path,
)

__version__ = "0.1.0"
__all__ = [
    "AuditFinding",
    "AuditorPolicy",
    "PatchAuditError",
    "PatchAuditReport",
    "audit_patch_text",
    "is_test_file_path",
]
