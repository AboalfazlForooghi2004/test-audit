"""Shared constant values for the audit package.

This module defines the check-status constants used throughout the audit
(``STATUS_PASS``, ``STATUS_FAIL``, ``STATUS_WARN``, ``STATUS_SKIP``) and the
display badge lookups used when rendering reports (``SEVERITY_BADGE`` for
finding severities and ``ASSESSMENT_BADGE`` for overall assessment outcomes).

These values were moved verbatim from the original ``monitor.py`` to preserve
existing behavior. The module has no import-time side effects.
"""

from typing import Dict

# ── Check status constants ───────────────────────────────────────────────────
STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"
STATUS_WARN = "WARN"
STATUS_SKIP = "SKIP"


# ── Report badge lookups ─────────────────────────────────────────────────────
SEVERITY_BADGE: Dict[str, str] = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
}

ASSESSMENT_BADGE: Dict[str, str] = {
    "PASS":        "✅",
    "CONDITIONAL": "⚠️",
    "FAIL":        "🔴",
}
