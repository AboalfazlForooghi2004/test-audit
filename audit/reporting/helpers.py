"""Shared rendering helpers for the audit reporting layer.

This module is the single home for the reporting-specific rendering helpers
used across the report builders (Requirement 12.4 single-definition-site):

* ``truncate_raw_output`` — truncate raw command output to a maximum length,
  matching the existing 500-character limit applied when rendering raw output
  (Requirement 6.4).

It also re-exports the badge lookups (``SEVERITY_BADGE``, ``ASSESSMENT_BADGE``
from :mod:`audit.constants`) and the report-traversal helpers
(``_get_section_checks``, ``_find_check`` from :mod:`audit.report_utils`) so
reporting code can obtain all shared rendering primitives from one place. Those
symbols keep their canonical definition site in their respective foundation
modules; this module only re-exports them.

Importing this module performs no side effects.
"""

from __future__ import annotations

from audit.constants import ASSESSMENT_BADGE, SEVERITY_BADGE
from audit.report_utils import _find_check, _get_section_checks

__all__ = [
    "SEVERITY_BADGE",
    "ASSESSMENT_BADGE",
    "_get_section_checks",
    "_find_check",
    "truncate_raw_output",
]


def truncate_raw_output(text: str, limit: int = 500) -> str:
    """کوتاه کردن raw_output به حداکثر limit کاراکتر."""
    if len(text) <= limit:
        return text
    return text[:limit] + "\n[... truncated]"
