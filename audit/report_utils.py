"""Foundation-level report helper functions for the audit package.

This module defines the two pure report-traversal helpers used by both the
correlation logic and the reporting layer: ``_get_section_checks`` and
``_find_check``. They operate solely on :mod:`audit.models` data and have no
dependency on the reporting package, so placing them here gives a single
definition site (Requirement 12.4) without introducing a layering violation
between ``correlation`` (logic) and ``reporting`` (output).

These helpers were moved verbatim from ``monitor.py`` to preserve existing
behavior. Importing this module performs no side effects.
"""

from __future__ import annotations

from typing import List, Optional

from audit.models import CheckResult, HostReport


def _get_section_checks(report: HostReport, section_title: str) -> List[CheckResult]:
    """یافتن تمام CheckResult‌های یک section خاص از HostReport"""
    for section in report.sections:
        if section.title == section_title:
            return section.checks
    return []


def _find_check(checks: List[CheckResult], name_fragment: str) -> Optional[CheckResult]:
    """یافتن اولین CheckResult که name_fragment در نامش وجود دارد (case-insensitive)"""
    name_lower = name_fragment.lower()
    for c in checks:
        if name_lower in c.name.lower():
            return c
    return None
