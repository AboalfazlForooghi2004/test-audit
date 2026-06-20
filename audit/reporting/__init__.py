"""Reporting sub-package for the Tartanak SDN Audit package.

This package contains the output/rendering layer of the audit: shared rendering
helpers, the LLM client, and the report builders/reporters. It re-exports the
public reporting API so callers can import everything from one place
(Requirements 7.1, 7.2):

* Builders — ``ReportBuilder``, ``CompactReportBuilder``,
  ``ProfessionalReportBuilder`` (from :mod:`audit.reporting.builders`).
* LLM client — ``LLMClient`` (from :mod:`audit.reporting.llm`).
* Reporters — ``DifferentialReporter`` (from
  :mod:`audit.reporting.differential`), ``GitLabReporter`` (from
  :mod:`audit.reporting.gitlab`).
* Shared rendering helpers — ``truncate_raw_output``, ``_get_section_checks``,
  ``_find_check``, ``SEVERITY_BADGE``, ``ASSESSMENT_BADGE`` (from
  :mod:`audit.reporting.helpers`).

Importing this package performs no import-time side effects.
"""

from __future__ import annotations

from audit.reporting.builders import (
    CompactReportBuilder,
    ProfessionalReportBuilder,
    ReportBuilder,
)
from audit.reporting.differential import DifferentialReporter
from audit.reporting.gitlab import GitLabReporter
from audit.reporting.helpers import (
    ASSESSMENT_BADGE,
    SEVERITY_BADGE,
    _find_check,
    _get_section_checks,
    truncate_raw_output,
)
from audit.reporting.llm import LLMClient

__all__ = [
    # Builders
    "ReportBuilder",
    "CompactReportBuilder",
    "ProfessionalReportBuilder",
    # LLM client
    "LLMClient",
    # Reporters
    "DifferentialReporter",
    "GitLabReporter",
    # Shared rendering helpers
    "truncate_raw_output",
    "_get_section_checks",
    "_find_check",
    "SEVERITY_BADGE",
    "ASSESSMENT_BADGE",
]
