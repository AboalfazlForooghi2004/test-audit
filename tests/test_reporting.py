"""Property tests for the reporting sub-package (Task 7.4).

Covers:

* Property 5 — :class:`DifferentialReporter` serialization produces the
  documented JSON schema, and flattening that serialized data recovers the same
  host→section→check→status mapping.
* Property 16 — the Markdown rendered by any report builder never contains a
  credential value (builders never receive credentials, so they cannot emit one).

Both properties share a Hypothesis ``HostReport`` strategy that generates
realistic reports. For Property 5 the strategy is constrained to produce unique
host names, unique section titles within a host, and unique check names within a
section, so the serialize→flatten round-trip is free of dict-collision ambiguity.
"""

from __future__ import annotations

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from audit.models import CheckResult, HostReport, ReportSection
from audit.reporting.builders import (
    CompactReportBuilder,
    ProfessionalReportBuilder,
    ReportBuilder,
)
from audit.reporting.differential import DifferentialReporter

_STATUSES = ["PASS", "FAIL", "WARN", "SKIP"]


# ---------------------------------------------------------------------------
# Shared strategies
# ---------------------------------------------------------------------------

_text = st.text(max_size=40)
_nonempty_text = st.text(min_size=1, max_size=40)


def _check_result(name: str) -> st.SearchStrategy[CheckResult]:
    """A ``CheckResult`` strategy with a caller-supplied (unique) name."""
    return st.builds(
        CheckResult,
        name=st.just(name),
        status=st.sampled_from(_STATUSES),
        details=_text,
        is_critical=st.booleans(),
        raw_output=_text,
    )


@st.composite
def _section(draw, title: str) -> ReportSection:
    """A ``ReportSection`` with a unique title and unique check names within it."""
    check_names = draw(
        st.lists(_nonempty_text, max_size=5, unique=True)
    )
    checks = [draw(_check_result(name)) for name in check_names]
    return ReportSection(title=title, checks=checks)


@st.composite
def _host_report(draw, host_name: str) -> HostReport:
    """A ``HostReport`` with a unique host name and unique section titles."""
    section_titles = draw(
        st.lists(_nonempty_text, max_size=4, unique=True)
    )
    sections = [draw(_section(title)) for title in section_titles]
    return HostReport(
        host_name=host_name,
        host_ip=draw(_text),
        timestamp=draw(_text),
        sections=sections,
    )


@st.composite
def _host_reports(draw) -> list[HostReport]:
    """A list of ``HostReport``s with globally-unique host names."""
    host_names = draw(st.lists(_nonempty_text, max_size=4, unique=True))
    return [draw(_host_report(name)) for name in host_names]


def _expected_flat(reports: list[HostReport]) -> dict[str, str]:
    """Independently reconstruct the expected flattened mapping from reports.

    Mirrors the documented key format ``{host}::{section}::{check}``. Because the
    generator guarantees uniqueness of host names, section titles per host, and
    check names per section, this reconstruction is unambiguous.
    """
    flat: dict[str, str] = {}
    for report in reports:
        for section in report.sections:
            for check in section.checks:
                key = f"{report.host_name}::{section.title}::{check.name}"
                flat[key] = check.status
    return flat


# ---------------------------------------------------------------------------
# Property 5 — DifferentialReporter schema + flatten round-trip
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(reports=_host_reports())
# Feature: monitor-refactor, Property 5: For any list of `HostReport`s, `DifferentialReporter` serialization produces the documented schema, and flattening the serialized data recovers the same host→section→check→status mapping.
def test_differential_serialize_schema_and_flatten_roundtrip(reports):
    """Validates: Requirements 2.3"""
    reporter = DifferentialReporter()
    data = reporter._serialize_reports(reports)

    # ── Documented schema shape ──────────────────────────────
    assert isinstance(data["timestamp"], str)
    assert isinstance(data["hosts"], dict)
    assert set(data["hosts"].keys()) == {r.host_name for r in reports}

    for report in reports:
        host_entry = data["hosts"][report.host_name]
        assert host_entry["ip"] == report.host_ip
        sections = host_entry["sections"]
        assert isinstance(sections, dict)
        assert set(sections.keys()) == {s.title for s in report.sections}
        for section in report.sections:
            section_map = sections[section.title]
            assert section_map == {c.name: c.status for c in section.checks}

    # ── Flatten round-trip recovers the same mapping ─────────
    flat = reporter._flatten_checks(data)
    assert flat == _expected_flat(reports)


# ---------------------------------------------------------------------------
# Property 16 — builders never emit credential values
# ---------------------------------------------------------------------------


def _all_report_text(report: HostReport) -> str:
    """Concatenate every textual field of a report for sentinel checking."""
    parts = [report.host_name, report.host_ip, report.timestamp]
    for section in report.sections:
        parts.append(section.title)
        for check in section.checks:
            parts.extend([check.name, check.status, check.details, check.raw_output])
    return "\n".join(parts)


@settings(max_examples=100)
@given(
    report=_host_report("edge-node"),
    secret=st.text(min_size=1, max_size=30),
)
# Feature: monitor-refactor, Property 16: For any host report and any credential value, the markdown rendered by any report builder does not contain the credential value.
def test_builders_never_emit_credential(report, secret):
    """Validates: Requirements 6.3"""
    # Credentials are never part of a HostReport, so use a distinctive sentinel
    # prefix and skip the rare case where the generated report text coincidentally
    # contains it. A correctly-behaving builder cannot emit a value it never receives.
    credential = "SECRET_" + secret
    assume(credential not in _all_report_text(report))

    # use_llm=False keeps rendering offline and deterministic (no network calls).
    rendered = [
        ReportBuilder(use_llm=False).build(report),
        CompactReportBuilder(use_llm=False).build(report, findings=[]),
        ProfessionalReportBuilder(use_llm=False).build(report, findings=[]),
    ]

    for markdown in rendered:
        assert credential not in markdown
