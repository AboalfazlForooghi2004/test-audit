"""Tests for the per-node Persian "گزارش ممیزی پیکربندی شبکه" Markdown layout
of :meth:`CompactReportBuilder.build`.

Offline (``use_llm=False``). They assert the title + metadata table, the
executive-summary count table, per-section check tables with a section status
badge, the `---` divider between numbered sections, table-cell safety (newline
inlining + ``|`` escaping), the per-section analysis blockquote for problem
sections, and the footer.
"""

from __future__ import annotations

from audit.models import CheckResult, HostReport, ReportSection
from audit.reporting.builders import CompactReportBuilder


def _build_report(checks_extra=None, connection_error=None):
    """A report with an OVS section (PASS + a WARN whose details span a newline)
    and a Routing section (PASS with a ``|`` in details)."""
    ovs = ReportSection(
        title="OVS Configuration",
        checks=[
            CheckResult(name="Bridge br0", status="PASS", details="Bridge present"),
            CheckResult(
                name="flow count",
                status="WARN",
                details="line1\n🧠 تشخیص هوشمند: x",
            ),
        ],
    )
    routing = ReportSection(
        title="Routing Table",
        checks=[
            CheckResult(
                name="default route",
                status="PASS",
                details="via 10.0.0.1 dev eth0 | metric 100",
            ),
        ],
    )
    sections = [ovs, routing]
    if checks_extra is not None:
        sections.append(checks_extra)
    return HostReport(
        host_name="Inner Node",
        host_ip="192.168.92.4",
        timestamp="2026-06-20 13:11:51",
        sections=sections,
        connection_error=connection_error,
    )


# ── Title + metadata ─────────────────────────────────────────


def test_title_and_role_present():
    md = CompactReportBuilder(use_llm=False).build(_build_report(), findings=[])
    assert "# 🛡️ گزارش ممیزی پیکربندی شبکه — گره INNER" in md


def test_metadata_table_present():
    md = CompactReportBuilder(use_llm=False).build(_build_report(), findings=[])
    assert "| **نقش گره** | INNER |" in md
    assert "| **آدرس IP** | 192.168.92.4 |" in md
    assert "| **زمان بررسی** | 2026-06-20 13:11:51 |" in md
    assert "| **وضعیت کلی** | ⚠️ سالم با هشدار |" in md


# ── Executive summary ────────────────────────────────────────


def test_executive_summary_table():
    md = CompactReportBuilder(use_llm=False).build(_build_report(), findings=[])
    assert "## 📊 خلاصه اجرایی" in md
    assert "| کل بررسی‌ها | ✅ موفق | ❌ ناموفق | ⚠️ هشدار |" in md
    # total 3, passed 2, failed 0, warned 1
    assert "| 3 | 2 | 0 | 1 |" in md


# ── Per-section tables + divider ─────────────────────────────


def test_each_section_renders_table_header():
    md = CompactReportBuilder(use_llm=False).build(_build_report(), findings=[])
    assert md.count("| وضعیت | بررسی | جزئیات |") == 2


def test_sections_are_numbered_with_badges():
    md = CompactReportBuilder(use_llm=False).build(_build_report(), findings=[])
    # OVS has a WARN → ⚠️ badge; Routing all-pass → ✅ badge
    assert "## 1. پیکربندی OVS  ⚠️" in md
    assert "## 2. جدول مسیریابی  ✅" in md


def test_divider_between_sections():
    md = CompactReportBuilder(use_llm=False).build(_build_report(), findings=[])
    # a '---' separator appears between section 1 and section 2 (before the
    # second section header). There is no divider before the first section.
    before_sec2 = md.split("## 2. جدول مسیریابی")[0]
    assert before_sec2.rstrip().endswith("---") or "\n---\n" in before_sec2
    # the divider count: one between the two sections + one before footer = 2
    assert md.count("\n---\n") >= 1


def test_section_count_line_present():
    md = CompactReportBuilder(use_llm=False).build(_build_report(), findings=[])
    assert "_‏1 موفق · 0 ناموفق · 1 هشدار_" in md  # OVS section (1 PASS + 1 WARN)


# ── Analysis blockquote for problem sections ─────────────────


def test_problem_section_has_analysis_blockquote():
    md = CompactReportBuilder(use_llm=False).build(_build_report(), findings=[])
    # OVS has a WARN → an analysis blockquote is rendered (fallback text)
    assert "> 🧠 **تحلیل:**" in md


def test_clean_section_has_no_analysis():
    # an all-pass report → no analysis blockquote anywhere
    clean = HostReport(
        host_name="Edge Node",
        host_ip="192.168.92.3",
        timestamp="t",
        sections=[
            ReportSection(
                title="DNS Configuration",
                checks=[CheckResult(name="resolv", status="PASS", details="ok")],
            )
        ],
    )
    md = CompactReportBuilder(use_llm=False).build(clean, findings=[])
    assert "> 🧠 **تحلیل:**" not in md
    assert "| **وضعیت کلی** | ✅ سالم |" in md


# ── Cell safety ──────────────────────────────────────────────


def test_newline_details_inlined_to_single_row():
    md = CompactReportBuilder(use_llm=False).build(_build_report(), findings=[])
    assert "\n🧠 تشخیص هوشمند" not in md
    assert "line1 — 🧠 تشخیص هوشمند: x" in md


def test_pipe_in_details_is_escaped():
    md = CompactReportBuilder(use_llm=False).build(_build_report(), findings=[])
    assert "via 10.0.0.1 dev eth0 \\| metric 100" in md


# ── Overall failure badge ────────────────────────────────────


def test_overall_badge_shows_failure():
    fail_section = ReportSection(
        title="Connectivity",
        checks=[
            CheckResult(
                name="ping gateway", status="FAIL", details="100% loss", is_critical=True
            )
        ],
    )
    md = CompactReportBuilder(use_llm=False).build(
        _build_report(checks_extra=fail_section), findings=[]
    )
    assert "| **وضعیت کلی** | ❌ 1 مشکل بحرانی |" in md


# ── Footer ───────────────────────────────────────────────────


def test_footer_present():
    md = CompactReportBuilder(use_llm=False).build(_build_report(), findings=[])
    assert "_‏این گزارش به‌صورت خودکار توسط Tartanak SDN Audit تولید شده است._" in md


# ── Connection error ─────────────────────────────────────────


def test_connection_error_report():
    md = CompactReportBuilder(use_llm=False).build(
        _build_report(connection_error="timeout"), findings=[]
    )
    assert "# 🛡️ گزارش ممیزی پیکربندی شبکه — گره INNER" in md
    assert "| **وضعیت کلی** | 🔌 اتصال ناموفق |" in md
    assert "> ❌ **اتصال SSH ناموفق:**" in md
    assert "timeout" in md
