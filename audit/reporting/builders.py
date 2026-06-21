"""Markdown report builders for the audit reporting layer.

This module holds the three report builders moved verbatim from the original
``monitor.py`` (Requirement 2.2, 7.1):

* ``ReportBuilder`` — full English Markdown report with command output and
  optional per-section LLM analysis.
* ``CompactReportBuilder`` — concise per-host GitLab comment with optional LLM
  analysis.
* ``ProfessionalReportBuilder`` — senior-engineer-style narrative report
  (Executive Summary → Verification Sections → Findings → Risks → Assessment).

The builders consume already-collected :class:`~audit.models.HostReport` data and
:class:`~audit.models.Finding` objects; they perform no SSH and do not invoke the
``CorrelationEngine`` (Requirement 8.2) — findings are passed in by the caller.

Shared rendering primitives (badge lookups, report/check traversal helpers, and
raw-output truncation) are imported from :mod:`audit.reporting.helpers` rather
than duplicated, keeping a single definition site (Requirements 7.2, 6.4, 12.4).

Importing this module performs no side effects.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from audit.models import (
    BondInterfaceOptions,
    CheckResult,
    Finding,
    HostReport,
    ManagementInterfaceOptions,
    NodeConfig,
    ReportSection,
    SubifInterfaceOptions,
)
from audit.reporting.helpers import (
    ASSESSMENT_BADGE,
    SEVERITY_BADGE,
    _find_check,
    _get_section_checks,
    truncate_raw_output,
)
from audit.reporting.llm import LLMClient


class ReportBuilder:
    """ساخت گزارش Markdown — فقط انگلیسی، با خروجی دستورات و تحلیل LLM"""

    STATUS_ICONS = {
        "PASS": "✅",
        "FAIL": "❌",
        "WARN": "⚠️",
        "SKIP": "⏭️",
    }

    SECTION_EMOJIS = {
        "TTA Init":              "🔄",
        "Services":              "⚙️",
        "OVS Configuration":     "🌐",
        "Network Interfaces":    "📡",
        "Firewall":              "🔥",
        "Routing Table":         "🗺️",
        "Connectivity":          "🔗",
        "DNS Configuration":     "🌍",
        "Physical Interface":    "🔌",
        "Smart Network Tests":   "🧠",
        "Underlay Configuration":"🔧",
        "Integration Scenarios": "🔀",
        "Changes Since Last Run":"📊",
    }

    # نگاشت عنوان‌های section به فارسی برای گزارش
    TITLE_FA = {
        "TTA Init":              "راه‌اندازی TTA",
        "Services":              "سرویس‌ها",
        "OVS Configuration":     "پیکربندی OVS",
        "Network Interfaces":    "اینترفیس‌های شبکه",
        "Firewall (nftables)":   "فایروال",
        "Routing Table":         "جدول مسیریابی",
        "Connectivity":          "اتصال شبکه",
        "DNS Configuration":     "پیکربندی DNS",
        "Physical Interface":    "اینترفیس فیزیکی",
        "تست هوشمند شبکه":      "تست هوشمند شبکه",
        "Smart Network Tests":   "تست هوشمند شبکه",
        "Underlay Configuration":"پیکربندی Underlay",
        "Integration Scenarios": "سناریوهای Integration",
        "Changes Since Last Run":"تغییرات نسبت به اجرای قبلی",
    }

    # نگاشت عنوان‌های فارسی به انگلیسی (برای emoji lookup)
    TITLE_MAP = {
        "TTA Init":              "TTA Init",
        "Services":              "Services",
        "OVS Configuration":     "OVS Configuration",
        "Network Interfaces":    "Network Interfaces",
        "Firewall (nftables)":   "Firewall",
        "Routing Table":         "Routing Table",
        "Connectivity":          "Connectivity",
        "DNS Configuration":     "DNS Configuration",
        "Physical Interface":    "Physical Interface",
        "تست هوشمند شبکه":      "Smart Network Tests",
        "Underlay Configuration":"Underlay Configuration",
        "Integration Scenarios": "Integration Scenarios",
        "Changes Since Last Run":"Changes Since Last Run",
    }

    def __init__(self, use_llm: bool = True):
        self._llm = LLMClient() if use_llm else None

    def build(self, report: HostReport) -> str:
        parts: List[str] = []
        parts.append(self._build_header(report))
        parts.append(self._build_summary(report))

        if report.connection_error:
            parts.append(f"\n> ❌ **Connection Error:** {report.connection_error}\n")
        else:
            for section in report.sections:
                parts.append(self._build_section(section))

        return "\n".join(parts)

    def _build_header(self, report: HostReport) -> str:
        # برای report‌های خاص (سناریوها، diff) header متفاوت
        if report.host_name in ("Integration Scenarios", "Changes Since Last Run"):
            return (
                f"## {'🔀' if 'Integration' in report.host_name else '📊'} {report.host_name}\n\n"
                f"**زمان:** {report.timestamp}\n"
            )
        role = "Edge" if "edge" in report.host_name.lower() or report.host_ip.endswith(".35") else "Inner"
        return (
            f"## گزارش تست پیکربندی شبکه (گره: {role})\n\n"
            f"**آدرس IP:** {report.host_ip} | **زمان بررسی:** {report.timestamp}\n"
        )

    def _build_summary(self, report: HostReport) -> str:
        total = pass_count = fail_count = warn_count = 0
        for section in report.sections:
            for check in section.checks:
                total += 1
                if check.status == "PASS":   pass_count += 1
                elif check.status == "FAIL": fail_count += 1
                elif check.status == "WARN": warn_count += 1

        overall = "✅ همه بررسی‌ها موفق" if fail_count == 0 else f"❌ {fail_count} مشکل حیاتی یافت شد"
        return (
            f"### خلاصه\n\n"
            f"| کل | ✅ موفق | ❌ ناموفق | ⚠️ هشدار | نتیجه کلی |\n"
            f"|-----|---------|----------|----------|----------|\n"
            f"| {total} | {pass_count} | {fail_count} | {warn_count} | {overall} |\n"
        )

    def _build_section(self, section: ReportSection) -> str:
        title_en = self.TITLE_MAP.get(section.title, section.title)
        title_fa = self.TITLE_FA.get(section.title, self.TITLE_FA.get(title_en, title_en))
        emoji = self._get_section_emoji(title_en)

        parts = [f"\n---\n\n### {emoji} {title_fa}\n"]

        # بخش "دستورات و خروجی‌ها"
        cmd_outputs = self._collect_command_outputs(section)
        if cmd_outputs:
            parts.append("**دستورات و خروجی‌ها:**\n")
            parts.append(f"```\n{cmd_outputs}\n```\n")

        # جدول نتایج
        parts.append(self._build_table(section.checks))

        # بخش "یافته‌ها" — تحلیل LLM به فارسی
        findings = self._build_findings(title_fa, section.checks)
        if findings:
            parts.append(f"\n**یافته‌ها:**\n\n{findings}\n")

        return "\n".join(parts)

    def _collect_command_outputs(self, section: ReportSection) -> str:
        """جمع‌آوری raw_output‌های معنادار از check‌ها"""
        seen = set()
        lines = []
        for check in section.checks:
            raw = (check.raw_output or "").strip()
            # فقط خروجی‌های کوتاه و معنادار (نه dict dump)
            if raw and not raw.startswith("{") and raw not in seen:
                seen.add(raw)
                lines.append(raw[:500])  # truncate to 500 chars per REQ-16
        return "\n\n".join(lines[:3])  # حداکثر 3 خروجی

    def _build_table(self, checks: List[CheckResult]) -> str:
        lines = [
            "| بررسی | وضعیت | جزئیات |",
            "|-------|--------|---------|",
        ]
        for check in checks:
            icon = self.STATUS_ICONS.get(check.status, "❓")
            status_str = f"{icon} {check.status}"
            # نام check و details — فقط اعداد/IP/دستورات انگلیسی می‌مانند
            name    = check.name.replace("|", "\\|")
            details = check.details.replace("|", "\\|")
            lines.append(f"| {name} | {status_str} | {details} |")

            if check.status == "FAIL" and check.raw_output and "Operation not supported" in check.details:
                lines.append(f"\n```\n{check.raw_output.strip()[:500]}\n```\n")

        return "\n".join(lines)

    def _build_findings(self, section_title: str, checks: List[CheckResult]) -> str:
        """تولید بخش Findings با LLM"""
        if not self._llm:
            return ""
        # خلاصه check‌ها برای LLM
        summary_lines = []
        for c in checks:
            summary_lines.append(f"- {c.name}: {c.status} — {self._to_english(c.details)}")
        checks_text = "\n".join(summary_lines)
        return self._llm.analyze(section_title, checks_text)

    def _to_english(self, text: str) -> str:
        """
        جایگزینی عبارات فارسی رایج با معادل انگلیسی
        تا گزارش کاملاً انگلیسی باشد
        """
        replacements = {
            "فعال": "active",
            "غیرفعال": "inactive",
            "یافت نشد": "not found",
            "وجود ندارد": "not present",
            "وجود دارد": "present",
            "موفق": "successful",
            "ناموفق": "failed",
            "خالی": "empty",
            "تنظیم شده": "configured",
            "برقرار": "established",
            "قانون": "rule",
            "اتصال": "connection",
            "پینگ": "ping",
            "مسیر": "route",
            "اینترفیس": "interface",
            "پورت": "port",
            "سرویس": "service",
            "bridge": "bridge",
            "کار می‌کند": "working",
            "کار نمی‌کند": "not working",
            "block شد": "blocked",
            "block می‌شود": "is blocked",
            "دسترسی ندارد": "no access",
            "دسترسی دارد": "has access",
            "صحیح": "correct",
            "اشتباه": "incorrect",
            "مشکل": "issue",
            "هر دو": "both",
            "هیچ": "no",
            "همه": "all",
            "درست": "correct",
            "نادرست": "incorrect",
        }
        result = text
        for fa, en in replacements.items():
            result = result.replace(fa, en)
        return result

    def _get_section_emoji(self, title: str) -> str:
        for key, emoji in self.SECTION_EMOJIS.items():
            if key.lower() in title.lower():
                return emoji
        return "📋"


# ============================================================
# COMPACT REPORT BUILDER - گزارش خلاصه یک‌کامنتی
# ============================================================

class CompactReportBuilder:
    """
    گزارش ممیزی پیکربندی شبکه — برای هر گره یک گزارش Markdown فارسی (Edge یک
    کامنت، Inner یک کامنت).

    خروجی شامل: بلوک عنوان + جدول فراداده، جدول خلاصه اجرایی، و سپس برای هر
    section یک جدول بررسی‌ها (وضعیت | بررسی | جزئیات) به‌همراه خط شمارش و در صورت
    وجود FAIL/WARN یک تحلیل (LLM یا fallback) به‌صورت blockquote. بین بخش‌های
    شماره‌دار یک خط جداکننده «---» قرار می‌گیرد تا بخش‌ها از هم متمایز بمانند.
    """

    # نگاشت section title → (عنوان فارسی, اولویت نمایش)
    SECTION_MAP: Dict[str, tuple] = {
        "Underlay Configuration":   ("پیکربندی Underlay",      1),
        "OVS Configuration":        ("پیکربندی OVS",           2),
        "Network Interfaces":       ("اینترفیس‌های شبکه",      3),
        "Services":                 ("پیکربندی Management",    4),
        "Physical Interface":       ("پیکربندی اینترفیس فیزیکی", 5),
        "DNS Configuration":        ("پیکربندی DNS",            6),
        "Firewall (nftables)":      ("پیکربندی Firewall",       7),
        "Routing Table":            ("جدول مسیریابی",           8),
        "Connectivity":             ("اتصال شبکه",              9),
        "TTA Init":                 ("راه‌اندازی TTA",         10),
        "تست هوشمند شبکه":         ("تست هوشمند شبکه",        11),
        "KVM Connectivity":         ("اتصال KVM",              12),
        "Integration Scenarios":    ("سناریوهای Integration",  13),
        "Changes Since Last Run":   ("تغییرات نسبت به قبل",   14),
    }

    STATUS_ICONS = {"PASS": "✅", "FAIL": "❌", "WARN": "⚠️", "SKIP": "⏭️"}

    def __init__(self, use_llm: bool = True) -> None:
        self._llm = LLMClient() if use_llm else None

    def build(
        self,
        report: HostReport,
        findings: List["Finding"],
        node_config: Optional["NodeConfig"] = None,
    ) -> str:
        role_upper = self._role(report).upper() or report.host_name.upper()

        if report.connection_error:
            return "\n".join([
                f"# 🛡️ گزارش ممیزی پیکربندی شبکه — گره {role_upper}",
                "",
                "| | |",
                "|---|---|",
                f"| **نقش گره** | {role_upper} |",
                f"| **آدرس IP** | {report.host_ip} |",
                f"| **زمان بررسی** | {report.timestamp} |",
                "| **وضعیت کلی** | 🔌 اتصال ناموفق |",
                "",
                "> ❌ **اتصال SSH ناموفق:** "
                f"`{report.connection_error}` — بررسی این گره امکان‌پذیر نبود.",
                "",
                "---",
                "",
                "_‏این گزارش به‌صورت خودکار توسط Tartanak SDN Audit تولید شده است._",
            ])

        # ── شمارش کلی ────────────────────────────────────────
        # توجه: خطوط جداکننده/سرتیتر (مثل «─── Layer 1 ───») به‌صورت check با
        # وضعیت SKIP و details خالی ساخته می‌شوند. این‌ها بررسی واقعی نیستند، پس
        # از شمارش حذف می‌شوند تا total = passed + failed + warned + skipped دقیق بماند.
        all_checks = [
            c for s in report.sections for c in s.checks
            if c.details.strip() or c.status != "SKIP"
        ]
        total = len(all_checks)
        passed = sum(1 for c in all_checks if c.status == "PASS")
        failed = sum(1 for c in all_checks if c.status == "FAIL")
        warned = sum(1 for c in all_checks if c.status == "WARN")
        skipped = sum(1 for c in all_checks if c.status == "SKIP")

        if failed > 0:
            overall_badge = f"❌ {failed} مشکل بحرانی"
        elif warned > 0:
            overall_badge = "⚠️ سالم با هشدار"
        else:
            overall_badge = "✅ سالم"

        # ── ۱. بلوک عنوان و فراداده ──────────────────────────
        lines: List[str] = [
            f"# 🛡️ گزارش ممیزی پیکربندی شبکه — گره {role_upper}",
            "",
            "| | |",
            "|---|---|",
            f"| **نقش گره** | {role_upper} |",
            f"| **آدرس IP** | {report.host_ip} |",
            f"| **زمان بررسی** | {report.timestamp} |",
            f"| **وضعیت کلی** | {overall_badge} |",
            "",
        ]

        # ── ۲. خلاصه اجرایی ──────────────────────────────────
        # اگر check‌های SKIP وجود داشت، ستون آن را هم نشان می‌دهیم تا جمع
        # ستون‌ها دقیقاً برابر «کل بررسی‌ها» باشد.
        if skipped > 0:
            lines += [
                "## 📊 خلاصه اجرایی",
                "",
                "| کل بررسی‌ها | ✅ موفق | ❌ ناموفق | ⚠️ هشدار | ⏭️ رد‌شده |",
                "|:---:|:---:|:---:|:---:|:---:|",
                f"| {total} | {passed} | {failed} | {warned} | {skipped} |",
                "",
            ]
        else:
            lines += [
                "## 📊 خلاصه اجرایی",
                "",
                "| کل بررسی‌ها | ✅ موفق | ❌ ناموفق | ⚠️ هشدار |",
                "|:---:|:---:|:---:|:---:|",
                f"| {total} | {passed} | {failed} | {warned} |",
                "",
            ]

        # ── ۳. بخش‌ها (مرتب‌شده بر اساس اولویت SECTION_MAP) ──
        def _sort_key(s: ReportSection) -> float:
            return self.SECTION_MAP.get(s.title, ("", 99))[1]

        sorted_sections = [s for s in sorted(report.sections, key=_sort_key) if s.checks]

        idx = 1
        for section in sorted_sections:
            fa_title, _ = self.SECTION_MAP.get(section.title, (section.title, 99))

            pass_count = sum(1 for c in section.checks if c.status == "PASS")
            fail_count = sum(1 for c in section.checks if c.status == "FAIL")
            warn_count = sum(1 for c in section.checks if c.status == "WARN")

            if fail_count > 0:
                section_badge = "❌"
            elif warn_count > 0:
                section_badge = "⚠️"
            else:
                section_badge = "✅"

            # جداکننده بین بخش‌ها (نه قبل از اولین بخش) تا بخش‌ها قاطی نشوند.
            if idx > 1:
                lines.append("---")
                lines.append("")

            lines.append(f"## {idx}. {fa_title}  {section_badge}")
            lines.append("")
            lines.append("| وضعیت | بررسی | جزئیات |")
            lines.append("|:---:|---|---|")

            for c in section.checks:
                icon = self.STATUS_ICONS.get(c.status, "❓")
                name = self._escape_cell(c.name)
                details = self._inline_details(c.details)
                lines.append(f"| {icon} | `{name}` | {details} |")

            lines.append("")
            lines.append(
                f"_‏{pass_count} موفق · {fail_count} ناموفق · {warn_count} هشدار_"
            )

            # تحلیل LLM — فقط برای بخش‌هایی که FAIL یا WARN دارند
            findings_text = self._build_findings(fa_title, section)
            if findings_text:
                lines.append("")
                lines.append(self._as_blockquote(findings_text))

            lines.append("")
            idx += 1

        # ── ۴. پاورقی ────────────────────────────────────────
        lines += [
            "---",
            "",
            "_‏این گزارش به‌صورت خودکار توسط Tartanak SDN Audit تولید شده است._",
        ]

        return "\n".join(lines)

    # ── helpers ──────────────────────────────────────────────

    def _build_findings(self, section_fa_title: str, section: ReportSection) -> str:
        """تحلیل LLM (یا fallback) فقط برای section‌هایی که FAIL یا WARN دارند."""
        problem_checks = [c for c in section.checks if c.status in ("FAIL", "WARN")]
        if not problem_checks:
            return ""

        checks_text = "\n".join(
            f"- {c.name}: {c.status} — {c.details}" for c in section.checks
        )
        if self._llm:
            result = self._llm.analyze(section_fa_title, checks_text)
            if result:
                return result

        failed = [c.name for c in problem_checks if c.status == "FAIL"]
        warned = [c.name for c in problem_checks if c.status == "WARN"]
        parts = []
        if failed:
            parts.append(f"مشکل در: {', '.join(failed)}")
        if warned:
            parts.append(f"هشدار: {', '.join(warned)}")
        return " — ".join(parts)

    @staticmethod
    def _as_blockquote(text: str) -> str:
        """رندر متن تحلیل به‌صورت blockquote (هر خط با پیشوند «> »)."""
        raw_lines = text.splitlines() or [text]
        first, *rest = raw_lines
        out = [f"> 🧠 **تحلیل:** {first.strip()}"]
        for line in rest:
            out.append(f"> {line.strip()}")
        return "\n".join(out)

    @staticmethod
    def _escape_cell(text: str) -> str:
        """فرار دادن کاراکتر `|` تا جدول Markdown نشکند."""
        return text.replace("|", "\\|")

    @classmethod
    def _inline_details(cls, details: str) -> str:
        """تبدیل details به یک خط امن برای سلول جدول.

        خطوط داخلی (مثل خط «🧠 تشخیص هوشمند: ...») به « — » تبدیل می‌شوند تا
        سلول جدول روی یک خط بماند، و کاراکتر `|` فرار داده می‌شود.
        """
        text = (details or "").strip()
        if not text:
            return "—"
        one_line = " — ".join(
            part.strip() for part in text.splitlines() if part.strip()
        )
        return cls._escape_cell(one_line)

    @staticmethod
    def _role(report: HostReport) -> str:
        name = report.host_name.lower()
        if "edge" in name:
            return "edge"
        if "inner" in name:
            return "inner"
        return report.host_name.lower().replace(" ", "_")


# ============================================================
# PROFESSIONAL REPORT BUILDER
# ============================================================

class ProfessionalReportBuilder:
    """
    تولید گزارش حرفه‌ای شبکه به سبک مستندات مهندس شبکه ارشد.
    ساختار: Executive Summary → Verification Sections → Findings → Risks → Assessment
    هیچ دستور SSH اجرا نمی‌کند — فقط از HostReport و Finding استفاده می‌کند.
    """

    # نگاشت عنوان section به نام استاندارد برای lookup
    SECTION_LOOKUP: Dict[str, str] = {
        "underlay":      "Underlay Configuration",
        "ovs_config":    "OVS Configuration",
        "interfaces":    "Network Interfaces",
        "firewall":      "Firewall (nftables)",
        "routing":       "Routing Table",
        "connectivity":  "Connectivity",
        "dns":           "DNS Configuration",
        "services":      "Services",
        "tta":           "TTA Init",
        "physical":      "Physical Interface",
        "smart":         "تست هوشمند شبکه",
        "integration":   "Integration Scenarios",
    }

    # تأثیر عملیاتی connectivity targets (lowercase fragment → impact)
    CONNECTIVITY_IMPACT: Dict[str, str] = {
        "gateway":     "All outbound traffic and management access are disrupted.",
        "internet":    "Outbound internet access is unavailable.",
        "inner node":  "SDN overlay between Edge and Inner nodes cannot be established. "
                       "Overlay provisioning operations will fail.",
        "edge node":   "Communication from Inner to Edge is unavailable. "
                       "Controller requests requiring the Inner Agent will timeout.",
        "overlay":     "VM and tenant traffic on this subnet will be dropped.",
        "kvm":         "KVM hypervisor subnet traffic will be dropped.",
        "db":          "Database connectivity is unavailable. Application services may fail.",
    }

    def __init__(self, use_llm: bool = False) -> None:
        self._llm = LLMClient() if use_llm else None

    def build(
        self,
        report: HostReport,
        findings: List["Finding"],
        node_config: Optional[NodeConfig] = None,
    ) -> str:
        """
        ساخت گزارش کامل Markdown از HostReport + Finding‌ها.
        ترتیب sections:
          1. Executive Summary
          2. Summary Table
          3. Underlay Verification
          4. Overlay Verification (اگر overlay در NodeConfig باشد)
          5. OVS Configuration Validation
          6. Firewall Validation
          7. Routing Validation
          8. Connectivity Validation
          9. DNS Validation
         10. Service Validation
         11. TTA Init (اگر موجود بود)
         12. Operational Findings
         13. Risks & Recommendations
         14. Final Assessment
        """
        if report.connection_error:
            return self._build_connection_error_report(report)

        assessment = self._compute_assessment(report, findings)
        parts: List[str] = []

        parts.append(self._build_header(report, assessment))
        parts.append(self._build_executive_summary(report, findings, assessment))
        parts.append(self._build_summary_table(report))
        parts.append(self._build_underlay_section(report, node_config))
        if node_config and node_config.overlay:
            parts.append(self._build_overlay_section(report, node_config))
        parts.append(self._build_ovs_section(report))
        parts.append(self._build_kvm_connectivity_section(report, node_config))
        parts.append(self._build_firewall_section(report, node_config))
        parts.append(self._build_routing_section(report))
        parts.append(self._build_connectivity_section(report, findings))
        parts.append(self._build_dns_section(report, node_config))
        parts.append(self._build_service_section(report))
        tta_section = self._build_tta_section(report)
        if tta_section:
            parts.append(tta_section)
        parts.append(self._build_findings_section(findings))
        parts.append(self._build_risks_recommendations(findings))
        parts.append(self._build_final_assessment(report, findings, assessment))

        return "\n\n".join(p for p in parts if p.strip())

    # ── Internal helpers ─────────────────────────────────────

    @staticmethod
    def _get_checks(report: HostReport, section_key: str) -> List[CheckResult]:
        """یافتن checks یک section با partial-match بر عنوان."""
        key_lower = section_key.lower()
        for section in report.sections:
            if key_lower in section.title.lower():
                return section.checks
        return []

    @staticmethod
    def _find_check(checks: List[CheckResult], fragment: str) -> Optional[CheckResult]:
        """یافتن اولین check که fragment در نامش باشد (case-insensitive)."""
        return _find_check(checks, fragment)

    @staticmethod
    def _status_icon(status: str) -> str:
        return {"PASS": "✅", "FAIL": "❌", "WARN": "⚠️", "SKIP": "⏭️"}.get(status, "❓")

    @staticmethod
    def _trunc(text: str, limit: int = 500) -> str:
        """کوتاه کردن raw_output به حداکثر limit کاراکتر."""
        return truncate_raw_output(text, limit)

    def _compute_assessment(
        self, report: HostReport, findings: List["Finding"]
    ) -> str:
        """محاسبه وضعیت کلی: PASS / CONDITIONAL / FAIL."""
        has_critical_check = any(
            c.is_critical and c.status == "FAIL"
            for s in report.sections
            for c in s.checks
        )
        has_critical_finding = any(f.severity == "CRITICAL" for f in findings)
        if has_critical_check or has_critical_finding:
            return "FAIL"
        has_warn = any(
            c.status == "WARN"
            for s in report.sections
            for c in s.checks
        )
        has_medium = any(f.severity in ("HIGH", "MEDIUM") for f in findings)
        if has_warn or has_medium:
            return "CONDITIONAL"
        return "PASS"

    # ── Section builders ─────────────────────────────────────

    def _build_connection_error_report(self, report: HostReport) -> str:
        return (
            f"## Audit Report — {report.host_name} ({report.host_ip})\n\n"
            f"**Audit Time:** {report.timestamp}\n\n"
            f"### 🔴 Connection Failed\n\n"
            f"Unable to establish SSH connection to **{report.host_ip}**.\n\n"
            f"**Error:** `{report.connection_error}`\n\n"
            f"**Operational Impact:** All validation checks for this node are incomplete. "
            f"The node's network configuration and service status cannot be assessed remotely. "
            f"Verify the node is powered on and accessible via the management network.\n\n"
            f"**Final Assessment:** 🔴 **FAIL** — Node unreachable, audit incomplete."
        )

    def _build_header(self, report: HostReport, assessment: str) -> str:
        role = "Edge" if "edge" in report.host_name.lower() else "Inner"
        badge = ASSESSMENT_BADGE.get(assessment, "❓")
        return (
            f"## Network Verification Report — {role} Node ({report.host_ip})\n\n"
            f"**Audit Time:** {report.timestamp} | "
            f"**Overall Assessment:** {badge} **{assessment}**"
        )

    def _build_executive_summary(
        self, report: HostReport, findings: List["Finding"], assessment: str
    ) -> str:
        total = pass_c = fail_c = warn_c = crit_c = 0
        for s in report.sections:
            for c in s.checks:
                total += 1
                if c.status == "PASS":
                    pass_c += 1
                elif c.status == "FAIL":
                    fail_c += 1
                    if c.is_critical:
                        crit_c += 1
                elif c.status == "WARN":
                    warn_c += 1

        crit_findings = sum(1 for f in findings if f.severity == "CRITICAL")
        high_findings = sum(1 for f in findings if f.severity == "HIGH")

        badge = {"PASS": "✅ PASS", "CONDITIONAL": "⚠️ CONDITIONAL", "FAIL": "🔴 FAIL"}.get(assessment, assessment)

        if assessment == "PASS":
            health_stmt = (
                f"The {report.host_name} is fully operational. "
                f"All {total} checks passed and no configuration issues were identified."
            )
        elif assessment == "CONDITIONAL":
            health_stmt = (
                f"The {report.host_name} is operational with caveats. "
                f"{warn_c} warning(s) and {high_findings} high-severity finding(s) require attention "
                f"before full production clearance can be granted."
            )
        else:
            health_stmt = (
                f"The {report.host_name} has critical configuration issues. "
                f"{crit_c} critical check(s) failed and {crit_findings} critical finding(s) were identified. "
                f"The node must not handle production traffic until these issues are resolved."
            )

        lines = [
            "### Executive Summary",
            "",
            f"| Metric | Value |",
            f"|--------|-------|",
            f"| Overall Health | {badge} |",
            f"| Critical Findings | {crit_findings} |",
            f"| High Findings | {high_findings} |",
            f"| Total Checks | {total} |",
            f"| Passed | {pass_c} |",
            f"| Failed | {fail_c} |",
            f"| Warnings | {warn_c} |",
            "",
            health_stmt,
        ]
        return "\n".join(lines)

    def _build_summary_table(self, report: HostReport) -> str:
        lines = [
            "### Check Results by Category",
            "",
            "| Category | Total | ✅ Pass | ❌ Fail | ⚠️ Warn |",
            "|----------|-------|---------|---------|---------|",
        ]
        for section in report.sections:
            total = len(section.checks)
            if total == 0:
                continue
            p = sum(1 for c in section.checks if c.status == "PASS")
            f = sum(1 for c in section.checks if c.status == "FAIL")
            w = sum(1 for c in section.checks if c.status == "WARN")
            lines.append(f"| {section.title} | {total} | {p} | {f} | {w} |")
        return "\n".join(lines)

    def _build_underlay_section(
        self, report: HostReport, node_config: Optional[NodeConfig]
    ) -> str:
        checks = self._get_checks(report, "underlay") or self._get_checks(report, "Network Interfaces")
        if not checks and not node_config:
            return ""

        lines = ["---", "", "### Underlay Verification Report", ""]

        # جدول interfaces
        if node_config and node_config.underlay.interfaces:
            lines += [
                "| Interface | Type | VLAN Tag | Expected IP | Status |",
                "|-----------|------|----------|-------------|--------|",
            ]
            for iface in node_config.underlay.interfaces:
                if isinstance(iface.options, ManagementInterfaceOptions):
                    tag = str(iface.options.tag)
                    ip  = ", ".join(iface.options.addresses) or "–"
                elif isinstance(iface.options, SubifInterfaceOptions):
                    tag = str(iface.options.tag)
                    ip  = ", ".join(iface.options.addresses) or "–"
                elif isinstance(iface.options, BondInterfaceOptions):
                    tag = "trunk"
                    ip  = "–"
                else:
                    tag = "–"
                    ip  = "–"

                # یافتن status از checks
                chk = self._find_check(checks, iface.name)
                if chk is None:
                    status = "⏭️ Not Checked"
                elif chk.status == "PASS":
                    status = "✅ Verified"
                elif chk.status == "FAIL" and "MISSING" in chk.details.upper():
                    status = "❌ Missing Interface"
                elif chk.status == "FAIL":
                    status = "❌ Misconfigured"
                else:
                    status = "⚠️ Warning"

                lines.append(f"| {iface.name} | {iface.type} | {tag} | {ip} | {status} |")
            lines.append("")

        # Evidence / Analysis / Conclusion
        fail_checks = [c for c in checks if c.status == "FAIL"]
        pass_checks = [c for c in checks if c.status == "PASS"]

        lines.append("**Evidence:**")
        for c in (pass_checks + fail_checks)[:8]:
            icon = self._status_icon(c.status)
            lines.append(f"- {icon} `{c.name}`: {c.details}")
        lines.append("")

        lines.append("**Analysis:**")
        if not fail_checks:
            lines.append(
                "All underlay interfaces are present and correctly configured. "
                "VLAN tags, IP addresses, and bond member interfaces match the node configuration."
            )
        else:
            missing = [c for c in fail_checks if "MISSING" in c.details.upper()]
            misconf = [c for c in fail_checks if "MISSING" not in c.details.upper()]
            if missing:
                lines.append(
                    f"{len(missing)} interface(s) are absent from the operating system. "
                    "This indicates either a configuration that was never applied or a failed "
                    "initialization run."
                )
            if misconf:
                lines.append(
                    f"{len(misconf)} interface(s) have configuration mismatches (VLAN tag, IP, or "
                    "gateway discrepancy). These mismatches will cause VLAN segmentation errors."
                )
        lines.append("")

        lines.append("**Conclusion:**")
        if not fail_checks:
            lines.append("Underlay configuration is verified and operational. ✅")
        else:
            lines.append(
                f"Underlay configuration has {len(fail_checks)} issue(s). "
                "Resolve before proceeding with overlay deployment. ❌"
            )

        return "\n".join(lines)

    def _build_overlay_section(
        self, report: HostReport, node_config: Optional[NodeConfig]
    ) -> str:
        if not node_config or not node_config.overlay:
            return ""

        iface_checks = self._get_checks(report, "Network Interfaces") or \
                       self._get_checks(report, "OVS Configuration")

        lines = ["---", "", "### Overlay Verification Report", ""]

        lines += [
            "| Interface | Type | VLAN Tag | Expected IP | OS Status |",
            "|-----------|------|----------|-------------|-----------|",
        ]

        all_ok = True
        missing_ifaces: List[str] = []

        for ov in node_config.overlay.interfaces:
            ip_str = ", ".join(ov.addresses) if ov.addresses else "–"
            chk = self._find_check(iface_checks, ov.name)

            if chk is None:
                status = "⏭️ Not Checked"
            elif chk.status == "PASS":
                status = "✅ Present — IP verified"
            elif "MISSING" in chk.details.upper():
                status = "❌ Missing — provisioning failed"
                all_ok = False
                missing_ifaces.append(ov.name)
            elif chk.status == "FAIL":
                status = f"❌ Misconfigured — {chk.details[:60]}"
                all_ok = False
            else:
                status = f"⚠️ {chk.details[:60]}"

            lines.append(f"| {ov.name} | {ov.type} | {ov.tag} | {ip_str} | {status} |")

        lines.append("")

        if node_config.overlay.publish_list:
            lines.append("**Publish Rules (Port Forwarding):**")
            for rule in node_config.overlay.publish_list:
                lines.append(
                    f"- `{rule.public_address}:{rule.public_port}` → "
                    f"`{rule.private_address}:{rule.private_port}`"
                )
            lines.append("")

        if node_config.overlay.access_list:
            lines.append(
                f"**Access List:** {len(node_config.overlay.access_list)} IP(s) defined: "
                f"`{', '.join(node_config.overlay.access_list[:6])}`"
            )
            lines.append("")

        lines.append("**Evidence:**")
        for ov in node_config.overlay.interfaces:
            chk = self._find_check(iface_checks, ov.name)
            if chk:
                icon = self._status_icon(chk.status)
                lines.append(f"- {icon} Interface `{ov.name}` (tag {ov.tag}): {chk.details}")
            else:
                lines.append(f"- ⏭️ Interface `{ov.name}` (tag {ov.tag}): not checked")
        lines.append("")

        lines.append("**Analysis:**")
        if all_ok:
            lines.append(
                "All overlay interfaces defined in the node configuration are present in the "
                "operating system with correct IP addresses. Overlay provisioning completed "
                "successfully."
            )
        else:
            lines.append(
                f"The following overlay interface(s) are defined in config.json but are absent "
                f"from the operating system: **{', '.join(missing_ifaces)}**. "
                "This indicates that overlay provisioning was not completed successfully or "
                "the overlay agent failed to create the required interfaces. "
                "This is a critical provisioning failure — traffic for the affected VLANs "
                "will be dropped."
            )
        lines.append("")

        lines.append("**Conclusion:**")
        if all_ok:
            lines.append("Overlay provisioning is complete and all interfaces are operational. ✅")
        else:
            lines.append(
                f"Overlay provisioning failure detected for: {', '.join(missing_ifaces)}. "
                "Restart the overlay agent and verify interface creation. ❌"
            )

        return "\n".join(lines)

    def _build_ovs_section(self, report: HostReport) -> str:
        checks = self._get_checks(report, "OVS Configuration")
        if not checks:
            return ""

        lines = ["---", "", "### OVS Configuration Validation", ""]

        # استخراج bridge name از check name
        bridge_check = self._find_check(checks, "Bridge")
        bridge_name = "br0"
        ovs_version = ""
        if bridge_check:
            if "OVS" in bridge_check.details:
                # "OVS 3.1.0" یا "Bridge present"
                import re as _re
                vm = _re.search(r'OVS\s+([\d.]+)', bridge_check.details)
                if vm:
                    ovs_version = f" (OVS {vm.group(1)})"

        lines.append(f"**Bridge:** `{bridge_name}`{ovs_version}")
        lines.append("")

        lines += [
            "| Port | Expected Config | Observed Result | Status |",
            "|------|-----------------|-----------------|--------|",
        ]

        port_checks = [c for c in checks if "Bridge" not in c.name and c.name != bridge_name]
        for c in port_checks:
            icon = self._status_icon(c.status)
            lines.append(f"| `{c.name}` | — | {c.details[:80]} | {icon} {c.status} |")
        lines.append("")

        lines.append("**Evidence:**")
        for c in checks[:6]:
            icon = self._status_icon(c.status)
            lines.append(f"- {icon} `{c.name}`: {c.details}")
        lines.append("")

        fail_checks = [c for c in checks if c.status == "FAIL"]
        lines.append("**Analysis:**")
        if not fail_checks:
            lines.append(
                "The OVS bridge and all required ports are present and correctly configured. "
                "VLAN tags and trunk assignments match the node configuration."
            )
        else:
            lines.append(
                f"{len(fail_checks)} OVS port(s) have configuration issues. "
                "VLAN segmentation may be incorrect, causing traffic to be dropped or "
                "leaked between network segments."
            )
        lines.append("")

        lines.append("**Conclusion:**")
        if not fail_checks:
            lines.append(
                "OVS data plane is correctly configured for VLAN segmentation. ✅"
            )
        else:
            lines.append(
                f"OVS has {len(fail_checks)} misconfigured port(s). "
                "Review and correct VLAN assignments. ❌"
            )

        return "\n".join(lines)

    def _build_kvm_connectivity_section(
        self, report: HostReport, node_config: Optional[NodeConfig]
    ) -> str:
        """
        ساخت section گزارش برای KVM Connectivity با topology واقعی:
          Edge → kvm (VLAN 160) → maneuver29 VM
                └── kakado (VLAN 161) → controller + db containers
        """
        checks = self._get_checks(report, "KVM Connectivity")
        if not checks:
            return ""

        # فیلتر کردن header checks (SKIP بدون details)
        real_checks = [c for c in checks if c.details.strip()]

        lines = ["---", "", "### KVM & Container Connectivity Verification", ""]

        lines += [
            "**Topology:**",
            "```",
            "Edge Node",
            "└── kvm (VLAN 160, 172.16.0.0/24)",
            "    └── maneuver29 VM (172.16.0.1) ← KVM hypervisor",
            "        └── kakado (VLAN 161, 172.16.1.0/24)",
            "            ├── controller container (172.16.1.1)",
            "            └── db container (172.16.1.2)",
            "```",
            "",
        ]

        # جدول نتایج — بدون header-only checks
        lines += [
            "| Layer | Check | Result | Details |",
            "|-------|-------|--------|---------|",
        ]
        for c in real_checks:
            icon = self._status_icon(c.status)
            layer = "L1 (kvm)" if "172.16.0." in c.name or "kvm" in c.name.lower() \
                    else "L2 (kakado)" if "172.16.1." in c.name or "kakado" in c.name.lower() \
                    or "container" in c.name.lower() else "—"
            lines.append(f"| {layer} | `{c.name}` | {icon} {c.status} | {c.details[:90]} |")
        lines.append("")

        fail_checks = [c for c in real_checks if c.status == "FAIL"]
        pass_checks = [c for c in real_checks if c.status == "PASS"]

        # L1 vs L2 failures
        l1_fails = [c for c in fail_checks if "kvm" in c.name.lower()
                    or "maneuver" in c.name.lower() or "172.16.0." in c.name]
        l2_fails = [c for c in fail_checks if "kakado" in c.name.lower()
                    or "container" in c.name.lower() or "172.16.1." in c.name
                    or "controller" in c.name.lower() or "db" in c.name.lower()]

        lines.append("**Evidence:**")
        for c in real_checks:
            icon = self._status_icon(c.status)
            lines.append(f"- {icon} `{c.name}`: {c.details}")
        lines.append("")

        lines.append("**Analysis:**")
        if not fail_checks:
            lines.append(
                "Edge node has full connectivity to both overlay layers. "
                "The KVM hypervisor (maneuver29) is reachable on VLAN 160 and "
                "all containers inside maneuver29 are reachable on VLAN 161 via the "
                "kakado interface. The overlay data plane is fully operational."
            )
        else:
            if l1_fails:
                lines.append(
                    f"**Layer 1 (kvm/VLAN 160) failures:** "
                    f"The KVM hypervisor maneuver29 is unreachable from Edge. "
                    f"This is a root-level failure — if maneuver29 is down, "
                    f"all containers inside it (controller, db) will also be unreachable "
                    f"regardless of kakado interface status. "
                    f"Verify kvm VLAN 160 OVS configuration and that maneuver29 is running."
                )
            if l2_fails:
                if l1_fails:
                    lines.append(
                        f"**Layer 2 (kakado/VLAN 161) failures** are likely caused by "
                        f"Layer 1 failure — restore maneuver29 connectivity first."
                    )
                else:
                    lines.append(
                        f"**Layer 2 (kakado/VLAN 161) failures:** "
                        f"maneuver29 VM is reachable but containers inside it are not responding. "
                        f"The kakado interface or the containers themselves may be down. "
                        f"SSH into maneuver29 and verify container status."
                    )
        lines.append("")

        lines.append("**Conclusion:**")
        if not fail_checks:
            lines.append(
                "Full overlay connectivity verified — Edge can reach both the KVM hypervisor "
                "and all containers running inside it. ✅"
            )
        elif l1_fails and l2_fails:
            lines.append(
                "🔴 Complete overlay failure — both kvm (VLAN 160) and kakado (VLAN 161) "
                "layers are unreachable. Restore maneuver29 VM first."
            )
        elif l1_fails:
            lines.append(
                "🔴 Layer 1 failure — KVM hypervisor (maneuver29) unreachable. "
                "All containers inside are implicitly unreachable."
            )
        elif l2_fails:
            crit_l2 = [c for c in l2_fails if c.is_critical]
            if crit_l2:
                lines.append(
                    f"⚠️ Layer 2 partial failure — maneuver29 is reachable but "
                    f"{len(l2_fails)} container(s) are not responding. "
                    "Investigate container status on maneuver29."
                )
            else:
                lines.append(
                    f"⚠️ Layer 2 service failures — containers are reachable (ping OK) "
                    f"but {len(l2_fails)} TCP service(s) are not accepting connections."
                )

        return "\n".join(lines)

    def _build_firewall_section(
        self, report: HostReport, node_config: Optional[NodeConfig]
    ) -> str:
        import re as _re

        checks = self._get_checks(report, "Firewall (nftables)")
        if not checks:
            # Fallback: try generic "Firewall" key
            checks = self._get_checks(report, "Firewall")
        if not checks:
            return ""

        lines = ["---", "", "### Firewall Validation", ""]
        lines.append("**Engine:** nftables")
        lines.append("")

        # ── Identify key checks ───────────────────────────────────────────────
        chain_check   = self._find_check(checks, "nftables chains")
        empty_check   = self._find_check(checks, "ruleset empty")
        forward_policy = self._find_check(checks, "forward policy")
        fwd_publish   = self._find_check(checks, "forward_publish")
        masq_check    = self._find_check(checks, "masquerade")
        dnat_check    = self._find_check(checks, "DNAT")
        iptables_check = self._find_check(checks, "iptables")
        input_policy  = self._find_check(checks, "input chain policy")
        fwd_accept    = self._find_check(checks, "forward accept rules")
        fwd_drop      = self._find_check(checks, "forward drop rules")

        is_inner = empty_check is not None  # Inner node path uses ruleset empty check

        # ── INNER NODE: empty ruleset path ────────────────────────────────────
        if is_inner:
            lines.append("**Evidence:**")
            for c in checks:
                icon = self._status_icon(c.status)
                lines.append(f"- {icon} `{c.name}`: {c.details}")
            if node_config and node_config.overlay and node_config.overlay.access_list:
                acl = node_config.overlay.access_list
                lines.append(
                    f"- config.json `access_list` contains {len(acl)} entr{'y' if len(acl) == 1 else 'ies'}: "
                    + ", ".join(str(e) for e in acl[:6])
                    + (" …" if len(acl) > 6 else "")
                )
            lines.append("")

            lines.append("**Analysis:**")
            if empty_check and empty_check.status == "PASS":
                if node_config and node_config.overlay and node_config.overlay.access_list:
                    acl_count = len(node_config.overlay.access_list)
                    lines.append(
                        "The firewall package is installed but no active nftables rules are loaded. "
                        f"The node configuration defines an access_list of {acl_count} IP(s), "
                        "but these policies are not currently enforced. "
                        "All traffic is permitted by default."
                    )
                else:
                    lines.append(
                        "The nftables ruleset is empty on this node. "
                        "No access_list is defined in config.json, so this is expected "
                        "for an Inner node that does not perform packet filtering."
                    )
            else:
                lines.append(
                    "The Inner node ruleset is unexpectedly populated with rules. "
                    "Verify whether this is intentional."
                )
            lines.append("")

            lines.append("**Conclusion:**")
            if empty_check and empty_check.status == "PASS" \
               and node_config and node_config.overlay \
               and node_config.overlay.access_list:
                lines.append(
                    "The access_list defined in config.json is not enforced by the firewall. "
                    "All traffic is currently permitted. ⚠️"
                )
            else:
                lines.append(
                    "Inner node has no active firewall rules. "
                    "This is acceptable if the Inner node is not responsible for "
                    "access control in this deployment. ✅"
                )
            return "\n".join(lines)

        # ── EDGE NODE: full chain analysis ────────────────────────────────────

        # Parse chain details from the nftables chains check to build the table.
        # chain_check.details format:
        #   "N chains: name(type/hook, R rules), name2(custom, R rules), ..."
        chain_rows: List[tuple] = []  # (name, ctype, hook, policy, rule_count)

        if chain_check and chain_check.status == "PASS":
            # Extract each token like: forward(filter/forward, 5 rules)
            token_pat = _re.compile(
                r'(\w+)\((\w+)/(\w+),\s*(\d+)\s+rules?\)'
            )
            custom_pat = _re.compile(
                r'(\w+)\(custom,\s*(\d+)\s+rules?\)'
            )
            for m in token_pat.finditer(chain_check.details):
                cname, ctype, hook, rcnt = m.group(1), m.group(2), m.group(3), int(m.group(4))
                # Infer policy from dedicated checks
                policy = "–"
                if cname == "forward":
                    if forward_policy and forward_policy.status == "PASS":
                        policy = "drop"
                    elif forward_policy:
                        policy = "⚠ not drop"
                elif cname == "input":
                    if input_policy:
                        pol_m = _re.search(r'policy\s+(\w+)', input_policy.details)
                        policy = pol_m.group(1) if pol_m else input_policy.details[:20]
                chain_rows.append((cname, ctype, hook, policy, rcnt))
            for m in custom_pat.finditer(chain_check.details):
                cname, rcnt = m.group(1), int(m.group(2))
                chain_rows.append((cname, "–", "(custom)", "–", rcnt))
        else:
            # Fallback: synthesise rows from individual checks
            if forward_policy:
                policy_val = "drop" if forward_policy.status == "PASS" else "⚠ not drop"
                chain_rows.append(("forward", "filter", "forward", policy_val, "?"))
            if fwd_publish:
                chain_rows.append(("forward_publish", "–", "(custom)", "–", "?"))
            if masq_check:
                chain_rows.append(("postrouting", "nat", "postrouting", "–", "?"))
            if dnat_check:
                chain_rows.append(("prerouting", "nat", "prerouting", "–", "?"))

        # Determine per-chain status icon
        def _chain_icon(cname: str, policy: str, rcnt) -> str:
            if cname == "forward":
                return "✅ Default deny" if "drop" in str(policy) else "❌ Not drop"
            if cname == "forward_publish":
                chk = fwd_publish
                if chk:
                    return "✅ Present" if chk.status == "PASS" else f"⚠ {chk.details[:40]}"
                return "✅ Present"
            if cname == "postrouting":
                return "✅ Masquerade" if masq_check and masq_check.status == "PASS" else "⚠ Check"
            if cname == "prerouting":
                return "✅ DNAT" if dnat_check and dnat_check.status == "PASS" else "⚠ Check"
            return "✅ Configured"

        if chain_rows:
            lines += [
                "| Chain | Type | Hook | Policy | Rules | Status |",
                "|-------|------|------|--------|-------|--------|",
            ]
            for (cname, ctype, hook, policy, rcnt) in chain_rows:
                status_str = _chain_icon(cname, policy, rcnt)
                lines.append(
                    f"| `{cname}` | {ctype} | {hook} | {policy} | {rcnt} | {status_str} |"
                )
            lines.append("")

        # ── NAT / Publish Rules summary ───────────────────────────────────────
        nat_lines = []
        if masq_check and masq_check.status == "PASS":
            nat_lines.append(
                "- **Masquerade:** all traffic egressing via `mgmt` is SNATed to the management IP"
            )
        elif masq_check and masq_check.status == "FAIL":
            nat_lines.append(
                "- **Masquerade:** ❌ rule missing — overlay-to-management NAT not active"
            )

        if dnat_check and dnat_check.status == "PASS":
            # Extract target from details, e.g. "DNAT rule(s) present: ..."
            dnat_detail = dnat_check.details.replace("DNAT rule(s) present: ", "").strip()
            nat_lines.append(f"- **DNAT:** {dnat_detail[:150]}")
        elif dnat_check and dnat_check.status == "FAIL":
            nat_lines.append(
                "- **DNAT:** ❌ no DNAT rule found in prerouting — port publishing is inactive"
            )

        if fwd_publish and fwd_publish.status == "PASS":
            pub_detail = fwd_publish.details.replace("rule present: ", "").strip()
            nat_lines.append(f"- **forward_publish:** permit rule active → {pub_detail[:100]}")
        elif fwd_publish and fwd_publish.status == "FAIL":
            nat_lines.append(
                "- **forward_publish:** ❌ chain missing — published services are blocked"
            )

        if nat_lines:
            lines.append("**NAT / Publish Rules:**")
            lines += nat_lines
            lines.append("")

        # ── Evidence ──────────────────────────────────────────────────────────
        lines.append("**Evidence:**")
        for c in checks:
            icon = self._status_icon(c.status)
            # Truncate long details to keep the report readable
            detail_str = self._trunc(c.details, 120)
            lines.append(f"- {icon} `{c.name}`: {detail_str}")
        lines.append("")

        # ── Analysis ──────────────────────────────────────────────────────────
        lines.append("**Analysis:**")
        analysis_parts: List[str] = []

        if forward_policy and forward_policy.status == "PASS":
            analysis_parts.append(
                "The forward chain enforces a default-deny policy. "
                "Only explicitly permitted traffic flows are allowed through."
            )
        elif forward_policy and forward_policy.status == "FAIL":
            analysis_parts.append(
                "The forward chain does NOT enforce a default-deny policy. "
                "This is a critical security misconfiguration — unauthorized traffic "
                "forwarding between network segments is possible."
            )

        if fwd_accept and fwd_accept.status == "PASS":
            analysis_parts.append(
                f"Permitted forwarding flows: {fwd_accept.details}."
            )

        if masq_check and masq_check.status == "PASS":
            analysis_parts.append(
                "NAT masquerade is active on the mgmt interface — "
                "overlay traffic egressing to the management network will be SNATed correctly."
            )
        elif masq_check and masq_check.status == "FAIL":
            analysis_parts.append(
                "NAT masquerade rule is missing. Overlay-to-external traffic will not be "
                "translated, causing connectivity failures for overlay subnets."
            )

        if dnat_check and dnat_check.status == "PASS":
            analysis_parts.append(
                f"DNAT port-forwarding is active: {self._trunc(dnat_check.details, 100)}"
            )
        elif dnat_check and dnat_check.status == "FAIL":
            analysis_parts.append(
                "No DNAT rule is present in the prerouting chain. "
                "Port publishing (inbound traffic redirect) is not operational."
            )

        if not analysis_parts:
            analysis_parts.append("Firewall checks completed — see evidence above for details.")

        lines.append(" ".join(analysis_parts))
        lines.append("")

        # ── Conclusion ────────────────────────────────────────────────────────
        lines.append("**Conclusion:**")
        critical_fails = [c for c in checks if c.status == "FAIL" and c.is_critical]
        if not critical_fails:
            lines.append(
                "The firewall is correctly configured. "
                "Default-deny posture is enforced on the forward chain. "
                "NAT and port publishing rules are active. ✅"
            )
        else:
            issues = "; ".join(c.name for c in critical_fails)
            lines.append(
                f"Firewall has {len(critical_fails)} critical issue(s): {issues}. "
                "Security posture is compromised — review and re-apply firewall rules. ❌"
            )

        return "\n".join(lines)

    def _build_routing_section(self, report: HostReport) -> str:
        checks = self._get_checks(report, "Routing")
        if not checks:
            return ""

        lines = ["---", "", "### Routing Validation", ""]

        lines += [
            "| Destination | Interface / Next-Hop | Status |",
            "|-------------|----------------------|--------|",
        ]
        for c in checks:
            icon = self._status_icon(c.status)
            lines.append(f"| `{c.name}` | {c.details} | {icon} {c.status} |")
        lines.append("")

        fail_checks = [c for c in checks if c.status == "FAIL"]

        lines.append("**Evidence:**")
        for c in checks:
            icon = self._status_icon(c.status)
            lines.append(f"- {icon} Route `{c.name}`: {c.details}")
            if c.raw_output:
                lines.append(f"  ```\n  {self._trunc(c.raw_output.strip(), 200)}\n  ```")
        lines.append("")

        lines.append("**Analysis:**")
        if not fail_checks:
            lines.append(
                "All expected routes are present in the routing table. "
                "Traffic will be correctly forwarded to overlay and management subnets."
            )
        else:
            for c in fail_checks:
                if "default" in c.name.lower():
                    lines.append(
                        "The default route is missing. All non-local traffic will be blackholed. "
                        "Management access and internet connectivity are disrupted."
                    )
                else:
                    lines.append(
                        f"Route `{c.name}` is missing. "
                        "Traffic for the corresponding subnet will not be forwarded."
                    )
        lines.append("")

        lines.append("**Conclusion:**")
        if not fail_checks:
            lines.append("Routing plane is correctly configured. ✅")
        else:
            lines.append(
                f"{len(fail_checks)} expected route(s) are missing. "
                "Routing configuration must be corrected. ❌"
            )

        return "\n".join(lines)

    def _build_connectivity_section(
        self, report: HostReport, findings: List["Finding"]
    ) -> str:
        checks = self._get_checks(report, "Connectivity")
        if not checks:
            return ""

        lines = ["---", "", "### Connectivity Validation", ""]

        lines += [
            "| Target | Address | Result | RTT | Operational Impact |",
            "|--------|---------|--------|-----|--------------------|",
        ]

        for c in checks:
            icon = self._status_icon(c.status)
            result = f"{icon} {'Reachable' if c.status == 'PASS' else 'Unreachable'}"

            # استخراج RTT از details
            rtt = "–"
            import re as _re
            rtt_m = _re.search(r'RTT:\s*([\d.]+)ms', c.details)
            if rtt_m:
                rtt = f"{rtt_m.group(1)} ms"

            # استخراج آدرس از نام check
            addr_m = _re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', c.name)
            addr = addr_m.group(1) if addr_m else "–"

            # impact
            impact = "–"
            if c.status == "FAIL":
                name_lower = c.name.lower()
                for key, imp in self.CONNECTIVITY_IMPACT.items():
                    if key in name_lower:
                        impact = imp[:80]
                        break
                else:
                    impact = "Connectivity to this target is unavailable."

            lines.append(f"| {c.name} | `{addr}` | {result} | {rtt} | {impact} |")

        lines.append("")

        fail_checks = [c for c in checks if c.status == "FAIL"]

        lines.append("**Evidence:**")
        for c in checks:
            icon = self._status_icon(c.status)
            lines.append(f"- {icon} `{c.name}`: {c.details}")
        lines.append("")

        lines.append("**Analysis:**")
        if not fail_checks:
            lines.append(
                "All connectivity targets are reachable. "
                "Management, overlay, and internet paths are operational."
            )
        else:
            # بررسی از findings اگر root cause مشخص شده
            conn_findings = [f for f in findings if f.issue_type == "connectivity_failure"]
            if conn_findings:
                lines.append(conn_findings[0].root_cause)
            else:
                lines.append(
                    f"{len(fail_checks)} connectivity target(s) are unreachable. "
                    "Review routing table, OVS configuration, and physical link status."
                )
        lines.append("")

        lines.append("**Conclusion:**")
        if not fail_checks:
            lines.append("All network paths are verified and operational. ✅")
        else:
            lines.append(
                f"{len(fail_checks)} connectivity failure(s) detected. "
                "Affected traffic paths are currently unavailable. ❌"
            )

        return "\n".join(lines)

    def _build_dns_section(
        self, report: HostReport, node_config: Optional[NodeConfig]
    ) -> str:
        checks = self._get_checks(report, "DNS")
        if not checks:
            return ""

        lines = ["---", "", "### DNS Validation", ""]

        # نام‌سرورهای مورد انتظار
        expected_ns = (
            node_config.underlay.dns_servers
            if node_config and node_config.underlay.dns_servers
            else ["192.168.1.58", "192.168.1.100", "192.168.48.206"]
        )
        lines.append(f"**Expected Nameservers:** `{', '.join(expected_ns)}`")
        lines.append("")

        lines += [
            "| Check | Result | Details |",
            "|-------|--------|---------|",
        ]
        for c in checks:
            icon = self._status_icon(c.status)
            lines.append(f"| `{c.name}` | {icon} {c.status} | {c.details[:100]} |")
        lines.append("")

        fail_checks = [c for c in checks if c.status == "FAIL"]
        warn_checks = [c for c in checks if c.status == "WARN"]

        lines.append("**Evidence:**")
        for c in checks:
            icon = self._status_icon(c.status)
            lines.append(f"- {icon} `{c.name}`: {c.details}")
        lines.append("")

        lines.append("**Analysis:**")
        if not fail_checks and not warn_checks:
            lines.append(
                "All expected nameservers are present in /etc/resolv.conf and "
                "DNS resolution is functioning correctly. "
                "Service discovery for Tartanak components is operational."
            )
        elif fail_checks:
            lines.append(
                "DNS resolution failed. Service discovery for Tartanak components may fail, "
                "causing application connectivity issues."
            )
        else:
            lines.append(
                "DNS configuration has warnings — some nameservers may be missing. "
                "Resolution may fall back to available servers."
            )
        lines.append("")

        lines.append("**Conclusion:**")
        if not fail_checks:
            lines.append("DNS resolution is operational. ✅")
        else:
            lines.append("DNS resolution failure detected. Verify nameserver configuration. ❌")

        return "\n".join(lines)

    def _build_service_section(self, report: HostReport) -> str:
        checks = self._get_checks(report, "Services")
        if not checks:
            return ""

        SERVICE_IMPACT: Dict[str, str] = {
            "libvirtd":             "VM lifecycle operations unavailable.",
            "kakado-cgi.service":   "Container overlay provisioning unavailable.",
            "openvswitch-switch":   "OVS data plane stopped — all VLAN traffic will fail.",
            "ssh":                  "Remote SSH management unavailable.",
        }

        lines = ["---", "", "### Service Validation", ""]

        lines += [
            "| Service | Expected State | Observed State | Status | Operational Impact |",
            "|---------|---------------|----------------|--------|--------------------|",
        ]

        for c in checks:
            icon = self._status_icon(c.status)
            observed = c.details.split("(")[0].strip() if "(" in c.details else c.details[:40]
            expected = "active"
            impact = SERVICE_IMPACT.get(c.name, "Service unavailable.") \
                     if c.status == "FAIL" else "–"
            lines.append(
                f"| `{c.name}` | {expected} | {observed} | {icon} {c.status} | {impact} |"
            )
        lines.append("")

        fail_checks = [c for c in checks if c.status == "FAIL"]

        lines.append("**Evidence:**")
        for c in checks:
            icon = self._status_icon(c.status)
            lines.append(f"- {icon} `{c.name}`: {c.details}")
        lines.append("")

        lines.append("**Analysis:**")
        if not fail_checks:
            lines.append(
                "All required services are in their expected running state. "
                "The node's service layer is fully operational."
            )
        else:
            for c in fail_checks:
                impact = SERVICE_IMPACT.get(c.name, "Service functionality unavailable.")
                lines.append(
                    f"Service `{c.name}` is not in the expected state ({c.details}). "
                    f"{impact}"
                )
        lines.append("")

        lines.append("**Conclusion:**")
        if not fail_checks:
            lines.append("All required services are operational. ✅")
        else:
            lines.append(
                f"{len(fail_checks)} service(s) are not in the expected state. "
                "Check journalctl for crash details. ❌"
            )

        return "\n".join(lines)

    def _build_tta_section(self, report: HostReport) -> str:
        checks = self._get_checks(report, "TTA")
        if not checks:
            return ""

        fail_checks = [c for c in checks if c.status == "FAIL"]
        lines = ["---", "", "### TTA Initialization Status", ""]

        lines += [
            "| Phase | Result | Details |",
            "|-------|--------|---------|",
        ]
        for c in checks:
            icon = self._status_icon(c.status)
            lines.append(f"| `{c.name}` | {icon} {c.status} | {c.details[:100]} |")
        lines.append("")

        lines.append("**Conclusion:**")
        if not fail_checks:
            lines.append(
                "TTA initialization completed successfully across all phases "
                "(DATABASE, FIREWALL, NETWORK). ✅"
            )
        else:
            failed_phases = [c.name for c in fail_checks]
            lines.append(
                f"TTA initialization failed in phase(s): {', '.join(failed_phases)}. "
                "Re-run `sudo tta init` and inspect the output. ❌"
            )

        return "\n".join(lines)

    def _build_findings_section(self, findings: List["Finding"]) -> str:
        lines = ["---", "", "### Operational Findings", ""]

        if not findings:
            lines.append(
                "No issues identified — all checks passed and no configuration "
                "inconsistencies were detected. ✅"
            )
            return "\n".join(lines)

        SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

        for severity in SEVERITY_ORDER:
            sev_findings = [f for f in findings if f.severity == severity]
            if not sev_findings:
                continue

            badge = SEVERITY_BADGE[severity]
            lines.append(f"#### {badge} {severity}")
            lines.append("")

            for i, f in enumerate(sev_findings, 1):
                lines.append(f"**Finding {i}: {f.title}**")
                lines.append("")
                lines.append(f"- **Issue Type:** `{f.issue_type}`")
                lines.append(f"- **Affected Hosts:** {', '.join(f.affected_hosts)}")
                lines.append(f"- **Evidence:** {f.evidence}")
                lines.append(f"- **Root Cause:** {f.root_cause}")
                lines.append(f"- **Operational Impact:** {f.operational_impact}")
                lines.append("")

        return "\n".join(lines)

    def _build_risks_recommendations(self, findings: List["Finding"]) -> str:
        critical_high = [f for f in findings if f.severity in ("CRITICAL", "HIGH")]

        lines = ["---", "", "### Risks and Recommendations", ""]

        if not critical_high:
            lines.append(
                "No significant operational risks identified. "
                "The node is in a healthy state. ✅"
            )
            return "\n".join(lines)

        lines.append("#### Identified Risks")
        lines.append("")
        for i, f in enumerate(critical_high, 1):
            badge = "🔴" if f.severity == "CRITICAL" else "🟠"
            lines.append(f"{i}. {badge} **{f.title}:** {f.operational_impact}")
        lines.append("")

        lines.append("#### Recommendations")
        lines.append("")

        REMEDIATION: Dict[str, str] = {
            "provisioning_failure":    "Restart the overlay agent and verify interface creation with `ip link show`.",
            "configuration_mismatch":  "Re-run `sudo tta init` to re-apply the node configuration from config.json.",
            "connectivity_failure":    "Verify routing table, OVS port status, and physical link with `ethtool`.",
            "service_failure":         "Inspect the service logs with `journalctl -xe -u <service>` and restart the service.",
            "policy_violation":        "Re-run `sudo tta init` to reload the nftables ruleset from the node configuration.",
        }

        for i, f in enumerate(critical_high, 1):
            remedy = REMEDIATION.get(f.issue_type, "Investigate and resolve the issue.")
            lines.append(f"{i}. **{f.title}:** {remedy}")

        return "\n".join(lines)

    def _build_final_assessment(
        self,
        report: HostReport,
        findings: List["Finding"],
        assessment: str,
    ) -> str:
        lines = ["---", "", "### Final Assessment", ""]

        badge = ASSESSMENT_BADGE.get(assessment, "❓")
        lines.append(f"**Verdict: {badge} {assessment}**")
        lines.append("")

        critical_findings = [f for f in findings if f.severity == "CRITICAL"]
        high_findings     = [f for f in findings if f.severity == "HIGH"]

        if assessment == "PASS":
            lines.append(
                f"The {report.host_name} has passed all verification checks. "
                "The node is correctly configured and ready for production traffic. "
                "All services are running, interfaces are present, and the network "
                "data plane is operational."
            )
        elif assessment == "CONDITIONAL":
            lines.append(
                f"The {report.host_name} is operational but has conditions that must be "
                "resolved before full production clearance:"
            )
            lines.append("")
            for f in high_findings:
                lines.append(f"- ⚠️ {f.title}")
            warn_checks = [
                c for s in report.sections for c in s.checks if c.status == "WARN"
            ]
            for c in warn_checks[:5]:
                lines.append(f"- ⚠️ `{c.name}`: {c.details}")
            lines.append("")
            lines.append(
                "Resolve the above conditions and re-run the audit before granting "
                "full production clearance."
            )
        else:  # FAIL
            lines.append(
                f"The {report.host_name} has critical failures that prevent production "
                "readiness. The following issues must be resolved:"
            )
            lines.append("")
            for f in critical_findings:
                lines.append(f"- 🔴 **{f.title}:** {f.operational_impact}")
            crit_checks = [
                c for s in report.sections for c in s.checks
                if c.is_critical and c.status == "FAIL"
            ]
            for c in crit_checks[:5]:
                lines.append(f"- 🔴 `{c.name}`: {c.details}")
            lines.append("")
            lines.append(
                "**Do not route production traffic through this node until all critical "
                "issues are resolved and the audit returns PASS or CONDITIONAL.**"
            )

        # LLM narrative (اختیاری)
        if self._llm:
            summary_text = "\n".join(
                f"- {f.severity}: {f.title}" for f in findings
            ) or "No findings."
            narrative = self._llm.analyze("Final Assessment", summary_text)
            if narrative:
                lines.append("")
                lines.append("---")
                lines.append("*AI-assisted narrative:*")
                lines.append("")
                lines.append(narrative)

        return "\n".join(lines)
