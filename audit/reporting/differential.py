"""Differential persistence and run-to-run diffing for the audit reporting layer.

This module defines :class:`DifferentialReporter`, which persists audit results
to timestamped JSON files and produces a "Changes Since Last Run" report section
by diffing the current run against the most recent saved run.

The on-disk JSON schema is preserved verbatim from the original ``monitor.py`` so
that existing ``audit_results_*.json`` files remain comparable (Requirement 2.3):

    {
      "timestamp": "<ISO timestamp>",
      "hosts": {
        "<host_name>": {
          "ip": "<host_ip>",
          "sections": {
            "<section_title>": {"<check_name>": "<status>", ...},
            ...
          }
        },
        ...
      }
    }

Files are prefixed with ``FILE_PREFIX`` and the most recent ``MAX_HISTORY_FILES``
are retained by :meth:`cleanup_old_files`. Importing this module performs no side
effects: it reads no environment, opens no files, and makes no network requests.
"""

from __future__ import annotations

import glob
import json
import logging
import os
from datetime import datetime
from typing import Dict, List, Optional

from audit.constants import STATUS_FAIL, STATUS_PASS
from audit.models import CheckResult, HostReport, ReportSection

log = logging.getLogger("tartanak.audit")


class DifferentialReporter:
    """ذخیره نتایج در JSON و مقایسه با اجرای قبلی"""

    MAX_HISTORY_FILES = 10
    FILE_PREFIX = "audit_results_"

    def __init__(self, results_dir: str = "."):
        self._dir = results_dir

    def save_results(self, reports: List[HostReport]) -> str:
        """ذخیره نتایج در فایل JSON با timestamp. برگرداندن مسیر فایل."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = os.path.join(self._dir, f"{self.FILE_PREFIX}{timestamp}.json")
        data = self._serialize_reports(reports)
        try:
            with open(filename, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            log.debug(f"[DifferentialReporter] Results saved to {filename}")
        except OSError as exc:
            log.debug(f"[DifferentialReporter] Cannot save results: {exc}")
        return filename

    def load_previous(self) -> Optional[dict]:
        """خواندن آخرین فایل نتیجه (قبل از اجرای جاری)."""
        files = sorted(glob.glob(os.path.join(self._dir, f"{self.FILE_PREFIX}*.json")))
        if not files:
            return None
        # آخرین فایل موجود (قبل از اجرای جاری که هنوز ذخیره نشده)
        latest = files[-1]
        try:
            with open(latest, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError) as exc:
            log.debug(f"[DifferentialReporter] Cannot load previous results from {latest}: {exc}")
            return None

    def generate_diff_section(
        self, current: List[HostReport], previous: Optional[dict]
    ) -> Optional[ReportSection]:
        """مقایسه نتایج جاری با قبلی و تولید بخش تغییرات."""
        if previous is None:
            return None

        current_flat = self._flatten_checks(self._serialize_reports(current))
        previous_flat = self._flatten_checks(previous)

        changes: List[CheckResult] = []

        # PASS → FAIL
        for key, curr_status in current_flat.items():
            prev_status = previous_flat.get(key)
            if prev_status == "PASS" and curr_status == "FAIL":
                changes.append(CheckResult(
                    name=f"🔴 NEW FAIL: {key}",
                    status=STATUS_FAIL,
                    details=f"Changed from PASS to FAIL",
                    is_critical=True,
                ))
            elif prev_status == "FAIL" and curr_status == "PASS":
                changes.append(CheckResult(
                    name=f"🟢 FIXED: {key}",
                    status=STATUS_PASS,
                    details=f"Changed from FAIL to PASS",
                ))

        if not changes:
            return ReportSection(
                title="Changes Since Last Run",
                checks=[CheckResult(
                    name="Diff",
                    status=STATUS_PASS,
                    details="No changes since last run",
                )],
            )

        return ReportSection(title="Changes Since Last Run", checks=changes)

    def cleanup_old_files(self) -> None:
        """حذف فایل‌های قدیمی‌تر از MAX_HISTORY_FILES."""
        files = sorted(glob.glob(os.path.join(self._dir, f"{self.FILE_PREFIX}*.json")))
        if len(files) > self.MAX_HISTORY_FILES:
            to_delete = files[: len(files) - self.MAX_HISTORY_FILES]
            for f in to_delete:
                try:
                    os.remove(f)
                    log.debug(f"[DifferentialReporter] Removed old file: {f}")
                except OSError:
                    pass

    def _serialize_reports(self, reports: List[HostReport]) -> dict:
        """تبدیل HostReport‌ها به dict قابل JSON."""
        data: dict = {"timestamp": datetime.now().isoformat(), "hosts": {}}
        for report in reports:
            sections: dict = {}
            for section in report.sections:
                checks: dict = {}
                for check in section.checks:
                    checks[check.name] = check.status
                sections[section.title] = checks
            data["hosts"][report.host_name] = {
                "ip": report.host_ip,
                "sections": sections,
            }
        return data

    def _flatten_checks(self, data: dict) -> Dict[str, str]:
        """تبدیل ساختار nested به dict مسطح: HostName::Section::Check → status"""
        flat: Dict[str, str] = {}
        for host_name, host_data in data.get("hosts", {}).items():
            for section_title, checks in host_data.get("sections", {}).items():
                for check_name, status in checks.items():
                    key = f"{host_name}::{section_title}::{check_name}"
                    flat[key] = status
        return flat
