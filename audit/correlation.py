"""Correlation analysis for the Tartanak SDN Audit package.

This module defines :class:`CorrelationEngine`, which analyzes the in-memory
results of multiple checkers and produces structured :class:`~audit.models.Finding`
objects. The engine performs no SSH and issues no commands: it reads only the
``reports`` and ``node_configs`` passed to its constructor.

The engine runs a fixed set of correlation rules, each wrapped in its own
``try/except`` so that a failure in one rule logs a warning and does not abort
the remaining rules.

This module also relies on two report helper functions
(``_get_section_checks`` and ``_find_check``) that are now defined canonically
in :mod:`audit.report_utils` (a foundation-level module depending only on
``audit.models``) and imported here, giving a single definition site without a
dependency on the reporting package.

The ``CorrelationEngine`` and its rule methods were moved verbatim from the
original ``monitor.py`` to preserve existing behavior. Importing this module
performs no side effects.
"""

from __future__ import annotations

import logging
from typing import Dict, List

from audit.models import CheckResult, Finding, HostReport, NodeConfig
from audit.report_utils import _find_check, _get_section_checks

log = logging.getLogger("tartanak.audit")


# ============================================================
# CORRELATION ENGINE
# ============================================================


class CorrelationEngine:
    """
    تحلیل نتایج چندین checker به صورت یکجا و تولید Finding‌های ساختارمند.
    این کلاس هیچ دستور SSH‌ای اجرا نمی‌کند و فقط روی داده‌های موجود کار می‌کند.
    """

    # نگاشت نام سرویس به (severity, operational_impact)
    SERVICE_IMPACT_MAP: Dict[str, tuple] = {
        "libvirtd": (
            "CRITICAL",
            "VM lifecycle operations (create/start/stop/migrate) are unavailable. "
            "Running VMs may continue but cannot be managed.",
        ),
        "kakado-cgi.service": (
            "CRITICAL",
            "Container overlay provisioning is unavailable. "
            "New overlay interfaces cannot be created and container networking will fail.",
        ),
        "openvswitch-switch": (
            "CRITICAL",
            "OVS data plane is stopped. All VLAN-tagged traffic forwarding will fail "
            "and the node will lose network connectivity for overlay traffic.",
        ),
        "ssh": (
            "HIGH",
            "Remote management access via SSH is unavailable. "
            "Out-of-band console access is required for administration.",
        ),
    }

    # نگاشت target label به impact statement برای connectivity failures
    CONNECTIVITY_IMPACT_MAP: Dict[str, tuple] = {
        "gateway":    ("CRITICAL", "All outbound traffic and management access are disrupted."),
        "internet":   ("MEDIUM",   "Outbound internet access is unavailable. NAT masquerade may not be functioning."),
        "inner node": ("HIGH",     "SDN overlay between Edge and Inner nodes cannot be established. "
                                   "Overlay provisioning operations will fail."),
        "edge node":  ("HIGH",     "Communication from Inner to Edge is unavailable. "
                                   "Controller requests that require the Inner Agent will timeout."),
        "overlay":    ("HIGH",     "VM or tenant traffic for this overlay subnet will be dropped."),
        "kvm":        ("HIGH",     "KVM guest network traffic will be dropped."),
        "db tcp":     ("HIGH",     "Database connectivity for Tartanak application services is unavailable."),
    }

    def __init__(
        self,
        reports: List[HostReport],
        node_configs: Dict[str, NodeConfig],
    ) -> None:
        self._reports = reports
        self._node_configs = node_configs
        self._findings: List[Finding] = []

    def analyze(self) -> List[Finding]:
        """
        اجرای تمام correlation rules و برگرداندن لیست Finding‌ها.
        هر rule در یک try/except جداگانه اجرا می‌شود تا خطای یک rule مانع اجرای بقیه نشود.
        """
        self._findings = []
        rules = [
            self._rule_overlay_provisioning_failure,
            self._rule_ovs_configuration_mismatch,
            self._rule_connectivity_failure,
            self._rule_service_failure,
            self._rule_firewall_policy_violation,
            self._rule_inner_agent_unreachable,
        ]
        for rule in rules:
            try:
                rule()
            except Exception as exc:
                log.warning(
                    "CorrelationEngine: rule %s raised an exception and was skipped: %s",
                    rule.__name__, exc,
                )
        return self._findings

    # ── Rule 1: Overlay Provisioning Failure ────────────────

    def _rule_overlay_provisioning_failure(self) -> None:
        """
        اگر یک overlay interface در config.json تعریف شده باشد اما در سیستم‌عامل وجود نداشته باشد،
        یک Finding با severity CRITICAL تولید می‌کند.
        """
        for report in self._reports:
            cfg = self._node_configs.get(report.host_name)
            if not cfg or not cfg.overlay:
                continue

            # بررسی نتایج OVSChecker / Network Interfaces
            iface_checks = _get_section_checks(report, "Network Interfaces")

            for ov_iface in cfg.overlay.interfaces:
                check = _find_check(iface_checks, ov_iface.name)
                if check and check.status == "FAIL" and "MISSING" in check.details.upper():
                    addrs = ", ".join(ov_iface.addresses) if ov_iface.addresses else "N/A"
                    self._findings.append(Finding(
                        severity="CRITICAL",
                        title=f"Overlay interface '{ov_iface.name}' not present in OS",
                        evidence=(
                            f"- config.json defines overlay interface '{ov_iface.name}' "
                            f"(type={ov_iface.type}, VLAN tag={ov_iface.tag}, IPs={addrs})\n"
                            f"- OS check result: {check.details}"
                        ),
                        root_cause=(
                            f"Overlay interface '{ov_iface.name}' is defined in the node "
                            f"configuration but is not present in the operating system. "
                            f"This indicates that overlay provisioning was not completed "
                            f"successfully or the overlay agent failed to create the required "
                            f"interface."
                        ),
                        operational_impact=(
                            f"Traffic for VLAN {ov_iface.tag} subnet ({addrs}) will be "
                            f"dropped. VMs or containers assigned to this network are "
                            f"unreachable."
                        ),
                        issue_type="provisioning_failure",
                        affected_hosts=[report.host_name],
                    ))

    # ── Rule 2: OVS Configuration Mismatch ──────────────────

    def _rule_ovs_configuration_mismatch(self) -> None:
        """
        اگر یک OVS port دارای tag یا trunks اشتباه باشد، یک Finding با severity HIGH تولید می‌کند.
        """
        for report in self._reports:
            ovs_checks = _get_section_checks(report, "OVS Configuration")
            for check in ovs_checks:
                if check.status != "FAIL":
                    continue
                details_lower = check.details.lower()
                if "tag:" not in details_lower and "trunks:" not in details_lower:
                    continue
                self._findings.append(Finding(
                    severity="HIGH",
                    title=f"OVS port '{check.name}' has incorrect VLAN configuration",
                    evidence=(
                        f"- OVS Configuration check '{check.name}': FAIL\n"
                        f"- Details: {check.details}"
                    ),
                    root_cause=(
                        f"The OVS port '{check.name}' configuration does not match the "
                        f"node config.json definition. This may be caused by a partial "
                        f"reconfiguration or a failed 'tta init' run."
                    ),
                    operational_impact=(
                        f"VLAN segmentation for port '{check.name}' is incorrect. "
                        f"Traffic may leak between VLANs or be dropped entirely."
                    ),
                    issue_type="configuration_mismatch",
                    affected_hosts=[report.host_name],
                ))

    # ── Rule 3: Connectivity Failure ────────────────────────

    def _rule_connectivity_failure(self) -> None:
        """
        اگر connectivity check‌ها fail شدند، بررسی می‌کند آیا config/underlay failure مرتبط وجود دارد.
        اگر بله، یک Finding ترکیبی تولید می‌کند. اگر نه، per-target Finding.
        توجه: WARN status (مثل internet) رو نادیده می‌گیریم — فقط FAIL واقعی.
        توجه: internet target به عنوان warning تعریف شده و نباید finding critical بده.
        """
        for report in self._reports:
            conn_checks = _get_section_checks(report, "Connectivity")
            # فقط FAIL واقعی — نه WARN (مثل internet)
            failed_conn = [
                c for c in conn_checks
                if c.status == "FAIL" and "internet" not in c.name.lower()
                and "8.8.8.8" not in c.name
            ]
            # internet warnings جداگانه ثبت می‌شن (با severity LOW)
            internet_warns = [
                c for c in conn_checks
                if c.status in ("FAIL", "WARN")
                and ("internet" in c.name.lower() or "8.8.8.8" in c.name)
            ]

            if internet_warns:
                self._findings.append(Finding(
                    severity="LOW",
                    title="Internet connectivity not verified",
                    evidence=f"- {internet_warns[0].name}: {internet_warns[0].details}",
                    root_cause=(
                        "Internet (8.8.8.8) is not reachable from this node. "
                        "This is expected in isolated lab/test environments where "
                        "outbound internet routing is not configured or NAT masquerade "
                        "is not active."
                    ),
                    operational_impact=(
                        "Outbound internet access is unavailable. "
                        "Internal network operations are not affected."
                    ),
                    issue_type="connectivity_failure",
                    affected_hosts=[report.host_name],
                ))

            if not failed_conn:
                continue

            # بررسی وجود config/underlay failures روی همین هاست
            config_failures: List[CheckResult] = []
            for sec_title in ("OVS Configuration", "Underlay Configuration"):
                config_failures.extend(
                    c for c in _get_section_checks(report, sec_title)
                    if c.status == "FAIL"
                )

            if config_failures:
                # یک Finding ترکیبی
                conn_evidence = "\n".join(
                    f"- Connectivity FAIL: {c.name} — {c.details}" for c in failed_conn
                )
                cfg_evidence = "\n".join(
                    f"- Config FAIL: {c.name} — {c.details}" for c in config_failures[:3]
                )
                self._findings.append(Finding(
                    severity="HIGH",
                    title="Connectivity failures likely caused by underlay/OVS misconfiguration",
                    evidence=conn_evidence + "\n" + cfg_evidence,
                    root_cause=(
                        "Network connectivity failures are correlated with OVS/underlay "
                        "configuration errors on the same host. Resolving the configuration "
                        "issues should restore connectivity."
                    ),
                    operational_impact=(
                        f"{len(failed_conn)} connectivity target(s) are currently "
                        f"unreachable. Affected traffic paths are unavailable."
                    ),
                    issue_type="connectivity_failure",
                    affected_hosts=[report.host_name],
                ))
            else:
                # per-target Finding
                for check in failed_conn:
                    severity, impact = self._get_connectivity_impact(check.name)
                    self._findings.append(Finding(
                        severity=severity,
                        title=f"Connectivity failure: {check.name} unreachable",
                        evidence=f"- Ping/TCP check '{check.name}': FAIL\n- Details: {check.details}",
                        root_cause=(
                            f"The target '{check.name}' is not reachable. "
                            f"No related configuration failures were detected on this host, "
                            f"suggesting the issue may be on the remote side or in transit."
                        ),
                        operational_impact=impact,
                        issue_type="connectivity_failure",
                        affected_hosts=[report.host_name],
                    ))

    def _get_connectivity_impact(self, check_name: str) -> tuple:
        """استخراج severity و impact بر اساس نام target"""
        name_lower = check_name.lower()
        for key, (sev, impact) in self.CONNECTIVITY_IMPACT_MAP.items():
            if key in name_lower:
                return sev, impact
        return "MEDIUM", f"Connectivity to '{check_name}' is unavailable."

    # ── Rule 4: Service Failure ──────────────────────────────

    def _rule_service_failure(self) -> None:
        """
        اگر یک سرویس systemd fail یا warn شده باشد، با operational impact مشخص Finding تولید می‌کند.
        FAIL → Finding با severity از SERVICE_IMPACT_MAP
        WARN → Finding با severity "MEDIUM" (نه critical)
        """
        for report in self._reports:
            svc_checks = _get_section_checks(report, "Services")
            for check in svc_checks:
                if check.status not in ("FAIL", "WARN"):
                    continue

                if check.status == "WARN":
                    # سرویس non-critical — MEDIUM finding
                    severity = "MEDIUM"
                    impact = (
                        f"Service '{check.name}' is not running. "
                        f"In a virtualized/test environment this may be expected. "
                        f"Functionality provided by this service may be unavailable."
                    )
                else:
                    severity, impact = self.SERVICE_IMPACT_MAP.get(
                        check.name,
                        ("MEDIUM", f"Service '{check.name}' is unavailable.")
                    )

                self._findings.append(Finding(
                    severity=severity,
                    title=f"Service '{check.name}' is not in expected state",
                    evidence=(
                        f"- systemctl reports: {check.details}\n"
                        f"- Host: {report.host_name}"
                    ),
                    root_cause=(
                        f"The '{check.name}' daemon is not running. "
                        f"Check 'journalctl -u {check.name} -n 50' for crash details."
                    ),
                    operational_impact=impact,
                    issue_type="service_failure",
                    affected_hosts=[report.host_name],
                ))

    # ── Rule 5: Firewall Policy Violation ───────────────────

    def _rule_firewall_policy_violation(self) -> None:
        """
        اگر forward chain policy برابر drop نباشد یا ruleset خالی باشد اما access_list تعریف شده،
        Finding تولید می‌کند.
        """
        for report in self._reports:
            fw_checks = _get_section_checks(report, "Firewall (nftables)")

            # بررسی forward policy (Edge)
            fwd_check = _find_check(fw_checks, "forward policy")
            if fwd_check and fwd_check.status == "FAIL":
                self._findings.append(Finding(
                    severity="CRITICAL",
                    title="nftables forward chain default policy is not 'drop'",
                    evidence=(
                        f"- forward policy check: FAIL\n"
                        f"- Details: {fwd_check.details}"
                    ),
                    root_cause=(
                        "The nftables forward chain is missing a default-deny policy. "
                        "This may indicate 'tta init' did not complete the firewall phase "
                        "successfully."
                    ),
                    operational_impact=(
                        "Unauthorized traffic forwarding between network segments is "
                        "possible. The node's firewall is not enforcing access control. "
                        "This is a security vulnerability."
                    ),
                    issue_type="policy_violation",
                    affected_hosts=[report.host_name],
                ))

            # بررسی ruleset خالی با access_list تعریف‌شده (Inner)
            empty_check = _find_check(fw_checks, "nft ruleset empty")
            if empty_check and empty_check.status == "PASS":
                cfg = self._node_configs.get(report.host_name)
                if cfg and cfg.overlay and cfg.overlay.access_list:
                    al = cfg.overlay.access_list
                    self._findings.append(Finding(
                        severity="HIGH",
                        title="Firewall access_list defined in config but no nftables rules are loaded",
                        evidence=(
                            f"- nft list ruleset: empty (no rules loaded)\n"
                            f"- config.json access_list: {al}"
                        ),
                        root_cause=(
                            "The firewall package is installed but no active nftables rules "
                            "are loaded. The 'tta init' firewall phase may not have run or "
                            "completed with errors."
                        ),
                        operational_impact=(
                            "Access control policies defined in configuration are not "
                            "currently enforced. All traffic is permitted by default. "
                            "Hosts in the access_list are not restricted."
                        ),
                        issue_type="policy_violation",
                        affected_hosts=[report.host_name],
                    ))

    # ── Rule 6: Inner Agent / Controller Unreachable ─────────

    def _rule_inner_agent_unreachable(self) -> None:
        """
        اگر ارتباط بین Edge و Inner برقرار نباشد، Finding مناسب تولید می‌کند.
        این rule به‌خصوص برای حالتی است که کنترلر به Inner دسترسی ندارد.
        """
        for report in self._reports:
            conn_checks = _get_section_checks(report, "Connectivity")
            for check in conn_checks:
                name_lower = check.name.lower()
                if check.status != "FAIL":
                    continue
                if "inner" not in name_lower and "edge" not in name_lower:
                    continue
                # بررسی اینکه این finding قبلاً توسط Rule 3 اضافه نشده باشد
                already_covered = any(
                    check.name in f.evidence
                    for f in self._findings
                    if f.issue_type == "connectivity_failure"
                )
                if already_covered:
                    continue
                target = "Inner Node" if "inner" in name_lower else "Edge Node"
                self._findings.append(Finding(
                    severity="CRITICAL",
                    title=f"Communication between Controller and {target} is unavailable",
                    evidence=(
                        f"- Connectivity check '{check.name}': FAIL\n"
                        f"- Details: {check.details}"
                    ),
                    root_cause=(
                        f"The {target} is not reachable. This may be caused by a routing "
                        f"failure, OVS misconfiguration, or the {target} being offline."
                    ),
                    operational_impact=(
                        f"Operations requiring the {target} Agent cannot be executed and "
                        f"requests will timeout. Any validation depending on {target}-side "
                        f"execution should be considered incomplete."
                    ),
                    issue_type="connectivity_failure",
                    affected_hosts=[report.host_name],
                ))
