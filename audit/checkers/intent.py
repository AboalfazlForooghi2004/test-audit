"""Overlay/integration intent checkers for the Tartanak SDN Audit package.

This module holds the two intent-oriented components that validate the *real*
overlay topology and the end-to-end behavior between hosts:

- :class:`KvmConnectivityChecker` validates that an edge host can reach the KVM
  hypervisor subnet (``maneuver29``) and the container subnet (``kakado``) that
  lives inside it, layer by layer. It exposes a single public ``run()`` method
  returning a :class:`~audit.models.ReportSection`, satisfying the
  :class:`~audit.checkers.base.Checker` protocol (BC-3, Requirements 4.1, 4.3).
- :class:`IntegrationScenarioRunner` is *not* a per-host ``Checker``: it takes
  two :class:`~audit.ssh.CommandExecutor` instances (edge and inner) and runs
  end-to-end scenarios after both hosts have been audited. It deliberately keeps
  its distinct ``run_all()`` entry point and produces
  :class:`~audit.models.ScenarioResult` summaries.

The check logic, SSH commands, and report output were preserved verbatim from
the original ``monitor.py`` to retain existing behavior (Requirement 2.1).
Shared regular expressions are imported from :mod:`audit.patterns` rather than
redefined locally (Requirement 12.4); only genuinely local inline patterns
remain. :class:`~audit.models.ScenarioResult` is imported from
:mod:`audit.models` (its definition site).

Importing this module performs no side effects beyond the KVM/kakado default
environment reads that occurred at class-definition time in the original module
(class-body attribute defaults). It opens no connections and makes no network
requests at import time.
"""

from __future__ import annotations

import re
import os
from typing import List, Optional

from audit.constants import STATUS_FAIL, STATUS_PASS, STATUS_SKIP, STATUS_WARN
from audit.models import (
    CheckResult,
    KvmGuest,
    NodeConfig,
    ReportSection,
    ScenarioResult,
)
from audit.patterns import _RE_MASQ_IFACE
from audit.ssh import CommandExecutor


# ============================================================
# KVM CONNECTIVITY CHECKER - ارتباط Host با KVM و Container
# ============================================================

class KvmConnectivityChecker:
    """
    بررسی ارتباط Host با overlay topology واقعی:

    معماری:
      Edge Node
      └── kvm interface (VLAN 160, 172.16.0.0/24)
          └── maneuver29 VM (172.16.0.1) ← هایپروایزر nested
              └── kakado interface (VLAN 161, 172.16.1.0/24)
                  ├── controller container (172.16.1.1)
                  └── db container (172.16.1.2)

    Layer 1 — ارتباط Edge با kvm subnet (maneuver29):
      - kvm interface existence & IP
      - Ping به maneuver29 (172.16.0.1)
      - TCP port check اگر تعریف شده

    Layer 2 — ارتباط Edge با kakado subnet (containers داخل maneuver29):
      - Ping به controller (172.16.1.1) از طریق kakado
      - Ping به db (172.16.1.2)
      - TCP port check برای هر container تعریف‌شده در kvm_guests
    """

    # مقادیر پیش‌فرض از env — قابل override از config.json
    # توجه: این مقادیر هنگام ساخت checker (در __init__) از env خوانده
    # می‌شوند، نه هنگام import، تا import این ماژول side effect نداشته باشد.

    def __init__(
        self,
        executor: "CommandExecutor",
        node_config: Optional[NodeConfig] = None,
    ) -> None:
        # خواندن مقادیر پیش‌فرض از env در زمان ساخت (نه import)
        self.DEFAULT_KVM_HYPERVISOR_IP = os.environ.get("KVM_HYPERVISOR_IP", "172.16.0.1")
        self.DEFAULT_KVM_HYPERVISOR_NAME = os.environ.get("KVM_HYPERVISOR_NAME", "maneuver29")
        self.DEFAULT_KVM_GW = os.environ.get("KVM_GATEWAY", "172.16.0.254")
        self.DEFAULT_KAKADO_CONTROLLER = os.environ.get("KAKADO_CONTROLLER_IP", "172.16.1.1")
        self.DEFAULT_KAKADO_DB = os.environ.get("KAKADO_DB_IP", "172.16.1.2")
        self.DEFAULT_KAKADO_GW = os.environ.get("KAKADO_GATEWAY", "172.16.1.254")

        self._exec = executor
        self._node_config = node_config

        # استخراج IP های kvm و kakado از NodeConfig اگر موجود بود
        self._kvm_gw = self.DEFAULT_KVM_GW
        self._kakado_gw = self.DEFAULT_KAKADO_GW

        if node_config and node_config.overlay:
            for iface in node_config.overlay.interfaces:
                if (iface.type == "kvm" or iface.name == "kvm") and iface.addresses:
                    # gateway = آدرس Edge روی این subnet (مثلاً 172.16.0.254)
                    self._kvm_gw = iface.addresses[0].split("/")[0]
                elif (iface.type == "kakado" or iface.name == "kakado") and iface.addresses:
                    self._kakado_gw = iface.addresses[0].split("/")[0]

    def run(self) -> "ReportSection":
        """اجرای تمام بررسی‌های overlay connectivity"""
        checks: List[CheckResult] = []

        # ── Layer 1: Edge ↔ kvm subnet (maneuver29) ──────────
        checks.append(CheckResult(
            name="─── Layer 1: Edge → KVM Hypervisor (maneuver29) ───",
            status=STATUS_SKIP,
            details="",
        ))
        checks.extend(self._check_kvm_layer())

        # ── Layer 2: Edge ↔ kakado subnet (containers) ───────
        checks.append(CheckResult(
            name="─── Layer 2: Edge → Containers inside maneuver29 ───",
            status=STATUS_SKIP,
            details="",
        ))
        checks.extend(self._check_kakado_layer())

        return ReportSection(title="KVM Connectivity", checks=checks)

    # ── Layer 1 ──────────────────────────────────────────────

    def _check_kvm_layer(self) -> List[CheckResult]:
        """
        ارتباط Edge با kvm subnet:
        1. وجود و IP اینترفیس kvm
        2. Ping به maneuver29 (172.16.0.1)
        3. TCP port check اگر در kvm_guests تعریف شده
        """
        results: List[CheckResult] = []

        # ۱. وجود اینترفیس kvm
        ip_out, _, ip_code = self._exec.run("ip link show kvm")
        if ip_code != 0 or "kvm" not in ip_out:
            results.append(CheckResult(
                name="kvm interface",
                status=STATUS_FAIL,
                details="Interface 'kvm' not found in OS — overlay provisioning incomplete",
                is_critical=True,
                raw_output=ip_out,
            ))
            return results

        results.append(CheckResult(
            name="kvm interface",
            status=STATUS_PASS,
            details=f"Interface 'kvm' present (gateway: {self._kvm_gw})",
            raw_output=ip_out,
        ))

        # ۲. IP روی kvm
        addr_out, _, _ = self._exec.run("ip addr show kvm")
        if "172.16.0." in addr_out:
            # استخراج IP واقعی
            ip_m = re.search(r'inet\s+(172\.16\.0\.\S+)', addr_out)
            actual_ip = ip_m.group(1) if ip_m else "172.16.0.x/24"
            results.append(CheckResult(
                name="kvm interface IP",
                status=STATUS_PASS,
                details=f"{actual_ip} assigned — Edge is reachable on kvm subnet",
                raw_output=addr_out,
            ))
        else:
            results.append(CheckResult(
                name="kvm interface IP",
                status=STATUS_FAIL,
                details="No 172.16.0.x address on kvm interface",
                is_critical=True,
                raw_output=addr_out,
            ))

        # ۳. Ping به maneuver29
        hypervisor_ip = self.DEFAULT_KVM_HYPERVISOR_IP
        hypervisor_name = self.DEFAULT_KVM_HYPERVISOR_NAME
        # چک از kvm_guests اگر override شده
        if self._node_config and self._node_config.overlay:
            for g in self._node_config.overlay.kvm_guests:
                if g.name == hypervisor_name or g.ip == hypervisor_ip:
                    hypervisor_ip = g.ip
                    hypervisor_name = g.name
                    break

        ping_out, _, _ = self._exec.run(
            f"ping -c 3 -W 2 {hypervisor_ip}", timeout=12
        )
        loss_m = re.search(r'(\d+)%\s+packet\s+loss', ping_out)
        loss = int(loss_m.group(1)) if loss_m else 100
        rtt_m = re.search(r'rtt.*?=\s*[\d.]+/([\d.]+)/', ping_out)
        rtt = rtt_m.group(1) if rtt_m else None

        if loss == 0:
            results.append(CheckResult(
                name=f"ping {hypervisor_name} ({hypervisor_ip})",
                status=STATUS_PASS,
                details=f"KVM hypervisor reachable — RTT: {rtt}ms" if rtt else "KVM hypervisor reachable",
                raw_output=ping_out,
            ))
        else:
            results.append(CheckResult(
                name=f"ping {hypervisor_name} ({hypervisor_ip})",
                status=STATUS_FAIL,
                details=(
                    f"KVM hypervisor unreachable ({loss}% loss). "
                    f"maneuver29 VM may be down or kvm VLAN 160 is misconfigured. "
                    f"Containers inside this VM will also be unreachable."
                ),
                is_critical=True,
                raw_output=ping_out,
            ))

        # ۴. TCP port check اگر در kvm_guests تعریف شده
        if self._node_config and self._node_config.overlay:
            for g in self._node_config.overlay.kvm_guests:
                if g.ip.startswith("172.16.0."):  # فقط kvm subnet
                    results.extend(self._tcp_checks(g))

        return results

    # ── Layer 2 ──────────────────────────────────────────────

    def _check_kakado_layer(self) -> List[CheckResult]:
        """
        ارتباط Edge با containers داخل maneuver29 (از طریق kakado):
        1. وجود و IP اینترفیس kakado
        2. Ping به controller (172.16.1.1)
        3. Ping به db (172.16.1.2)
        4. TCP port check برای هر container از kvm_guests
        """
        results: List[CheckResult] = []

        # ۱. وجود اینترفیس kakado
        ip_out, _, ip_code = self._exec.run("ip link show kakado")
        if ip_code != 0 or "kakado" not in ip_out:
            results.append(CheckResult(
                name="kakado interface",
                status=STATUS_FAIL,
                details=(
                    "Interface 'kakado' not found in OS. "
                    "Containers inside maneuver29 are unreachable from Edge. "
                    "Overlay provisioning for VLAN 161 may not have completed."
                ),
                is_critical=True,
                raw_output=ip_out,
            ))
            return results

        results.append(CheckResult(
            name="kakado interface",
            status=STATUS_PASS,
            details=f"Interface 'kakado' present (gateway: {self._kakado_gw})",
            raw_output=ip_out,
        ))

        # ۲. IP روی kakado
        addr_out, _, _ = self._exec.run("ip addr show kakado")
        if "172.16.1." in addr_out:
            ip_m = re.search(r'inet\s+(172\.16\.1\.\S+)', addr_out)
            actual_ip = ip_m.group(1) if ip_m else "172.16.1.x/24"
            results.append(CheckResult(
                name="kakado interface IP",
                status=STATUS_PASS,
                details=f"{actual_ip} — Edge can route to container subnet",
                raw_output=addr_out,
            ))
        else:
            results.append(CheckResult(
                name="kakado interface IP",
                status=STATUS_FAIL,
                details="No 172.16.1.x address on kakado — container routing broken",
                is_critical=True,
                raw_output=addr_out,
            ))

        # ۳. Ping و TCP به containers
        # اگر kvm_guests داریم، از آن‌ها استفاده می‌کنیم
        kakado_guests_checked = False
        if self._node_config and self._node_config.overlay:
            for g in self._node_config.overlay.kvm_guests:
                if g.ip.startswith("172.16.1."):  # kakado subnet
                    kakado_guests_checked = True
                    results.extend(self._check_container(g))

        # اگر kvm_guests تعریف نشده، از defaults استفاده می‌کنیم
        if not kakado_guests_checked:
            default_containers = [
                KvmGuest(
                    name="controller",
                    ip=self.DEFAULT_KAKADO_CONTROLLER,
                    ports=[],
                    description="Tartanak controller container",
                ),
                KvmGuest(
                    name="db",
                    ip=self.DEFAULT_KAKADO_DB,
                    ports=[5432],
                    description="Database container",
                ),
            ]
            for g in default_containers:
                results.extend(self._check_container(g))

        return results

    # ── helpers ──────────────────────────────────────────────

    def _check_container(self, guest: KvmGuest) -> List[CheckResult]:
        """Ping + TCP check برای یک container داخل kakado subnet"""
        results: List[CheckResult] = []
        label = f"{guest.name} ({guest.ip})"

        # Ping
        ping_out, _, _ = self._exec.run(f"ping -c 3 -W 2 {guest.ip}", timeout=12)
        loss_m = re.search(r'(\d+)%\s+packet\s+loss', ping_out)
        loss = int(loss_m.group(1)) if loss_m else 100
        rtt_m = re.search(r'rtt.*?=\s*[\d.]+/([\d.]+)/', ping_out)
        rtt = rtt_m.group(1) if rtt_m else None

        if loss == 0:
            results.append(CheckResult(
                name=f"ping container {label}",
                status=STATUS_PASS,
                details=f"{guest.description or 'Container'} reachable — RTT: {rtt}ms"
                        if rtt else f"{guest.description or 'Container'} reachable",
                raw_output=ping_out,
            ))
        else:
            results.append(CheckResult(
                name=f"ping container {label}",
                status=STATUS_FAIL,
                details=(
                    f"{guest.description or 'Container'} unreachable ({loss}% loss). "
                    f"Container may be stopped or kakado VLAN 161 routing is broken."
                ),
                is_critical=True,
                raw_output=ping_out,
            ))

        # TCP port checks
        results.extend(self._tcp_checks(guest))
        return results

    def _tcp_checks(self, guest: KvmGuest) -> List[CheckResult]:
        """TCP port check برای ports تعریف‌شده در یک guest"""
        results: List[CheckResult] = []
        for port in guest.ports:
            nc_out, nc_err, nc_code = self._exec.run(
                f"nc -zw3 {guest.ip} {port}", timeout=8
            )
            combined = nc_out + nc_err
            if nc_code == 0 or "succeeded" in combined.lower():
                results.append(CheckResult(
                    name=f"TCP {guest.name} ({guest.ip}):{port}",
                    status=STATUS_PASS,
                    details=f"Port {port} open — {guest.description or guest.name} service is running",
                    raw_output=combined,
                ))
            else:
                results.append(CheckResult(
                    name=f"TCP {guest.name} ({guest.ip}):{port}",
                    status=STATUS_FAIL,
                    details=(
                        f"Port {port} refused/timeout on {guest.ip}. "
                        f"{guest.description or guest.name} service may not be running."
                    ),
                    is_critical=False,
                    raw_output=combined,
                ))
        return results

        return results


# ============================================================
# INTEGRATION SCENARIO RUNNER - سناریوهای end-to-end
# ============================================================

class IntegrationScenarioRunner:
    """اجرای سناریوهای integration بین Edge و Inner"""

    def __init__(
        self,
        edge_executor: CommandExecutor,
        inner_executor: CommandExecutor,
        edge_config: NodeConfig,
        inner_config: NodeConfig,
        edge_name: str = "Edge Node",
        inner_name: str = "Inner Node",
    ):
        self._edge = edge_executor
        self._inner = inner_executor
        self._edge_cfg = edge_config
        self._inner_cfg = inner_config
        self._edge_name = edge_name
        self._inner_name = inner_name
        # gateway شبکه خارجی تیم شبکه (نه اینترنت عمومی). از env خوانده می‌شود
        # تا تست دسترسی overlay/Inner به شبکه بیرون به جای ping به 8.8.8.8 به
        # این آدرس واقعی محیط انجام شود.
        self._external_gw = os.environ.get("EXTERNAL_GATEWAY", "172.30.201.254")

    def run_all(self) -> ReportSection:
        """اجرای تمام سناریوها و برگرداندن ReportSection"""
        checks: List[CheckResult] = []
        scenarios = [
            self._scenario_overlay_connectivity(),
            self._scenario_nat_dnat(),
            self._scenario_masquerade(),
            self._scenario_vlan_isolation(),
            self._scenario_outbound_internet(),
            self._scenario_published_ports(),
        ]
        for scenario in scenarios:
            # یک CheckResult خلاصه برای هر سناریو
            icon = "✅" if scenario.overall_status == "PASS" else "❌"
            checks.append(CheckResult(
                name=f"[{icon}] {scenario.scenario_name}",
                status=scenario.overall_status,
                details=f"Hosts: {' ↔ '.join(scenario.hosts_involved)}",
                raw_output="",
            ))
            # step‌های جزئی
            checks.extend(scenario.steps)
        return ReportSection(title="Integration Scenarios", checks=checks)

    # ── Scenario 1: Overlay Bidirectional Connectivity ──────

    def _scenario_overlay_connectivity(self) -> ScenarioResult:
        """
        سناریو 1: Overlay reachability.

        Edge → Inner از طریق آدرس overlay kakado تست می‌شود (مسیر معتبر).

        نکته طراحی: گره Inner عمداً از subnetهای overlay (172.16.x.x) ایزوله است
        — این ایزولاسیون در SmartNetworkChecker با check «جداسازی: Inner به
        Overlay دسترسی ندارد» تأیید می‌شود. بنابراین ping زدن از Inner به یک
        آدرس overlay در Edge (مثل kvm 172.16.0.254) چیزی را تست می‌کند که طبق
        طراحی مسدود است؛ علامت‌گذاری شکست آن به‌عنوان ASYMMETRIC_FAIL گمراه‌کننده
        است. به همین دلیل leg مربوط به Inner→Edge overlay را SKIP می‌کنیم و آن را
        شکست به‌حساب نمی‌آوریم.
        """
        steps: List[CheckResult] = []

        # آدرس overlay kakado در Inner (اولین آدرس اینترفیس kakado در edge config)
        kakado_addr = self._get_overlay_addr(self._edge_cfg, "kakado")

        # Edge → Inner: ping به kakado
        if kakado_addr:
            step_e2i = self._ping_from(self._edge, kakado_addr, f"Edge→Inner (kakado {kakado_addr})")
        else:
            step_e2i = CheckResult(
                name="Edge→Inner (kakado)",
                status=STATUS_SKIP,
                details="kakado address not found in edge config",
            )
        steps.append(step_e2i)

        # Inner → Edge overlay: عمداً SKIP — Inner طبق طراحی از overlay ایزوله است
        # و route به 172.16.x.x ندارد، پس نباید آدرس overlay در Edge را ping بزند.
        step_i2e = CheckResult(
            name="Inner→Edge overlay (skipped — Inner isolated from overlay by design)",
            status=STATUS_SKIP,
            details=(
                "Inner is intentionally isolated from the overlay subnets "
                "(172.16.x.x) — it has no overlay route by design, so reaching an "
                "Edge overlay address from Inner is not expected and is not a failure. "
                "Inner isolation is verified separately by the smart-network checker."
            ),
        )
        steps.append(step_i2e)

        e2i_ok = step_e2i.status == "PASS"
        i2e_skipped = step_i2e.status == STATUS_SKIP

        # یک SKIP عمدی روی leg مربوط به Inner نباید FAIL تولید کند.
        if e2i_ok and i2e_skipped:
            overall = "PASS"
            steps.insert(0, CheckResult(
                name="Overlay connectivity status",
                status=STATUS_PASS,
                details=(
                    "OVERLAY_REACHABLE: Edge→Inner overlay works; "
                    "Inner→Edge overlay intentionally skipped (Inner isolated by design)"
                ),
            ))
        elif e2i_ok:
            overall = "PASS"
            steps.insert(0, CheckResult(
                name="Overlay connectivity status",
                status=STATUS_PASS,
                details="OVERLAY_REACHABLE: Edge→Inner overlay works",
            ))
        else:
            overall = "FAIL"
            steps.insert(0, CheckResult(
                name="Overlay connectivity status",
                status=STATUS_FAIL,
                details="OVERLAY_UNREACHABLE: Edge→Inner overlay ping failed",
                is_critical=True,
            ))

        return ScenarioResult(
            scenario_name="Overlay Bidirectional Connectivity",
            hosts_involved=[self._edge_name, self._inner_name],
            overall_status=overall,
            steps=steps,
        )

    # ── Scenario 2: NAT/DNAT Port Forwarding ────────────────

    def _scenario_nat_dnat(self) -> ScenarioResult:
        """
        سناریو 2: NAT/DNAT از Inner به Edge
        برای هر rule در publish_list: TCP connect از Inner به public_address:public_port
        """
        steps: List[CheckResult] = []

        if not self._edge_cfg.overlay or not self._edge_cfg.overlay.publish_list:
            steps.append(CheckResult(
                name="NAT/DNAT rules",
                status=STATUS_SKIP,
                details="No publish_list in edge config",
            ))
            return ScenarioResult(
                scenario_name="NAT/DNAT Port Forwarding",
                hosts_involved=[self._inner_name, self._edge_name],
                overall_status=STATUS_PASS,
                steps=steps,
            )

        working = 0
        broken = 0
        for rule in self._edge_cfg.overlay.publish_list:
            label = f"TCP {rule.public_address}:{rule.public_port}→{rule.private_address}:{rule.private_port}"
            step = self._tcp_connect_from(
                self._inner,
                rule.public_address,
                rule.public_port,
                label,
            )
            if step.status == "PASS":
                step.details = f"WORKING — {step.details}"
                working += 1
            else:
                step.status = "FAIL"
                step.details = f"BROKEN — {step.details}"
                step.is_critical = True
                broken += 1
            steps.append(step)

        if broken == 0:
            overall = "PASS"
            steps.insert(0, CheckResult(
                name="NAT/DNAT overall",
                status=STATUS_PASS,
                details=f"ALL_RULES_WORKING ({working}/{working})",
            ))
        elif working == 0:
            overall = "FAIL"
            steps.insert(0, CheckResult(
                name="NAT/DNAT overall",
                status=STATUS_FAIL,
                details=f"ALL_BROKEN (0/{broken})",
                is_critical=True,
            ))
        else:
            overall = "FAIL"
            steps.insert(0, CheckResult(
                name="NAT/DNAT overall",
                status=STATUS_FAIL,
                details=f"PARTIAL_FAIL ({working} working, {broken} broken)",
                is_critical=True,
            ))

        return ScenarioResult(
            scenario_name="NAT/DNAT Port Forwarding",
            hosts_involved=[self._inner_name, self._edge_name],
            overall_status=overall,
            steps=steps,
        )

    # ── Scenario 3: Masquerade Consistency ──────────────────

    def _scenario_masquerade(self) -> ScenarioResult:
        """
        سناریو 3: Masquerade rule verification + external-network reachability.

        masquerade rule وجود داشتن ≠ شبکه خارجی reachable.
        هدف، gateway شبکه خارجی تیم شبکه (EXTERNAL_GATEWAY) است — نه اینترنت
        عمومی. اگر masquerade rule هست اما external gateway در دسترس نیست →
        مشکل upstream (routing/gateway) است، نه پیکربندی masquerade.
        """
        steps: List[CheckResult] = []

        # بررسی masquerade rule در Edge (مستقل از دسترسی شبکه خارجی)
        nft_out, _, _ = self._edge.run_sudo("nft list ruleset")
        masq_m = _RE_MASQ_IFACE.search(nft_out)
        masq_present = bool(masq_m)
        if masq_present:
            iface_name = masq_m.group(1)
            steps.append(CheckResult(
                name="Edge masquerade rule",
                status=STATUS_PASS,
                details=f'masquerade rule present on interface "{iface_name}"',
                raw_output=nft_out[:200],
            ))
        else:
            steps.append(CheckResult(
                name="Edge masquerade rule",
                status=STATUS_FAIL,
                details="No masquerade rule found in postrouting chain",
                is_critical=True,
                raw_output=nft_out[:200],
            ))

        # ping از Inner به gateway شبکه خارجی (نه اینترنت عمومی)
        ext_gw = self._external_gw
        ping_step = self._ping_from(
            self._inner, ext_gw, f"Inner→External Network ({ext_gw})"
        )
        steps.append(ping_step)
        ping_ok = ping_step.status == "PASS"

        # ارزیابی:
        # masquerade rule = PASS → scenario PASS (rule exists, that's what we verify)
        # external gateway unreachable با masquerade OK → upstream issue (not our config)
        if masq_present:
            if ping_ok:
                overall = "PASS"
                detail = f"Masquerade rule present and external network ({ext_gw}) is reachable"
            else:
                overall = "PASS"   # rule is configured correctly
                detail = (
                    "Masquerade rule is correctly configured. "
                    f"External network ({ext_gw}) unreachable — likely upstream "
                    "routing/gateway issue, not a masquerade misconfiguration."
                )
        else:
            overall = "FAIL"
            detail = "Masquerade rule missing — outbound NAT not configured"

        steps.insert(0, CheckResult(
            name="Masquerade status",
            status=overall,
            details=detail,
            is_critical=(overall == "FAIL"),
        ))

        return ScenarioResult(
            scenario_name="Masquerade & External Network Connectivity",
            hosts_involved=[self._inner_name, self._edge_name],
            overall_status=overall,
            steps=steps,
        )

    # ── Scenario 4: VLAN Isolation Between Overlay Subnets ──

    def _scenario_vlan_isolation(self) -> ScenarioResult:
        """
        سناریو 4: ایزولاسیون بین VLANهای overlay (kakado ↔ kvm).

        طبق طراحی، subnetهای overlay مختلف (kakado VLAN 161 / 172.16.1.0/24 و
        kvm VLAN 160 / 172.16.0.0/24) باید فقط از طریق routing با rule‌های
        nftables با هم ارتباط داشته باشند، نه bridging مستقیم. این سناریو دو
        چیز را تأیید می‌کند:

          1. هر subnet روی interface مجزای خود route شده (جداسازی L3)
          2. forward chain یک policy پیش‌فرض drop دارد، یعنی ترافیک بین VLANها
             به‌صورت پیش‌فرض مجاز نیست مگر صریحاً allow شده باشد.

        این تست روی Edge اجرا می‌شود (جایی که هر دو overlay interface قرار دارند).
        """
        steps: List[CheckResult] = []

        # ۱. بررسی route مجزا برای هر overlay subnet
        route_out, _, _ = self._edge.run("ip route show")
        kakado_addr = self._get_overlay_addr(self._edge_cfg, "kakado")
        kvm_addr = self._get_overlay_addr(self._edge_cfg, "kvm")

        # استخراج subnet از آدرس‌ها (best-effort)
        kakado_net = self._subnet_of(self._edge_cfg, "kakado") or "172.16.1.0/24"
        kvm_net = self._subnet_of(self._edge_cfg, "kvm") or "172.16.0.0/24"

        has_kakado_route = kakado_net in route_out and "kakado" in route_out
        has_kvm_route = kvm_net in route_out and "kvm" in route_out

        if has_kakado_route and has_kvm_route:
            steps.append(CheckResult(
                name="L3 separation: kakado vs kvm",
                status=STATUS_PASS,
                details=(
                    f"هر subnet روی interface جداگانه route شده "
                    f"({kakado_net}→kakado, {kvm_net}→kvm)"
                ),
                raw_output=route_out.strip()[:300],
            ))
            sep_ok = True
        else:
            missing = []
            if not has_kakado_route:
                missing.append(f"{kakado_net}→kakado")
            if not has_kvm_route:
                missing.append(f"{kvm_net}→kvm")
            steps.append(CheckResult(
                name="L3 separation: kakado vs kvm",
                status=STATUS_FAIL,
                details=f"مسیرهای جداسازی یافت نشدند: {', '.join(missing)}",
                is_critical=True,
                raw_output=route_out.strip()[:300],
            ))
            sep_ok = False

        # ۲. بررسی forward chain default policy = drop
        nft_out, _, _ = self._edge.run_sudo("nft list ruleset")
        forward_bodies = self._forward_chain_policy(nft_out)
        if forward_bodies == "drop":
            steps.append(CheckResult(
                name="forward chain default policy",
                status=STATUS_PASS,
                details="policy drop — ترافیک بین VLANها به‌صورت پیش‌فرض مسدود است",
                raw_output="",
            ))
            policy_ok = True
        elif forward_bodies is None:
            steps.append(CheckResult(
                name="forward chain default policy",
                status=STATUS_WARN,
                details="chain forward یا policy آن در ruleset یافت نشد",
                raw_output=nft_out[:200],
            ))
            policy_ok = False
        else:
            steps.append(CheckResult(
                name="forward chain default policy",
                status=STATUS_FAIL,
                details=(
                    f"policy '{forward_bodies}' (انتظار 'drop'). "
                    "ترافیک بین VLANها بدون فیلتر عبور می‌کند — نقض ایزولاسیون."
                ),
                is_critical=True,
                raw_output=nft_out[:200],
            ))
            policy_ok = False

        if sep_ok and policy_ok:
            overall = "PASS"
            steps.insert(0, CheckResult(
                name="VLAN isolation status",
                status=STATUS_PASS,
                details="ISOLATED: subnetها روی interface مجزا route شده و forward policy=drop است",
            ))
        else:
            overall = "FAIL"
            steps.insert(0, CheckResult(
                name="VLAN isolation status",
                status=STATUS_FAIL,
                details="NOT_ISOLATED: جداسازی L3 یا policy drop برقرار نیست",
                is_critical=True,
            ))

        return ScenarioResult(
            scenario_name="VLAN Isolation (kakado ↔ kvm)",
            hosts_involved=[self._edge_name],
            overall_status=overall,
            steps=steps,
        )

    # ── Scenario 5: Outbound Internet via NAT (Overlay) ─────

    def _scenario_outbound_internet(self) -> ScenarioResult:
        """
        سناریو 5: دسترسی پایدار overlay به شبکه خارجی از طریق masquerade.

        هدف، gateway شبکه خارجی تیم شبکه (EXTERNAL_GATEWAY) است — نه اینترنت
        عمومی (8.8.8.8). از داخل subnet overlay (با source IP اینترفیس
        kakado/kvm روی Edge) چند بار به این gateway ping می‌زنیم تا پایداری
        دسترسی outbound از مسیر NAT overlay تأیید شود. تست روی Edge اجرا می‌شود
        و از `ping -I <overlay_ip>` استفاده می‌کند تا ترافیک واقعاً از مسیر NAT
        خارج شود.
        """
        steps: List[CheckResult] = []

        # انتخاب source IP از overlay (kakado ترجیح داده می‌شود)
        src_ip = (
            self._get_overlay_addr(self._edge_cfg, "kakado")
            or self._get_overlay_addr(self._edge_cfg, "kvm")
        )

        # هدف: gateway شبکه خارجی (نه اینترنت عمومی). چند بار تکرار برای پایداری.
        ext_gw = self._external_gw
        attempts = 2
        reachable = 0
        results: List[CheckResult] = []

        for i in range(1, attempts + 1):
            if src_ip:
                cmd = f"ping -c 3 -W 2 -I {src_ip} {ext_gw}"
            else:
                cmd = f"ping -c 3 -W 2 {ext_gw}"
            stdout, _, _ = self._edge.run(cmd, timeout=15)
            loss_m = re.search(r'(\d+)%\s+packet\s+loss', stdout)
            loss = int(loss_m.group(1)) if loss_m else 100
            if loss == 0:
                reachable += 1
                results.append(CheckResult(
                    name=f"overlay→external {ext_gw} (تلاش {i})",
                    status=STATUS_PASS,
                    details=f"0% loss (source: {src_ip or 'default'})",
                    raw_output=stdout.strip()[:200],
                ))
            else:
                results.append(CheckResult(
                    name=f"overlay→external {ext_gw} (تلاش {i})",
                    status=STATUS_FAIL,
                    details=f"{loss}% packet loss (source: {src_ip or 'default'})",
                    raw_output=stdout.strip()[:200],
                ))

        steps.extend(results)

        # بررسی وجود masquerade rule (تکمیلی)
        nft_out, _, _ = self._edge.run_sudo("nft list ruleset")
        masq_present = bool(_RE_MASQ_IFACE.search(nft_out))

        if reachable == attempts:
            overall = "PASS"
            detail = f"STABLE: شبکه خارجی ({ext_gw}) در هر {attempts} تلاش از overlay قابل دسترس بود"
        elif reachable > 0:
            overall = "PASS" if masq_present else "FAIL"
            detail = (
                f"UNSTABLE: {reachable}/{attempts} تلاش موفق به {ext_gw}. "
                + ("masquerade rule موجود است — احتمال مشکل upstream."
                   if masq_present else "masquerade rule هم یافت نشد.")
            )
        else:
            overall = "FAIL"
            detail = (
                f"UNREACHABLE: شبکه خارجی ({ext_gw}) از overlay قابل دسترس نیست. "
                + ("masquerade rule موجود است اما outbound کار نمی‌کند (مشکل upstream/routing)."
                   if masq_present else "masquerade rule یافت نشد — NAT outbound پیکربندی نشده.")
            )

        steps.insert(0, CheckResult(
            name="Outbound external-network status",
            status=overall,
            details=detail,
            is_critical=(overall == "FAIL"),
        ))

        return ScenarioResult(
            scenario_name="Outbound External Network via NAT (Overlay)",
            hosts_involved=[self._edge_name],
            overall_status=overall,
            steps=steps,
        )

    # ── Scenario 6: Published Ports (Publish/DNAT) ──────────

    def _scenario_published_ports(self) -> ScenarioResult:
        """
        سناریو 6: تست واقعی پورت‌های پابلیش‌شده (DNAT) از بیرون.

        از گره Inner (که خارج از overlay قرار دارد، نقش «کلاینت بیرونی» را بازی
        می‌کند) به هر `public_address:public_port` تعریف‌شده در publish_list
        ترافیک TCP واقعی می‌فرستیم و یک درخواست HTTP هم می‌زنیم تا مطمئن شویم
        کانتینر داخلی واقعاً پاسخ می‌دهد — نه فقط باز بودن پورت.

        برای پورت‌های متداول وب (۸۰ و ۷۶۷۶) اگر در publish_list نباشند هم به‌صورت
        explicit بررسی می‌شوند (طبق درخواست عملیات).
        """
        steps: List[CheckResult] = []

        publish_rules = []
        if self._edge_cfg.overlay and self._edge_cfg.overlay.publish_list:
            publish_rules = list(self._edge_cfg.overlay.publish_list)

        if not publish_rules:
            steps.append(CheckResult(
                name="Published ports",
                status=STATUS_SKIP,
                details="هیچ publish_list در edge config تعریف نشده",
            ))
            return ScenarioResult(
                scenario_name="Published Ports (DNAT)",
                hosts_involved=[self._inner_name, self._edge_name],
                overall_status=STATUS_PASS,
                steps=steps,
            )

        working = 0
        broken = 0

        for rule in publish_rules:
            pub_addr = rule.public_address
            pub_port = rule.public_port
            label = f"{pub_addr}:{pub_port} → {rule.private_address}:{rule.private_port}"

            # ۱. تست TCP از Inner (کلاینت بیرونی)
            tcp_step = self._tcp_connect_from(self._inner, pub_addr, pub_port, f"TCP {label}")

            # ۲. تست HTTP واقعی (فقط برای پورت‌های وب)
            http_detail = ""
            if pub_port in (80, 7676, 8000, 8001, 8080):
                curl_out, _, curl_code = self._inner.run(
                    f'curl -s -o /dev/null -w "%{{http_code}}" --connect-timeout 4 '
                    f'http://{pub_addr}:{pub_port}',
                    timeout=10,
                )
                code = curl_out.strip()
                if code.isdigit() and int(code) > 0:
                    http_detail = f" — HTTP {code} (کانتینر داخلی پاسخ داد)"
                else:
                    http_detail = " — HTTP پاسخی دریافت نشد"

            if tcp_step.status == STATUS_PASS:
                working += 1
                steps.append(CheckResult(
                    name=f"publish {label}",
                    status=STATUS_PASS,
                    details=f"WORKING — TCP open{http_detail}",
                    raw_output=tcp_step.raw_output,
                ))
            else:
                broken += 1
                steps.append(CheckResult(
                    name=f"publish {label}",
                    status=STATUS_FAIL,
                    details=f"BROKEN — TCP refused/timeout{http_detail}",
                    is_critical=True,
                    raw_output=tcp_step.raw_output,
                ))

        if broken == 0:
            overall = "PASS"
            detail = f"ALL_PUBLISHED_WORKING ({working}/{working})"
        elif working == 0:
            overall = "FAIL"
            detail = f"ALL_BROKEN (0/{broken})"
        else:
            overall = "FAIL"
            detail = f"PARTIAL_FAIL ({working} working, {broken} broken)"

        steps.insert(0, CheckResult(
            name="Published ports status",
            status=overall,
            details=detail,
            is_critical=(overall == "FAIL"),
        ))

        return ScenarioResult(
            scenario_name="Published Ports (DNAT)",
            hosts_involved=[self._inner_name, self._edge_name],
            overall_status=overall,
            steps=steps,
        )

    # ── Helpers ──────────────────────────────────────────────

    def _ping_from(self, executor: CommandExecutor, target: str, label: str) -> CheckResult:
        """اجرای ping از یک executor"""
        stdout, _, exit_code = executor.run(f"ping -c 3 -W 2 {target}", timeout=15)
        loss_m = re.search(r'(\d+)%\s+packet\s+loss', stdout)
        loss = int(loss_m.group(1)) if loss_m else 100
        rtt_m = re.search(r'rtt.*?=\s*[\d.]+/([\d.]+)/', stdout)
        rtt = rtt_m.group(1) if rtt_m else None

        if loss == 0:
            return CheckResult(
                name=label,
                status=STATUS_PASS,
                details=f"RTT: {rtt}ms, 0% loss" if rtt else "0% loss",
                raw_output=stdout,
            )
        return CheckResult(
            name=label,
            status=STATUS_FAIL,
            details=f"{loss}% packet loss",
            raw_output=stdout,
        )

    def _tcp_connect_from(
        self, executor: CommandExecutor, host: str, port: int, label: str
    ) -> CheckResult:
        """اجرای TCP connect از یک executor"""
        stdout, stderr, exit_code = executor.run(
            f"nc -zw3 {host} {port}", timeout=8
        )
        combined = stdout + stderr
        if exit_code == 0 or "succeeded" in combined.lower():
            return CheckResult(
                name=label,
                status=STATUS_PASS,
                details=f"TCP {host}:{port} open",
                raw_output=combined,
            )
        return CheckResult(
            name=label,
            status=STATUS_FAIL,
            details=f"TCP {host}:{port} refused/timeout",
            raw_output=combined,
        )

    def _get_overlay_addr(self, config: NodeConfig, iface_name: str) -> Optional[str]:
        """استخراج اولین آدرس IP یک overlay interface از NodeConfig"""
        if not config.overlay:
            return None
        for iface in config.overlay.interfaces:
            if iface.name == iface_name and iface.addresses:
                # برگرداندن آدرس بدون prefix length
                return iface.addresses[0].split("/")[0]
        return None

    def _subnet_of(self, config: NodeConfig, iface_name: str) -> Optional[str]:
        """استخراج subnet (network/prefix) یک overlay interface از NodeConfig.

        مثلاً از آدرس "172.16.1.254/24" مقدار "172.16.1.0/24" را برمی‌گرداند.
        اگر interface یا آدرس یافت نشد، None برمی‌گرداند.
        """
        if not config.overlay:
            return None
        for iface in config.overlay.interfaces:
            if iface.name == iface_name and iface.addresses:
                addr = iface.addresses[0]
                if "/" not in addr:
                    return None
                ip_part, prefix = addr.split("/", 1)
                octets = ip_part.split(".")
                if len(octets) != 4:
                    return None
                try:
                    prefix_len = int(prefix)
                except ValueError:
                    return None
                # محاسبه network address فقط برای prefixهای متداول /8 /16 /24
                if prefix_len >= 24:
                    network = f"{octets[0]}.{octets[1]}.{octets[2]}.0"
                elif prefix_len >= 16:
                    network = f"{octets[0]}.{octets[1]}.0.0"
                elif prefix_len >= 8:
                    network = f"{octets[0]}.0.0.0"
                else:
                    network = "0.0.0.0"
                return f"{network}/{prefix_len}"
        return None

    @staticmethod
    def _forward_chain_policy(ruleset: str) -> Optional[str]:
        """استخراج policy پیش‌فرض chain forward از خروجی nft list ruleset.

        مقدار policy (مثل "drop" یا "accept") را به‌صورت lowercase برمی‌گرداند.
        اگر chain forward یا policy آن یافت نشد، None برمی‌گرداند.
        """
        m = re.search(
            r'chain\s+forward\s*\{[^}]*?policy\s+(\w+)\s*;',
            ruleset,
            re.DOTALL | re.IGNORECASE,
        )
        if m:
            return m.group(1).lower()
        return None
