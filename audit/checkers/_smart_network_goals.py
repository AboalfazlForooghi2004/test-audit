"""Overridden intent-goal helpers for :class:`SmartNetworkChecker`.

This module exists purely to keep :mod:`audit.checkers.smart_network` under the
1000-line module ceiling (Requirement 1.3). It holds
:class:`_SmartNetworkGoalsMixin`, which carries the *first* ``__init__``/entry
method and the ``_goal_*`` "design goal" helper group that the original
monolithic ``SmartNetworkChecker`` class body defined **before** redefining
``__init__`` and the public entry method further down. In the original
single-class definition those later definitions overrode the earlier ones, so
this entire group is overridden (and therefore dead) at runtime.

To preserve the original behavior exactly, this code is moved verbatim into a
mixin that :class:`~audit.checkers.smart_network.SmartNetworkChecker` inherits
from: the subclass redefines ``__init__`` and ``run()``, so via the MRO the
subclass versions win — identical to the override that happened inside the
single class body. The ``_goal_*`` helpers remain reachable on the class for
the same structural reason they did before (they were never actually invoked by
the active entry method).

Shared regular expressions are imported from :mod:`audit.patterns` rather than
redefined locally (Requirement 12.4). Importing this module performs no side
effects: the only environment reads happen inside ``__init__`` (at instance
construction time), not at import time.
"""

from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Tuple

from audit.constants import STATUS_FAIL, STATUS_PASS, STATUS_WARN
from audit.models import (
    CheckResult,
    ManagementInterfaceOptions,
    NodeConfig,
    ReportSection,
)
from audit.patterns import (
    _RE_LOSS_PCT,
    _RE_MASQ_IFACE,
    _RE_RTT_SHORT,
    extract_chain_bodies,
)
from audit.ssh import CommandExecutor


class _SmartNetworkGoalsMixin:
    """Overridden intent-goal helpers preserved verbatim from the original class.

    These definitions were the *first* of two same-named groups in the original
    ``SmartNetworkChecker`` body. They are overridden at runtime by the
    definitions on :class:`~audit.checkers.smart_network.SmartNetworkChecker`,
    matching the original override semantics exactly.
    """

    def __init__(
        self,
        executor: CommandExecutor,
        role: str,
        node_config: Optional[NodeConfig] = None,
        peer_ip: Optional[str] = None,
    ):
        self._exec = executor
        self._role = role
        self._cfg  = node_config

        # IP های گره‌های مجاور
        self._edge_ip  = os.environ.get("EDGE_IP",  "192.168.91.35")
        self._inner_ip = os.environ.get("INNER_IP", "192.168.91.36")
        if peer_ip:
            if role == "edge":
                self._inner_ip = peer_ip
            else:
                self._edge_ip = peer_ip

        # استخراج topology از NodeConfig
        self._overlay_gateways: Dict[str, str] = {}   # iface_name → gateway_ip
        self._published_ports:  List[Tuple[int, str, int]] = []  # (pub_port, priv_ip, priv_port)
        self._mgmt_vlan:        Optional[int]    = None
        self._mgmt_iface:       Optional[str]    = None

        if node_config:
            self._extract_topology(node_config)

    def _extract_topology(self, cfg: NodeConfig) -> None:
        """استخراج topology از NodeConfig برای استفاده در testها"""
        # overlay gateways
        if cfg.overlay:
            for iface in cfg.overlay.interfaces:
                if iface.addresses:
                    gw = iface.addresses[0].split("/")[0]
                    self._overlay_gateways[iface.name] = gw
            # published ports
            for rule in cfg.overlay.publish_list:
                self._published_ports.append((
                    rule.public_port,
                    rule.private_address,
                    rule.private_port,
                ))
        # management interface
        for iface in cfg.underlay.interfaces:
            if iface.type == "management" and isinstance(iface.options, ManagementInterfaceOptions):
                self._mgmt_iface = iface.name
                self._mgmt_vlan  = iface.options.tag
                break

    def run(self) -> ReportSection:
        """اجرای تمام Intent-Based tests بر اساس role"""
        checks: List[CheckResult] = []
        if self._role == "edge":
            checks.extend(self._edge_goals())
        else:
            checks.extend(self._inner_goals())
        return ReportSection(title="Smart Network Validation", checks=checks)

    # ════════════════════════════════════════════════════════
    # EDGE GOALS
    # ════════════════════════════════════════════════════════

    def _edge_goals(self) -> List[CheckResult]:
        """همه Design Goals برای Edge Node"""
        results: List[CheckResult] = []

        # Goal 1: NAT Masquerade Configured
        results.append(self._goal_nat_masquerade())

        # Goal 2: Published Services Reachable (یکی per rule در config)
        results.extend(self._goal_published_services())

        # Goal 3: Overlay Interfaces Functional (ping از Edge به هر gateway)
        results.extend(self._goal_overlay_reachability())

        # Goal 4: VLAN Segmentation (هر overlay subnet روی interface جداست)
        results.append(self._goal_vlan_segmentation())

        # Goal 5: Management Isolation (overlay به management نشت نکنه)
        results.append(self._goal_management_isolation())

        # Goal 6: Overlay Isolation (overlay subnetها به هم نشت نکنن)
        results.append(self._goal_overlay_cross_isolation())

        # Goal 7: Outbound Routing (gateway default route)
        results.append(self._goal_outbound_routing())

        return results

    def _goal_nat_masquerade(self) -> CheckResult:
        """
        Goal: NAT Masquerade Configured
        Functional test: masquerade rule در nftables postrouting وجود داره
        و routing برای outbound traffic درسته.
        """
        nft_out, _, _ = self._exec.run_sudo("nft list ruleset")
        masq_m = _RE_MASQ_IFACE.search(nft_out)

        if not masq_m:
            return CheckResult(
                name="NAT Masquerade Configured",
                status=STATUS_FAIL,
                is_critical=True,
                details="No masquerade rule in postrouting. "
                        "Overlay subnets cannot reach external networks.",
            )

        iface = masq_m.group(1)
        # تأیید routing: آیا default route از همین interface خارج می‌شه؟
        route_out, _, _ = self._exec.run("ip route get 8.8.8.8")
        route_ok = iface in route_out

        if route_ok:
            return CheckResult(
                name="NAT Masquerade Configured",
                status=STATUS_PASS,
                details=f'masquerade on "{iface}" — outbound routing confirmed',
            )
        # masquerade هست اما route مستقیم از این interface نیست
        # (ممکنه interface دیگه‌ای default route داشته باشه)
        # این WARN نه FAIL — چون masquerade config کاملاً درسته
        return CheckResult(
            name="NAT Masquerade Configured",
            status=STATUS_WARN,
            details=f'masquerade on "{iface}" — default outbound route uses different path. '
                    f'Internet may not be reachable (upstream routing issue, not a config error).',
        )

    def _goal_published_services(self) -> List[CheckResult]:
        """
        Goal: Published Services Reachable
        Functional test:
        - TCP port open (nc)
        - HTTP response check (curl) برای port 80 و 443
        نام سرویس از config.json publish_list می‌آد نه 2/2 rules.
        """
        results: List[CheckResult] = []

        # نگاشت port به نام سرویس (برای خروجی خوانا)
        SERVICE_NAMES: Dict[int, str] = {
            80:   "Web Service",
            443:  "Web Service (HTTPS)",
            7676: "TTA Service",
            8000: "TTA API",
            5432: "Database",
            22:   "SSH",
        }

        def _check_one_port(
            pub_port: int, priv_ip: str, priv_port: int
        ) -> CheckResult:
            svc_name = SERVICE_NAMES.get(pub_port, f"Service :{pub_port}")

            # ۱. TCP check
            nc_out, _, nc_code = self._exec.run(f"nc -zw3 {priv_ip} {priv_port}", timeout=6)
            tcp_ok = nc_code == 0 or "succeeded" in nc_out.lower()

            if not tcp_ok:
                return CheckResult(
                    name=f"Published Service — {svc_name} (:{pub_port})",
                    status=STATUS_WARN,
                    details=f"TCP :{pub_port} → {priv_ip}:{priv_port} not responding. "
                            f"DNAT rule is configured; target service may be down.",
                )

            # ۲. HTTP content check برای web ports
            if pub_port in (80, 443, 8000, 7676):
                proto = "https" if pub_port == 443 else "http"
                curl_out, _, curl_code = self._exec.run(
                    f'curl -s -o /dev/null -w "%{{http_code}}" '
                    f'--connect-timeout 3 {proto}://{priv_ip}:{priv_port}/',
                    timeout=8,
                )
                http_code = curl_out.strip()
                if http_code.isdigit() and int(http_code) > 0:
                    code_int = int(http_code)
                    # هر کد HTTP (200, 302, 404, 401...) یعنی سرویس بالاست
                    status_label = (
                        "responding (200 OK)" if code_int == 200 else
                        "responding (redirect)" if code_int in (301, 302) else
                        "responding (auth required)" if code_int in (401, 403) else
                        f"responding (HTTP {code_int})"
                    )
                    return CheckResult(
                        name=f"Published Service — {svc_name} (:{pub_port})",
                        status=STATUS_PASS,
                        details=f"TCP :{pub_port} → {priv_ip}:{priv_port} — {status_label}",
                    )

            return CheckResult(
                name=f"Published Service — {svc_name} (:{pub_port})",
                status=STATUS_PASS,
                details=f"TCP :{pub_port} → {priv_ip}:{priv_port} port open",
            )

        if self._published_ports:
            for pub_port, priv_ip, priv_port in self._published_ports:
                results.append(_check_one_port(pub_port, priv_ip, priv_port))
        else:
            # fallback: از nftables DNAT rules می‌خونیم
            nft_out, _, _ = self._exec.run_sudo("nft list ruleset")
            blocks = extract_chain_bodies(nft_out, "prerouting")
            if not blocks:
                results.append(CheckResult(
                    name="Published Services",
                    status=STATUS_WARN,
                    details="No publish_list in config and no DNAT rules found.",
                ))
                return results
            all_content = "\n".join(blocks)
            dnat_lines = [l.strip() for l in all_content.splitlines() if "dnat" in l.lower()]
            for rule in dnat_lines[:5]:
                dp = re.search(r'th\s+dport\s+(\d+)|tcp\s+dport\s+(\d+)|\bdport\s+(\d+)', rule)
                da = re.search(r'dnat\s+to\s+([\d.]+)(?::(\d+))?', rule)
                if not dp or not da:
                    continue
                pub_port  = int(next(g for g in dp.groups() if g))
                priv_ip   = da.group(1)
                priv_port = int(da.group(2) or pub_port)
                results.append(_check_one_port(pub_port, priv_ip, priv_port))

        return results

    def _goal_overlay_reachability(self) -> List[CheckResult]:
        """
        Goal: Overlay Interfaces Functional
        Functional test: ping از Edge به هر overlay gateway (172.16.x.1)
        """
        results: List[CheckResult] = []

        # اگه NodeConfig داریم از gateway های واقعی استفاده می‌کنیم
        targets = list(self._overlay_gateways.items())  # [(iface, gw), ...]
        if not targets:
            # fallback به defaults
            targets = [("kvm", "172.16.0.1"), ("kakado", "172.16.1.1")]

        for iface_name, gw_ip in targets:
            ping_out, _, _ = self._exec.run(f"ping -c 3 -W 2 {gw_ip}", timeout=12)
            loss_m = _RE_LOSS_PCT.search(ping_out)
            loss   = int(loss_m.group(1)) if loss_m else 100
            rtt_m  = _RE_RTT_SHORT.search(ping_out)
            rtt    = rtt_m.group(1) if rtt_m else None

            if loss == 0:
                results.append(CheckResult(
                    name=f"Overlay Reachability ({iface_name})",
                    status=STATUS_PASS,
                    details=f"Gateway {gw_ip} reachable — RTT: {rtt}ms" if rtt else f"Gateway {gw_ip} reachable",
                ))
            else:
                results.append(CheckResult(
                    name=f"Overlay Reachability ({iface_name})",
                    status=STATUS_FAIL,
                    is_critical=True,
                    details=f"Gateway {gw_ip} unreachable ({loss}% loss). "
                            f"VMs and containers on this overlay segment are isolated from Edge.",
                ))

        return results

    def _goal_vlan_segmentation(self) -> CheckResult:
        """
        Goal: VLAN Segmentation
        Functional test: هر overlay subnet از طریق interface جداگانه route شده
        (نه bridging مستقیم بین VLANها)
        """
        route_out, _, _ = self._exec.run("ip route show")
        lines            = route_out.splitlines()

        # از NodeConfig overlay interfaces می‌خونیم
        expected: List[Tuple[str, str]] = []  # [(subnet_prefix, iface)]
        if self._cfg and self._cfg.overlay:
            for iface in self._cfg.overlay.interfaces:
                if iface.addresses:
                    # مثلاً 172.16.1.254/24 → 172.16.1.0/24
                    addr_parts = iface.addresses[0].split("/")
                    if len(addr_parts) == 2:
                        ip_parts = addr_parts[0].rsplit(".", 1)
                        subnet   = f"{ip_parts[0]}.0/{addr_parts[1]}"
                        expected.append((subnet, iface.name))
        if not expected:
            expected = [("172.16.0.0/24", "kvm"), ("172.16.1.0/24", "kakado")]

        verified: List[str] = []
        missing:  List[str] = []

        for subnet, iface in expected:
            found = any(subnet in l and iface in l for l in lines)
            if found:
                verified.append(f"{subnet}→{iface}")
            else:
                missing.append(f"{subnet}→{iface}")

        if not missing:
            return CheckResult(
                name="VLAN Segmentation",
                status=STATUS_PASS,
                details=f"Each overlay subnet is routed via dedicated interface: {', '.join(verified)}",
            )
        return CheckResult(
            name="VLAN Segmentation",
            status=STATUS_FAIL,
            is_critical=True,
            details=f"Missing routes: {', '.join(missing)}. "
                    f"Traffic between VLANs may not be properly segmented.",
        )

    def _goal_management_isolation(self) -> CheckResult:
        """
        Goal: Management Isolation
        Functional test: ترافیک از overlay به management نباید leak کنه.
        بررسی اینکه management subnet از طریق overlay interface route نشده.
        """
        route_out, _, _ = self._exec.run("ip route show")
        mgmt_iface = self._mgmt_iface or "mgmt"

        # overlay interfaces نباید route به management داشته باشن
        overlay_ifaces = list(self._overlay_gateways.keys()) or ["kvm", "kakado"]

        leaks: List[str] = []
        for line in route_out.splitlines():
            # آیا management subnet از طریق overlay interface route شده؟
            if mgmt_iface in line:
                # این طبیعیه — mgmt از mgmt interface route می‌شه
                continue
            for ov_iface in overlay_ifaces:
                # اگه هر route‌ای از overlay interface به management range داشته باشیم
                if ov_iface in line and ("192.168." in line):
                    leaks.append(f"{ov_iface}: {line.strip()}")

        if not leaks:
            return CheckResult(
                name="Management Isolation",
                status=STATUS_PASS,
                details="Management subnet is not accessible via overlay interfaces. "
                        "Network segmentation is correctly enforced.",
            )
        return CheckResult(
            name="Management Isolation",
            status=STATUS_WARN,
            details=f"Possible route leak detected: {'; '.join(leaks[:3])}. "
                    f"Verify that management traffic is not accessible from overlay segments.",
        )

    # ════════════════════════════════════════════════════════
    # INNER GOALS
    # ════════════════════════════════════════════════════════

    def _inner_goals(self) -> List[CheckResult]:
        """همه Design Goals برای Inner Node"""
        results: List[CheckResult] = []

        # Goal 1: OVS Bridge Operational
        results.append(self._goal_inner_ovs_bridge())

        # Goal 2: Management Connectivity (Inner → Edge)
        results.append(self._goal_inner_to_edge())

        # Goal 3: SSH Management Access (port 22 روی Edge از Inner)
        results.append(self._goal_inner_ssh_to_edge())

        # Goal 4: Overlay Isolation (Inner نباید به overlay Edge دسترسی داشته باشه)
        results.append(self._goal_inner_overlay_isolation())

        # Goal 5: VLAN Tag Correctness
        results.append(self._goal_inner_vlan_correctness())

        return results

    def _goal_inner_ovs_bridge(self) -> CheckResult:
        """Goal: OVS Bridge Operational — br0 فعاله و mgmt IP داره"""
        ovs_out, _, ovs_code = self._exec.run_sudo("ovs-vsctl show")
        ip_out, _, _         = self._exec.run("ip addr show mgmt")

        has_br0  = "br0" in ovs_out
        has_mgmt = "mgmt" in ovs_out
        has_ip   = bool(re.search(r'inet\s+\d{1,3}\.\d{1,3}', ip_out))

        if has_br0 and has_mgmt and has_ip:
            # استخراج IP واقعی
            ip_m = re.search(r'inet\s+([\d./]+)', ip_out)
            actual_ip = ip_m.group(1) if ip_m else "configured"
            return CheckResult(
                name="OVS Bridge Operational",
                status=STATUS_PASS,
                details=f"br0 active, mgmt interface present with IP {actual_ip}",
            )
        issues = []
        if not has_br0:  issues.append("br0 not found")
        if not has_mgmt: issues.append("mgmt port not in OVS")
        if not has_ip:   issues.append("no IP on mgmt interface")
        return CheckResult(
            name="OVS Bridge Operational",
            status=STATUS_FAIL,
            is_critical=True,
            details=f"OVS bridge has issues: {', '.join(issues)}. "
                    f"Management connectivity will fail.",
        )

    def _goal_inner_to_edge(self) -> CheckResult:
        """Goal: Management Connectivity — Inner → Edge ping"""
        ping_out, _, _ = self._exec.run(f"ping -c 3 -W 2 {self._edge_ip}", timeout=12)
        loss_m = _RE_LOSS_PCT.search(ping_out)
        loss   = int(loss_m.group(1)) if loss_m else 100
        rtt_m  = _RE_RTT_SHORT.search(ping_out)
        rtt    = rtt_m.group(1) if rtt_m else None

        if loss == 0:
            return CheckResult(
                name="Management Connectivity (Inner → Edge)",
                status=STATUS_PASS,
                details=f"Edge {self._edge_ip} reachable — RTT: {rtt}ms" if rtt
                        else f"Edge {self._edge_ip} reachable",
            )
        return CheckResult(
            name="Management Connectivity (Inner → Edge)",
            status=STATUS_FAIL,
            is_critical=True,
            details=f"Edge {self._edge_ip} unreachable ({loss}% loss). "
                    f"Controller requests requiring Inner Agent will timeout.",
        )

    def _goal_inner_ssh_to_edge(self) -> CheckResult:
        """Goal: SSH Management Access — TCP port 22 از Inner به Edge"""
        nc_out, nc_err, nc_code = self._exec.run(f"nc -zw3 {self._edge_ip} 22", timeout=8)
        combined = nc_out + nc_err
        if nc_code == 0 or "succeeded" in combined.lower():
            return CheckResult(
                name="SSH Management Access",
                status=STATUS_PASS,
                details=f"TCP port 22 on Edge ({self._edge_ip}) is reachable from Inner",
            )
        return CheckResult(
            name="SSH Management Access",
            status=STATUS_FAIL,
            is_critical=True,
            details=f"TCP port 22 on Edge ({self._edge_ip}) is not reachable. "
                    f"Remote management via SSH is unavailable.",
        )

    def _goal_inner_overlay_isolation(self) -> CheckResult:
        """
        Goal: Overlay Isolation
        Inner نباید به overlay subnet Edge (172.16.x.x) دسترسی داشته باشه.
        """
        route_out, _, _ = self._exec.run("ip route show")
        has_overlay_route = "172.16." in route_out

        if not has_overlay_route:
            return CheckResult(
                name="Overlay Isolation",
                status=STATUS_PASS,
                details="No routes to 172.16.x.x exist on Inner node. "
                        "Overlay subnets are correctly isolated from management.",
            )
        # route وجود داره — ping بزن ببین واقعاً کار می‌کنه
        ping_out, _, _ = self._exec.run("ping -c 2 -W 2 172.16.1.254", timeout=8)
        loss_m = _RE_LOSS_PCT.search(ping_out)
        loss   = int(loss_m.group(1)) if loss_m else 100

        if loss == 100:
            return CheckResult(
                name="Overlay Isolation",
                status=STATUS_PASS,
                details="Route to 172.16.x.x exists but traffic is blocked (firewall enforced). "
                        "Isolation is functionally maintained.",
            )
        return CheckResult(
            name="Overlay Isolation",
            status=STATUS_WARN,
            details=f"Inner can ping overlay subnet 172.16.1.254 ({loss}% loss). "
                    f"Verify that overlay is intentionally accessible from Inner.",
        )

    def _goal_inner_vlan_correctness(self) -> CheckResult:
        """
        Goal: VLAN Tag Correctness
        Functional test: mgmt tag و enp1s0 trunk درست در OVS تنظیم شدن.
        از NodeConfig وقتی موجوده، VLAN IDs رو می‌خونیم.
        """
        ovs_out, _, _ = self._exec.run_sudo("ovs-vsctl show")

        # تشخیص VLAN از NodeConfig
        expected_tag   = self._mgmt_vlan or 911
        mgmt_iface     = self._mgmt_iface or "mgmt"

        mgmt_tag_ok = bool(re.search(
            rf'Port\s+{re.escape(mgmt_iface)}.*?tag:\s*{expected_tag}',
            ovs_out, re.DOTALL
        ))
        # trunk interface — هر interface‌ای که trunks داره
        trunk_ok = bool(re.search(
            rf'trunks:\s*\[{expected_tag}\]', ovs_out
        ))

        if mgmt_tag_ok and trunk_ok:
            return CheckResult(
                name="VLAN Tag Correctness",
                status=STATUS_PASS,
                details=f"VLAN {expected_tag}: {mgmt_iface} tag and trunk interface correctly configured",
            )
        issues = []
        if not mgmt_tag_ok:
            issues.append(f"{mgmt_iface} tag {expected_tag} not found in OVS")
        if not trunk_ok:
            issues.append(f"trunk port for VLAN {expected_tag} not found")
        return CheckResult(
            name="VLAN Tag Correctness",
            status=STATUS_FAIL,
            is_critical=True,
            details=f"VLAN misconfiguration: {', '.join(issues)}. "
                    f"Management traffic may not be tagged correctly.",
        )
