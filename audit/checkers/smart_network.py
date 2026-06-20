"""Intent-based smart network checker for the Tartanak SDN Audit package.

This module contains :class:`SmartNetworkChecker`, a per-host checker that
performs *functional* intent-based validation of the network: rather than only
inspecting configuration, it exercises real behavior (NAT masquerade, published
services, DNAT, forward_publish, VLAN isolation, overlay reachability, and
inner↔edge connectivity) and answers the question "does the network behave the
way the design intended?".

The checker exposes a single public ``run()`` method that returns a
:class:`~audit.models.ReportSection`, satisfying the
:class:`~audit.checkers.base.Checker` protocol (BC-3, Requirements 4.1, 4.3).
The check logic, SSH commands, and ``ReportSection`` output were preserved
verbatim from the original ``monitor.py`` to retain existing behavior. Shared
regular expressions are imported from :mod:`audit.patterns` rather than being
redefined locally (Requirement 12.4); only genuinely host-specific inline
patterns remain in this module.

The original monolithic ``SmartNetworkChecker`` class body defined ``__init__``
and its public entry method twice, with the second definition of each
overriding the first along with an associated ``_goal_*`` "design goal" helper
group. To keep this module under the 1000-line ceiling (Requirement 1.3) while
preserving that exact override behavior, the overridden first group lives in
:class:`audit.checkers._smart_network_goals._SmartNetworkGoalsMixin`, which this
class inherits from; the active ``__init__``/``run()`` and ``_test_*`` helpers
defined here override the mixin's versions via the MRO, identical to the
original in-body override.

Importing this module performs no side effects beyond the connectivity-default
environment reads that occurred at instance-construction time in the original
module (these run in ``__init__``, not at import). It opens no connections and
makes no network requests at import time.
"""

from __future__ import annotations

import os
import re
from typing import List, Optional

from audit.checkers._smart_network_goals import _SmartNetworkGoalsMixin
from audit.constants import STATUS_FAIL, STATUS_PASS, STATUS_WARN
from audit.models import (
    BondInterfaceOptions,
    CheckResult,
    ManagementInterfaceOptions,
    NodeConfig,
    ReportSection,
)
from audit.patterns import (
    _RE_DPORT,
    _RE_MASQ_IFACE,
    extract_chain_bodies,
)
from audit.reporting.llm import LLMClient
from audit.ssh import CommandExecutor


class SmartNetworkChecker(_SmartNetworkGoalsMixin):
    """
    Functional Intent-Based Network Validation

    این Checker به جای بررسی وجود config، رفتار واقعی شبکه رو تست می‌کنه.
    سوال اصلی: «آیا شبکه همان رفتاری دارد که Design گفته؟»

    هر Goal یه test مستقل با نتیجه PASS/FAIL/WARN داره.
    خروجی:
      ✅ Overlay Connectivity
      ✅ Published Services (80, 7676)
      ✅ NAT Masquerade Configured
      ✅ VLAN Segmentation
      ✅ Management Reachability
      ✅ Overlay Isolation
      ✅ DB Reachability
      ✅ SSH Management Access
    """

    def __init__(
        self,
        executor: CommandExecutor,
        role: str,
        node_config: Optional[NodeConfig] = None,
        peer_ip: Optional[str] = None,
        llm: Optional[LLMClient] = None,
    ):
        self._exec = executor
        self._role = role
        self._node_config = node_config
        # کلاینت LLM برای افزودن تشخیص هوشمند به بررسی‌های ناموفق/هشدار.
        # تصمیم PASS/FAIL همچنان قطعی و از روی خروجی واقعی دستورات است؛ LLM فقط
        # تفسیر و قدم بعدی عیب‌یابی را اضافه می‌کند. اگر None باشد یا کلید
        # تنظیم نشده باشد، چیزی به گزارش اضافه نمی‌شود.
        self._llm = llm
        # IP گره مقابل (برای تست‌های inner↔edge)
        self._edge_ip  = os.environ.get("EDGE_IP",  "192.168.91.35")
        self._inner_ip = os.environ.get("INNER_IP", "192.168.91.36")
        if peer_ip:
            if role == "edge":
                self._inner_ip = peer_ip
            else:
                self._edge_ip = peer_ip

    def run(self) -> ReportSection:
        checks: List[CheckResult] = []
        if self._role == "edge":
            checks.extend(self._edge_smart_checks())
        else:
            checks.extend(self._inner_smart_checks())
        # افزودن تشخیص هوشمند LLM به هر بررسی ناموفق/هشدار (در صورت در دسترس بودن).
        self._attach_ai_diagnosis(checks)
        return ReportSection(title="تست هوشمند شبکه", checks=checks)

    def _attach_ai_diagnosis(self, checks: List[CheckResult]) -> None:
        """به بررسی‌های FAIL/WARN یک تشخیص فارسی LLM اضافه می‌کند.

        این کار صحت تست را تغییر نمی‌دهد — وضعیت از قبل قطعی شده — فقط یک خط
        «🧠 تشخیص هوشمند» به ``details`` اضافه می‌کند تا گزارش قابل‌اقدام‌تر شود.
        اگر LLM در دسترس نباشد یا پاسخ خالی بدهد، چیزی اضافه نمی‌شود.
        """
        if self._llm is None:
            return
        for check in checks:
            if check.status not in (STATUS_FAIL, STATUS_WARN):
                continue
            try:
                diagnosis = self._llm.diagnose(
                    intent=check.name,
                    status=check.status,
                    details=check.details,
                    raw_output=check.raw_output,
                )
            except Exception:
                diagnosis = ""
            if diagnosis:
                check.details = f"{check.details}\n🧠 تشخیص هوشمند: {diagnosis}"

    # ── Edge ────────────────────────────────────────────────

    def _edge_smart_checks(self) -> List[CheckResult]:
        results = []

        # 1. NAT masquerade: ترافیک از Overlay به خارج باید با IP مدیریتی خارج بشه
        results.append(self._test_nat_masquerade())

        # 2. DNAT: بررسی publish rules از config
        results.append(self._test_dnat_port80())

        # 3. forward_publish: بررسی عملکردی forward_publish chain
        results.append(self._test_forward_publish_allowed())

        # 4. VLAN isolation: پورت‌های مختلف OVS نباید بدون tag صحیح با هم ارتباط داشته باشن
        # (تست negative IP غیرمجاز حذف شد — در محیط virtualized قابل اطمینان نیست)
        results.append(self._test_vlan_isolation())

        # 5. Overlay reachability: kakado و kvm باید IP داشته باشن و پینگ بدن
        results.append(self._test_overlay_interfaces_functional())

        return results

    def _test_nat_masquerade(self) -> CheckResult:
        """
        تست NAT masquerade:
        از داخل Overlay (172.16.1.x) یک curl به خارج می‌زنیم و بررسی می‌کنیم
        که IP مبدا در پاسخ، IP مدیریتی Edge (192.168.91.35) باشه.
        روش: بررسی وجود قانون masquerade در nftables + تأیید routing
        """
        stdout, _, _ = self._exec.run_sudo("nft list ruleset")

        # بررسی وجود masquerade روی هر interface (نه فقط mgmt)
        masq_match = _RE_MASQ_IFACE.search(stdout)
        if masq_match:
            iface_name = masq_match.group(1)
            # تأیید اینکه default route از همان interface خارج می‌شه
            route_out, _, _ = self._exec.run("ip route get 8.8.8.8")
            if iface_name in route_out:
                return CheckResult(
                    name="NAT masquerade active",
                    status=STATUS_PASS,
                    details=f"masquerade rule on '{iface_name}' — default route exits via '{iface_name}'",
                    raw_output=route_out.strip(),
                )
            else:
                return CheckResult(
                    name="NAT masquerade active",
                    status=STATUS_WARN,
                    details=f"masquerade rule on '{iface_name}' but default route does not exit via '{iface_name}'",
                    raw_output=route_out.strip(),
                )
        return CheckResult(
            name="NAT masquerade active",
            status=STATUS_FAIL,
            details="No masquerade rule found in nftables postrouting. "
                    "Outbound NAT is not active — overlay traffic cannot reach external networks.",
            is_critical=True,
            raw_output=stdout[:200],
        )

    def _test_dnat_port80(self) -> CheckResult:
        """
        تست DNAT — بررسی همه publish rules.
        پشتیبانی از همه prerouting tables و syntax های مختلف.
        """
        stdout, _, _ = self._exec.run_sudo("nft list ruleset")

        # جستجو در همه prerouting blocks (brace-aware)
        prerouting_blocks = extract_chain_bodies(stdout, "prerouting")
        if not prerouting_blocks:
            return CheckResult(
                name="DNAT published services", status=STATUS_FAIL,
                details="No prerouting chain found in nftables — published services unreachable",
                is_critical=True, raw_output=stdout[:200],
            )

        all_content = "\n".join(prerouting_blocks)
        dnat_lines = [l.strip() for l in all_content.splitlines() if "dnat" in l.lower()]

        if not dnat_lines:
            return CheckResult(
                name="DNAT published services", status=STATUS_FAIL,
                details="No DNAT rules found in prerouting. "
                        "Published services are not accessible from outside.",
                is_critical=True, raw_output=all_content.strip()[:200],
            )

        # حذف تکراری‌ها قبل از تست: nftables ممکن است همان chain منطقی prerouting
        # را زیر چند table تکرار کند، بنابراین همان قوانین DNAT چند بار ظاهر
        # می‌شوند. هر قانون را به (pub_port, priv_ip, priv_port) تجزیه و فقط
        # ورودی‌های یکتا را نگه می‌داریم تا هر سرویس دقیقاً یک‌بار تست شود و
        # شمارش، تعداد سرویس‌های واقعی منتشرشده را نشان دهد.
        unique_targets = []  # list of (pub_port, priv_ip, priv_port)
        seen = set()
        for rule in dnat_lines:
            # استخراج port — پشتیبانی از th dport، tcp dport، dport
            dport_m = re.search(
                r'th\s+dport\s+(\d+)|tcp\s+dport\s+(\d+)|udp\s+dport\s+(\d+)|\bdport\s+(\d+)',
                rule,
            )
            daddr_m = re.search(r'dnat\s+to\s+([\d.]+)(?::(\d+))?', rule)
            if not dport_m or not daddr_m:
                continue
            pub_port  = next(g for g in dport_m.groups() if g)
            priv_ip   = daddr_m.group(1)
            priv_port = daddr_m.group(2) or pub_port
            key = (pub_port, priv_ip, priv_port)
            if key in seen:
                continue
            seen.add(key)
            unique_targets.append(key)

        unique_count = len(unique_targets)

        # بررسی عملکردی همه DNAT rules یکتا
        working: List[str] = []
        not_responding: List[str] = []

        for pub_port, priv_ip, priv_port in unique_targets:
            # TCP connectivity test
            nc_out, _, nc_code = self._exec.run(f"nc -zw3 {priv_ip} {priv_port}", timeout=6)
            label = f":{pub_port} → {priv_ip}:{priv_port}"
            if nc_code == 0 or "succeeded" in nc_out.lower():
                working.append(label)
            else:
                not_responding.append(label)

        if not working and not not_responding:
            return CheckResult(
                name="DNAT published services", status=STATUS_PASS,
                details=f"{unique_count} DNAT rule(s) present in nftables (targets not verified)",
                raw_output=all_content.strip()[:300],
            )
        elif not_responding and not working:
            return CheckResult(
                name="DNAT published services", status=STATUS_WARN,
                details=f"{unique_count} DNAT rule(s) present but targets not responding: "
                        f"{'; '.join(not_responding[:3])}",
                raw_output=all_content.strip()[:300],
            )
        else:
            all_labels = [f"✅ {r}" for r in working] + [f"⚠️ {r}" for r in not_responding]
            return CheckResult(
                name="DNAT published services",
                status=STATUS_PASS if not not_responding else STATUS_WARN,
                details=f"{unique_count} rule(s): {'; '.join(all_labels[:5])}",
                raw_output=all_content.strip()[:300],
            )

    def _test_forward_publish_allowed(self) -> CheckResult:
        """تست forward_publish — IP مقصد رو از ruleset می‌خونه"""
        stdout, _, _ = self._exec.run_sudo("nft list ruleset")
        fwd_pub_bodies = extract_chain_bodies(stdout, "forward_publish")
        if not fwd_pub_bodies:
            return CheckResult(
                name="forward_publish عملکردی",
                status=STATUS_FAIL,
                details="chain forward_publish not found",
                is_critical=True,
                raw_output="",
            )
        content = fwd_pub_bodies[0].strip()
        ip_match = re.search(r'ip\s+daddr\s+([\d.]+)', content)
        port_match = _RE_DPORT.search(content)

        if not ip_match:
            return CheckResult(
                name="forward_publish عملکردی",
                status=STATUS_WARN,
                details="forward_publish chain exists but no IP rule found",
                raw_output=content,
            )

        dest_ip = ip_match.group(1)
        dest_port = port_match.group(1) if port_match else "80"

        # تست TCP connectivity
        nc_out, nc_err, nc_code = self._exec.run(
            f"nc -zv {dest_ip} {dest_port} -w 3", timeout=8
        )
        combined = nc_out + nc_err
        if nc_code == 0 or "succeeded" in combined.lower() or "open" in combined.lower():
            return CheckResult(
                name="forward_publish عملکردی",
                status=STATUS_PASS,
                details=f"TCP connection to {dest_ip}:{dest_port} succeeded",
                raw_output=combined.strip(),
            )
        else:
            return CheckResult(
                name="forward_publish عملکردی",
                status=STATUS_WARN,
                details=f"forward_publish rule exists ({dest_ip}:{dest_port}) but target not responding",
                raw_output=combined.strip(),
            )

    def _test_forward_blocked_ip(self) -> CheckResult:
        """
        تست negative: ترافیک به IP غیرمجاز باید drop بشه
        policy chain forward روی drop هست، پس IP‌هایی که در لیست مجاز نیستن باید block بشن
        روش: nc به یک IP که در allowed list نیست باید timeout بشه
        """
        # یک IP که در allowed list نیست
        test_ip = "10.0.0.1"
        stdout, stderr, exit_code = self._exec.run(
            f"nc -zv {test_ip} 80 -w 2", timeout=6
        )
        combined = stdout + stderr
        # اگر timeout شد یا connection refused → PASS (blocked)
        if exit_code != 0:
            return CheckResult(
                name="forward policy: IP غیرمجاز block می‌شود",
                status=STATUS_PASS,
                details=f"اتصال به {test_ip}:80 block شد (policy drop کار می‌کند)",
                raw_output=combined.strip(),
            )
        else:
            return CheckResult(
                name="forward policy: IP غیرمجاز block می‌شود",
                status=STATUS_FAIL,
                details=f"اتصال به {test_ip}:80 موفق شد! policy drop کار نمی‌کند",
                is_critical=True,
                raw_output=combined.strip(),
            )

    def _test_vlan_isolation(self) -> CheckResult:
        """
        تست VLAN isolation:
        بررسی می‌کنیم که پورت‌های OVS با tag‌های مختلف (161 و 160) از هم جدا هستن
        روش: بررسی اینکه kakado (tag 161) و kvm (tag 160) IP‌های مجزا دارن
        و ترافیک بین آن‌ها از طریق routing انجام می‌شه نه bridging مستقیم
        """
        stdout, _, _ = self._exec.run("ip route show")
        has_kakado_route = "172.16.1.0/24" in stdout and "kakado" in stdout
        has_kvm_route = "172.16.0.0/24" in stdout and "kvm" in stdout

        if has_kakado_route and has_kvm_route:
            return CheckResult(
                name="جداسازی VLAN: kakado(161) و kvm(160)",
                status=STATUS_PASS,
                details="هر subnet روی interface جداگانه route شده (172.16.1.0/24→kakado, 172.16.0.0/24→kvm)",
                raw_output=stdout.strip(),
            )
        else:
            missing = []
            if not has_kakado_route:
                missing.append("172.16.1.0/24→kakado")
            if not has_kvm_route:
                missing.append("172.16.0.0/24→kvm")
            return CheckResult(
                name="جداسازی VLAN: kakado(161) و kvm(160)",
                status=STATUS_FAIL,
                details=f"مسیرهای زیر یافت نشدند: {', '.join(missing)}",
                is_critical=True,
                raw_output=stdout.strip(),
            )

    def _test_overlay_interfaces_functional(self) -> CheckResult:
        """
        تست عملکردی Overlay:
        بررسی می‌کنیم که kakado و kvm هم IP دارن هم پینگ می‌دن
        """
        checks_passed = []
        checks_failed = []

        for iface, gw in [("kakado", "172.16.1.1"), ("kvm", "172.16.0.1")]:
            # بررسی IP
            ip_out, _, _ = self._exec.run(f"ip addr show {iface}")
            has_ip = "172.16." in ip_out

            # بررسی ping به gateway subnet
            ping_out, _, ping_code = self._exec.run(f"ping -c 2 -W 2 {gw}", timeout=8)
            loss_m = re.search(r'(\d+)%\s+packet\s+loss', ping_out)
            loss = int(loss_m.group(1)) if loss_m else 100

            if has_ip and loss == 0:
                checks_passed.append(f"{iface}({gw})")
            else:
                checks_failed.append(f"{iface}: IP={'OK' if has_ip else 'MISSING'}, ping={loss}% loss")

        if not checks_failed:
            return CheckResult(
                name="Overlay interfaces عملکردی",
                status=STATUS_PASS,
                details=f"هر دو interface فعال و قابل ping: {', '.join(checks_passed)}",
                raw_output="",
            )
        else:
            return CheckResult(
                name="Overlay interfaces عملکردی",
                status=STATUS_FAIL if len(checks_failed) == 2 else "WARN",
                details=f"مشکل: {'; '.join(checks_failed)}",
                is_critical=len(checks_failed) == 2,
                raw_output="",
            )

    def _test_blocked_port_from_outside(self) -> CheckResult:
        """
        تست negative: پورت‌های غیرمجاز روی Edge نباید از خارج قابل دسترس باشن
        بررسی می‌کنیم که پورت 8080 (که در DNAT نیست) از localhost قابل دسترس نیست
        """
        stdout, stderr, exit_code = self._exec.run(
            "nc -zv 127.0.0.1 8080 -w 2", timeout=6
        )
        combined = stdout + stderr
        if exit_code != 0:
            return CheckResult(
                name="پورت غیرمجاز 8080 block شده",
                status=STATUS_PASS,
                details="پورت 8080 از localhost قابل دسترس نیست (درست است)",
                raw_output=combined.strip(),
            )
        else:
            return CheckResult(
                name="پورت غیرمجاز 8080 block شده",
                status=STATUS_WARN,
                details="پورت 8080 از localhost قابل دسترس است (بررسی کنید)",
                raw_output=combined.strip(),
            )

    # ── Inner ────────────────────────────────────────────────

    def _inner_smart_checks(self) -> List[CheckResult]:
        results = []

        # 1. OVS bridge عملکردی: ترافیک از enp1s0 به mgmt باید رد بشه
        results.append(self._test_inner_ovs_functional())

        # 2. VLAN tag صحیح: mgmt باید فقط VLAN 911 رو ببینه
        results.append(self._test_inner_vlan_tag())

        # 3. دسترسی به Edge از Inner
        results.append(self._test_inner_to_edge_connectivity())

        # 4. negative: Inner نباید به Overlay Edge دسترسی داشته باشه (172.16.x.x)
        results.append(self._test_inner_no_overlay_access())

        # 5. SSH از Inner به Edge
        results.append(self._test_inner_ssh_to_edge())

        return results

    def _test_inner_ovs_functional(self) -> CheckResult:
        """
        تست عملکردی OVS در Inner:
        بررسی می‌کنیم که bridge br0 فعاله و mgmt IP داره و پینگ می‌ده
        """
        # بررسی وضعیت OVS
        ovs_out, _, ovs_code = self._exec.run_sudo("ovs-vsctl show")
        has_br0 = "br0" in ovs_out
        has_mgmt = "mgmt" in ovs_out

        # بررسی IP روی mgmt
        ip_out, _, _ = self._exec.run("ip addr show mgmt")
        has_ip = self._inner_ip in ip_out

        if has_br0 and has_mgmt and has_ip:
            return CheckResult(
                name="OVS bridge br0 عملکردی",
                status=STATUS_PASS,
                details=f"bridge br0 فعال، mgmt با IP {self._inner_ip} در OVS تنظیم شده",
                raw_output=ovs_out.strip()[:200],
            )
        else:
            issues = []
            if not has_br0: issues.append("br0 یافت نشد")
            if not has_mgmt: issues.append("mgmt در OVS نیست")
            if not has_ip: issues.append("IP روی mgmt نیست")
            return CheckResult(
                name="OVS bridge br0 عملکردی",
                status=STATUS_FAIL,
                details=f"مشکل: {', '.join(issues)}",
                is_critical=True,
                raw_output=ovs_out.strip()[:200],
            )

    def _test_inner_vlan_tag(self) -> CheckResult:
        """
        تست VLAN tag در Inner:
        بررسی می‌کنیم که mgmt فقط VLAN مدیریتی رو می‌بینه (tag: <mgmt_tag>)
        و bond port به عنوان trunk همان VLAN تنظیم شده.

        در توپولوژی bonded، trunk روی خود bond port (مثل bond0) قرار دارد، نه روی
        NIC فیزیکی. نام mgmt/bond و VLAN از NodeConfig استخراج می‌شوند؛ اگر config
        موجود نباشد به رفتار قبلی hardcode (mgmt/enp1s0/911) برمی‌گردیم.
        """
        ovs_out, _, _ = self._exec.run_sudo("ovs-vsctl show")

        mgmt_name, mgmt_tag, trunk_port, trunk_vlan = self._inner_vlan_expectations()

        mgmt_tag_ok = bool(
            re.search(rf'Port\s+{re.escape(mgmt_name)}.*?tag:\s*{mgmt_tag}', ovs_out, re.DOTALL)
        )
        trunk_ok = bool(
            re.search(
                rf'Port\s+{re.escape(trunk_port)}.*?trunks:\s*\[[^\]]*\b{trunk_vlan}\b[^\]]*\]',
                ovs_out,
                re.DOTALL,
            )
        )

        if mgmt_tag_ok and trunk_ok:
            return CheckResult(
                name="VLAN 911: tag و trunk صحیح",
                status=STATUS_PASS,
                details=f"{mgmt_name} با tag {mgmt_tag} و {trunk_port} با trunk [{trunk_vlan}] تنظیم شده",
                raw_output="",
            )
        else:
            issues = []
            if not mgmt_tag_ok: issues.append(f"{mgmt_name} tag {mgmt_tag} یافت نشد")
            if not trunk_ok: issues.append(f"{trunk_port} trunk [{trunk_vlan}] یافت نشد")
            return CheckResult(
                name="VLAN 911: tag و trunk صحیح",
                status=STATUS_FAIL,
                details=f"مشکل: {', '.join(issues)}",
                is_critical=True,
                raw_output="",
            )

    def _inner_vlan_expectations(self):
        """استخراج (mgmt_name, mgmt_tag, trunk_port, trunk_vlan) از NodeConfig.

        در صورت نبودِ config یا فیلدهای لازم، به مقادیر hardcode قبلی
        (mgmt / 911 / enp1s0 / 911) برمی‌گردد.
        """
        mgmt_name = "mgmt"
        mgmt_tag = 911
        trunk_port = "enp1s0"
        trunk_vlan = 911

        cfg = self._node_config
        if cfg is not None:
            mgmt_found = False
            bond_found = False
            for iface in cfg.underlay.interfaces:
                if (
                    not mgmt_found
                    and iface.type == "management"
                    and isinstance(iface.options, ManagementInterfaceOptions)
                ):
                    mgmt_name = iface.name
                    mgmt_tag = iface.options.tag
                    mgmt_found = True
                elif (
                    not bond_found
                    and iface.type == "bond"
                    and isinstance(iface.options, BondInterfaceOptions)
                ):
                    trunks = iface.options.options.get("trunks", [])
                    if trunks:
                        trunk_port = iface.name
                        trunk_vlan = trunks[0]
                        bond_found = True

        return mgmt_name, mgmt_tag, trunk_port, trunk_vlan

    def _test_inner_to_edge_connectivity(self) -> CheckResult:
        """
        تست اتصال Inner به Edge:
        ping از Inner به Edge باید موفق باشه
        """
        stdout, _, exit_code = self._exec.run(
            f"ping -c 3 -W 2 {self._edge_ip}", timeout=12
        )
        loss_m = re.search(r'(\d+)%\s+packet\s+loss', stdout)
        loss = int(loss_m.group(1)) if loss_m else 100
        rtt_m = re.search(r'rtt.*?=\s*[\d.]+/([\d.]+)/', stdout)
        rtt = rtt_m.group(1) if rtt_m else None

        if loss == 0:
            return CheckResult(
                name=f"اتصال Inner به Edge ({self._edge_ip})",
                status=STATUS_PASS,
                details=f"پینگ موفق، RTT: {rtt}ms" if rtt else "پینگ موفق",
                raw_output=stdout.strip(),
            )
        else:
            return CheckResult(
                name=f"اتصال Inner به Edge ({self._edge_ip})",
                status=STATUS_FAIL,
                details=f"پینگ ناموفق: {loss}% packet loss",
                is_critical=True,
                raw_output=stdout.strip(),
            )

    def _test_inner_no_overlay_access(self) -> CheckResult:
        """
        تست negative: Inner نباید به Overlay Edge دسترسی داشته باشه
        172.16.1.254 (kakado روی Edge) نباید از Inner قابل ping باشه
        چون Inner در شبکه مدیریتی است و route به 172.16.x.x ندارد
        """
        # بررسی اینکه route به 172.16.x.x وجود نداره
        route_out, _, _ = self._exec.run("ip route show")
        has_overlay_route = "172.16." in route_out

        if not has_overlay_route:
            return CheckResult(
                name="جداسازی: Inner به Overlay دسترسی ندارد",
                status=STATUS_PASS,
                details="هیچ route به 172.16.x.x در Inner وجود ندارد (جداسازی صحیح)",
                raw_output=route_out.strip(),
            )
        else:
            # اگر route وجود داشت، ping بزن ببین واقعاً کار می‌کنه یا نه
            ping_out, _, ping_code = self._exec.run(
                "ping -c 2 -W 2 172.16.1.254", timeout=8
            )
            loss_m = re.search(r'(\d+)%\s+packet\s+loss', ping_out)
            loss = int(loss_m.group(1)) if loss_m else 100
            if loss == 100:
                return CheckResult(
                    name="جداسازی: Inner به Overlay دسترسی ندارد",
                    status=STATUS_PASS,
                    details="route وجود دارد اما ping به 172.16.1.254 block شد (جداسازی برقرار)",
                    raw_output=ping_out.strip(),
                )
            else:
                return CheckResult(
                    name="جداسازی: Inner به Overlay دسترسی ندارد",
                    status=STATUS_WARN,
                    details=f"Inner می‌تواند به 172.16.1.254 ping بزند ({loss}% loss) - بررسی کنید",
                    raw_output=ping_out.strip(),
                )

    def _test_inner_ssh_to_edge(self) -> CheckResult:
        """
        تست SSH از Inner به Edge:
        پورت 22 روی Edge باید از Inner قابل دسترس باشه
        """
        stdout, stderr, exit_code = self._exec.run(
            f"nc -zv {self._edge_ip} 22 -w 3", timeout=8
        )
        combined = stdout + stderr
        if exit_code == 0 or "succeeded" in combined.lower() or "open" in combined.lower():
            return CheckResult(
                name=f"SSH از Inner به Edge (پورت 22)",
                status=STATUS_PASS,
                details=f"پورت 22 روی Edge ({self._edge_ip}) از Inner قابل دسترس است",
                raw_output=combined.strip(),
            )
        else:
            return CheckResult(
                name=f"SSH از Inner به Edge (پورت 22)",
                status=STATUS_FAIL,
                details=f"پورت 22 روی Edge ({self._edge_ip}) از Inner قابل دسترس نیست",
                is_critical=True,
                raw_output=combined.strip(),
            )
