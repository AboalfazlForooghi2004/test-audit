"""Network-layer checkers for the Tartanak SDN Audit package.

This module collects the per-host checkers that validate the network layer of a
node: the kernel routing table, end-to-end connectivity, and DNS configuration:

- :class:`RoutingChecker` validates expected routes in ``ip route show``.
- :class:`ConnectivityChecker` exercises ``ping``/TCP/HTTP reachability between
  nodes and overlay targets.
- :class:`DNSChecker` validates ``/etc/resolv.conf``, ``resolvectl status``, and
  live DNS resolution.

Each checker exposes a single public ``run()`` method that returns a
:class:`~audit.models.ReportSection`, satisfying the
:class:`~audit.checkers.base.Checker` protocol (BC-3, Requirements 4.1, 4.3).
The check logic, SSH commands, and ``ReportSection`` output were preserved
verbatim from the original ``monitor.py`` to retain existing behavior. Shared
regular expressions are imported from :mod:`audit.patterns` rather than being
redefined locally.

Importing this module performs no side effects: it reads no environment beyond
the connectivity defaults that were read at class-definition time in the
original module, opens no connections, and makes no network requests.
"""

from __future__ import annotations

import os
from typing import List, Optional

from audit.constants import STATUS_FAIL, STATUS_PASS, STATUS_WARN
from audit.models import (
    CheckResult,
    ManagementInterfaceOptions,
    NodeConfig,
    ReportSection,
)
from audit.patterns import (
    _RE_IP_ADDR,
    _RE_LOSS_PCT,
    _RE_RTT_AVG,
)
from audit.ssh import CommandExecutor


class RoutingChecker:
    """بررسی جدول مسیریابی"""

    EDGE_EXPECTED_ROUTES = [
        ("172.16.0.0/24", "kvm", None),
        ("172.16.1.0/24", "kakado", None),
    ]
    INNER_EXPECTED_ROUTES = [
        ("default", "mgmt", "192.168.91.62"),
    ]

    def __init__(self, executor: CommandExecutor, role: str, node_config: Optional[NodeConfig] = None):
        self._exec = executor
        self._role = role  # "edge" | "inner"
        self._node_config = node_config
        # مسیر پیش‌فرض inner را در صورت وجود config از روی management interface
        # استخراج می‌کنیم؛ در غیر این صورت به مقدار hardcode برمی‌گردیم.
        self._inner_routes = self._build_inner_routes(node_config)

    def _build_inner_routes(self, node_config: Optional[NodeConfig]):
        """ساخت inner default route از NodeConfig یا fallback به hardcode."""
        if node_config is not None:
            for iface in node_config.underlay.interfaces:
                if iface.type == "management" and isinstance(
                    iface.options, ManagementInterfaceOptions
                ):
                    dev = iface.name
                    via = iface.options.gateway
                    if dev and via:
                        return [("default", dev, via)]
        return list(self.INNER_EXPECTED_ROUTES)

    def run(self) -> ReportSection:
        """بررسی جدول مسیریابی"""
        stdout, stderr, exit_code = self._exec.run("ip route show table main")

        if exit_code != 0:
            return ReportSection(
                title="Routing Table",
                checks=[
                    CheckResult(
                        name="ip route show",
                        status=STATUS_FAIL,
                        details=f"Command failed: {stderr.strip()}",
                        is_critical=True,
                        raw_output=stderr,
                    )
                ],
            )

        expected_routes = (
            self.EDGE_EXPECTED_ROUTES if self._role == "edge" else self._inner_routes
        )

        checks: List[CheckResult] = []
        for prefix, dev, via in expected_routes:
            checks.append(self._check_route(stdout, prefix, dev, via))

        return ReportSection(title="Routing Table", checks=checks)

    def _check_route(self, output: str, prefix: str, dev: str, via: str = None) -> CheckResult:
        """بررسی وجود یک مسیر خاص در جدول مسیریابی"""
        # نام check
        if via:
            check_name = f"{prefix} via {via} dev {dev}"
        else:
            check_name = f"{prefix} dev {dev}"

        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            # بررسی prefix
            parts = line.split()
            if not parts:
                continue

            # اولین token باید prefix باشد
            if parts[0] != prefix:
                continue

            # بررسی dev
            if "dev" not in parts:
                continue
            dev_idx = parts.index("dev")
            if dev_idx + 1 >= len(parts):
                continue
            actual_dev = parts[dev_idx + 1]
            if actual_dev != dev:
                continue

            # بررسی via (اگر مشخص شده)
            if via is not None:
                if "via" not in parts:
                    continue
                via_idx = parts.index("via")
                if via_idx + 1 >= len(parts):
                    continue
                actual_via = parts[via_idx + 1]
                if actual_via != via:
                    continue

            # همه شرایط برقرار است
            return CheckResult(
                name=check_name,
                status=STATUS_PASS,
                details="present",
                raw_output=line,
            )

        # مسیر پیدا نشد
        return CheckResult(
            name=check_name,
            status=STATUS_FAIL,
            details=f"Route {check_name} not found in routing table",
            is_critical=True,
            raw_output=output,
        )


class ConnectivityChecker:
    """بررسی اتصال شبکه از طریق ping و TCP"""

    def __init__(
        self,
        executor: CommandExecutor,
        role: str,
        peer_ip: Optional[str] = None,
    ):
        """
        peer_ip: IP گره مقابل (Edge → Inner IP، Inner → Edge IP)
                 اگر None باشد از env/default استفاده می‌شود.
        """
        # IP های پیش‌فرض — هنگام ساخت checker از env خوانده می‌شوند
        # (نه هنگام import) تا side effect در زمان import نداشته باشیم.
        self.DEFAULT_GATEWAY = os.environ.get("DEFAULT_GATEWAY", "192.168.91.62")
        self.DEFAULT_EDGE_IP = os.environ.get("EDGE_IP", "192.168.91.35")
        self.DEFAULT_INNER_IP = os.environ.get("INNER_IP", "192.168.91.36")

        self._exec = executor
        self._role = role
        self._peer_ip = peer_ip or (
            self.DEFAULT_INNER_IP if role == "edge" else self.DEFAULT_EDGE_IP
        )

    def _build_ping_targets(self) -> List[tuple]:
        """
        ساخت لیست ping targets بر اساس role و peer_ip.
        هر entry: (label, ip, warn_on_fail)
        warn_on_fail=True → اگه fail شه WARN برمی‌گردونه نه FAIL
        توجه: 8.8.8.8 حذف شد — وابستگی به DNS/ISP خارجی نامناسب برای محیط lab
        """
        if self._role == "edge":
            return [
                ("Gateway",             self.DEFAULT_GATEWAY,  False),
                ("Inner Node",          self._peer_ip,         False),
                ("Overlay 172.16.1.1",  "172.16.1.1",          False),
                ("KVM 172.16.0.1",      "172.16.0.1",          False),
            ]
        else:
            return [
                ("Gateway",             self.DEFAULT_GATEWAY,  False),
                ("Edge Node",           self._peer_ip,         False),
            ]

    def run(self) -> ReportSection:
        """اجرای تمام تست‌های connectivity"""
        checks: List[CheckResult] = []

        targets = self._build_ping_targets()
        for label, target, warn_on_fail in targets:
            checks.append(self._ping(label, target, warn_on_fail=warn_on_fail))

        if self._role == "edge":
            # بررسی TCP port 5432 به دیتابیس
            checks.append(self._check_tcp_port("DB TCP 172.16.1.2:5432", "172.16.1.2", 5432))
        else:
            # بررسی HTTP port 8000 برای Inner
            checks.append(self._check_port_8000())

        return ReportSection(title="Connectivity", checks=checks)

    def _ping(self, label: str, target: str, count: int = 4, warn_on_fail: bool = False) -> CheckResult:
        """
        اجرای ping -c {count} {target}
        - 0% loss → PASS با details="RTT: Xms, 0% loss"
        - >0% loss → FAIL (یا WARN اگر warn_on_fail=True)
        - command fail → FAIL/WARN (UNREACHABLE)
        warn_on_fail=True برای target هایی که در محیط lab ممکنه unreachable باشن (مثل internet)
        """

        stdout, stderr, exit_code = self._exec.run(f"ping -c {count} {target}", timeout=30)
        fail_status = STATUS_WARN if warn_on_fail else STATUS_FAIL

        if exit_code != 0 and not stdout.strip():
            return CheckResult(
                name=label,
                status=fail_status,
                details="UNREACHABLE" if not warn_on_fail
                        else "Unreachable (expected in lab/isolated environment — NAT masquerade may not be active)",
                is_critical=(not warn_on_fail),
                raw_output=stderr or stdout,
            )

        combined  = stdout + stderr
        loss_m    = _RE_LOSS_PCT.search(combined)
        loss_pct  = int(loss_m.group(1)) if loss_m else 100
        rtt_m     = _RE_RTT_AVG.search(combined)
        rtt_avg   = rtt_m.group(1) if rtt_m else None

        if loss_pct == 0:
            rtt_str = f"RTT: {rtt_avg}ms, " if rtt_avg else ""
            return CheckResult(
                name=label,
                status=STATUS_PASS,
                details=f"{rtt_str}0% loss",
                raw_output=stdout,
            )
        else:
            return CheckResult(
                name=label,
                status=fail_status,
                details=f"{loss_pct}% packet loss"
                        if not warn_on_fail
                        else f"{loss_pct}% packet loss (internet may not be routed in this environment)",
                is_critical=(not warn_on_fail),
                raw_output=stdout,
            )

    def _check_tcp_port(self, label: str, host: str, port: int) -> CheckResult:
        """
        بررسی TCP connectivity با nc -zv {host} {port} -w 5
        - موفق → PASS
        - ناموفق → FAIL
        """
        stdout, stderr, exit_code = self._exec.run(
            f"nc -zv {host} {port} -w 5", timeout=15
        )
        combined = stdout + stderr

        if exit_code == 0:
            return CheckResult(
                name=label,
                status=STATUS_PASS,
                details="open",
                raw_output=combined,
            )
        else:
            return CheckResult(
                name=label,
                status=STATUS_FAIL,
                details=f"Connection refused or timeout to {host}:{port}",
                raw_output=combined,
            )

    def _check_port_8000(self) -> CheckResult:
        """
        بررسی دسترسی به پورت 8000 با curl
        - هر HTTP response (حتی 404) → PASS (نشان‌دهنده دسترسی TCP)
        - connection refused/timeout → FAIL
        """
        target = f"{self._peer_ip}:8000"
        stdout, stderr, exit_code = self._exec.run(
            f'curl -s -o /dev/null -w "%{{http_code}}" http://{target}',
            timeout=15,
        )
        http_code = stdout.strip()

        # اگر curl موفق شد و کد HTTP برگرداند (هر عددی)
        if exit_code == 0 and http_code.isdigit() and int(http_code) > 0:
            return CheckResult(
                name=f"HTTP {target}",
                status=STATUS_PASS,
                details=f"HTTP {http_code} (TCP reachable)",
                raw_output=stdout,
            )
        else:
            error_detail = stderr.strip() or f"curl exit code {exit_code}"
            return CheckResult(
                name=f"HTTP {target}",
                status=STATUS_FAIL,
                details=f"Connection failed: {error_detail}",
                raw_output=stderr,
            )


class DNSChecker:
    """بررسی پیکربندی DNS"""

    DEFAULT_NAMESERVERS = ["192.168.1.58", "192.168.1.100", "192.168.48.206"]
    # backward compat alias
    EXPECTED_NAMESERVERS = DEFAULT_NAMESERVERS

    def __init__(self, executor: CommandExecutor, node_config: Optional[NodeConfig] = None):
        self._exec = executor
        # اگر NodeConfig موجود بود و dns_servers داشت، از آن استفاده کن
        if node_config and node_config.underlay.dns_servers:
            self._expected_ns = node_config.underlay.dns_servers
        else:
            self._expected_ns = list(self.DEFAULT_NAMESERVERS)

    def run(self) -> ReportSection:
        """اجرای تمام بررسی‌های DNS"""
        checks: List[CheckResult] = []
        checks.append(self._check_resolv_conf())
        checks.append(self._check_resolvectl())
        checks.append(self._check_dns_resolution())
        return ReportSection(title="DNS Configuration", checks=checks)

    def _check_resolv_conf(self) -> CheckResult:
        """
        بررسی /etc/resolv.conf برای nameserverهای مورد انتظار
        - همه 3 nameserver موجود → PASS
        - ناقص → WARN با لیست غایب‌ها
        """
        stdout, stderr, exit_code = self._exec.run("cat /etc/resolv.conf")

        if exit_code != 0:
            return CheckResult(
                name="/etc/resolv.conf",
                status=STATUS_FAIL,
                details=f"Cannot read /etc/resolv.conf: {stderr.strip()}",
                raw_output=stderr,
            )

        found = []
        missing = []
        for ns in self._expected_ns:
            if ns in stdout:
                found.append(ns)
            else:
                missing.append(ns)

        total = len(self._expected_ns)
        if not missing:
            return CheckResult(
                name="/etc/resolv.conf",
                status=STATUS_PASS,
                details=f"{total}/{total} nameservers present",
                raw_output=stdout,
            )
        else:
            return CheckResult(
                name="/etc/resolv.conf",
                status=STATUS_WARN,
                details=f"Missing nameservers: {', '.join(missing)} ({len(found)}/{total} present)",
                raw_output=stdout,
            )

    def _check_resolvectl(self) -> CheckResult:
        """
        بررسی resolvectl status
        - اگر DNS servers در خروجی وجود داشت → PASS
        - اگر command fail شد → WARN (ممکن است نصب نباشد)
        """
        stdout, stderr, exit_code = self._exec.run("resolvectl status")

        if exit_code != 0:
            return CheckResult(
                name="resolvectl",
                status=STATUS_WARN,
                details="resolvectl not available or failed",
                raw_output=stderr,
            )

        # بررسی وجود DNS Servers در خروجی
        if "DNS Servers" in stdout or "DNS Server" in stdout:
            return CheckResult(
                name="resolvectl",
                status=STATUS_PASS,
                details="DNS servers configured",
                raw_output=stdout,
            )
        else:
            return CheckResult(
                name="resolvectl",
                status=STATUS_WARN,
                details="No DNS servers found in resolvectl output",
                raw_output=stdout,
            )

    def _check_dns_resolution(self) -> CheckResult:
        """
        تست host google.com 192.168.1.58
        - اگر آدرس IP در خروجی بود → PASS
        - اگر ناموفق بود → FAIL
        """

        stdout, stderr, exit_code = self._exec.run(
            "host google.com 192.168.1.58", timeout=15
        )
        combined = stdout + stderr
        ip_pattern = _RE_IP_ADDR.search(combined)

        if exit_code == 0 and ip_pattern:
            resolved_ip = ip_pattern.group(0)
            return CheckResult(
                name="DNS Resolution google.com",
                status=STATUS_PASS,
                details=f"google.com → {resolved_ip}",
                raw_output=stdout,
            )
        else:
            error_detail = combined.strip() or "No response"
            return CheckResult(
                name="DNS Resolution google.com",
                status=STATUS_FAIL,
                details=f"DNS resolution failed: {error_detail[:100]}",
                raw_output=combined,
            )
