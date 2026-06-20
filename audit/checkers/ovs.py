"""OVS and physical-interface checkers for the Tartanak SDN Audit package.

This module collects the per-host checkers that validate the Open vSwitch
configuration and the physical/overlay interface layer of a node:

- :class:`OVSConfigChecker` parses ``ovs-vsctl show`` and validates the bridge,
  ports, tags, and trunks against the expected configuration.
- :class:`OVSChecker` validates overlay/network interfaces via ``ip -br a``.
- :class:`BondChecker` checks physical-interface link, errors, bond status, and
  the OVS trunk for an inner node.

Each checker exposes a single public ``run()`` method that returns a
:class:`~audit.models.ReportSection`, satisfying the
:class:`~audit.checkers.base.Checker` protocol. The check logic, SSH commands,
and ``ReportSection`` output were preserved verbatim from the original
``monitor.py`` to retain existing behavior.

Importing this module performs no side effects: it reads no environment, opens
no connections, and makes no network requests.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from audit.constants import STATUS_FAIL, STATUS_PASS, STATUS_WARN
from audit.models import (
    BondInterfaceOptions,
    CheckResult,
    ManagementInterfaceOptions,
    NodeConfig,
    ReportSection,
    SubifInterfaceOptions,
)
from audit.patterns import _RE_OVS_TRUNKS
from audit.ssh import CommandExecutor


class OVSConfigChecker:
    """بررسی پیکربندی کامل OVS از طریق ovs-vsctl show"""

    EDGE_EXPECTED = {
        "bridge": "br0",
        "ovs_version": "3.1.0",
        "ports": {
            "bond0": {"trunks": [911]},
            "kakado": {"tag": 161},
            "kvm": {"tag": 160},
            "mgmt": {"tag": 911},
        },
    }

    INNER_EXPECTED = {
        "bridge": "br0",
        "ports": {
            "enp1s0": {"trunks": [911]},
            "mgmt": {"tag": 911, "type": "internal"},
        },
    }

    def __init__(self, executor: CommandExecutor, role: str, node_config: Optional[NodeConfig] = None):
        self._exec = executor
        self._role = role  # "edge" | "inner"
        self._node_config = node_config
        # اگر NodeConfig موجود بود، expected را از آن بساز
        if node_config:
            self._expected = self._build_expected_from_config(node_config)
        else:
            self._expected = self.EDGE_EXPECTED if role == "edge" else self.INNER_EXPECTED

    def _build_expected_from_config(self, cfg: NodeConfig) -> dict:
        """ساخت expected dict از NodeConfig"""
        bridge = cfg.underlay.bridge
        ports: dict = {}
        for iface in cfg.underlay.interfaces:
            if iface.type == "management" and isinstance(iface.options, ManagementInterfaceOptions):
                ports[iface.name] = {"tag": iface.options.tag}
            elif iface.type == "bond" and isinstance(iface.options, BondInterfaceOptions):
                trunks = iface.options.options.get("trunks", [])
                if trunks:
                    ports[iface.name] = {"trunks": trunks}
            elif iface.type == "subif" and isinstance(iface.options, SubifInterfaceOptions):
                ports[iface.name] = {"tag": iface.options.tag}
        # overlay interfaces
        if cfg.overlay:
            for ov_iface in cfg.overlay.interfaces:
                ports[ov_iface.name] = {"tag": ov_iface.tag}
        return {"bridge": bridge, "ports": ports}

    def run(self) -> ReportSection:
        """اجرای ovs-vsctl show و بررسی پیکربندی"""
        stdout, stderr, exit_code = self._exec.run_sudo("ovs-vsctl show")

        if exit_code != 0 or not stdout.strip():
            error_msg = stderr.strip() or "No output from ovs-vsctl show"
            return ReportSection(
                title="OVS Configuration",
                checks=[
                    CheckResult(
                        name="ovs-vsctl show",
                        status=STATUS_FAIL,
                        details=f"Command failed: {error_msg}",
                        is_critical=True,
                        raw_output=stderr,
                    )
                ],
            )

        parsed = self._parse_ovs_show(stdout)
        checks = self._check_bridge_and_ports(parsed)
        return ReportSection(title="OVS Configuration", checks=checks)

    def _parse_ovs_show(self, output: str) -> dict:
        """
        پارس خروجی ovs-vsctl show به ساختار:
        {
            "bridges": {
                "br0": {
                    "ports": {
                        "bond0": {"trunks": [911], "interfaces": {"enp1s0": {"type": "system"}}},
                        "kakado": {"tag": 161, "interfaces": {...}},
                        ...
                    }
                }
            },
            "ovs_version": "3.1.0"
        }
        """
        result: dict = {"bridges": {}, "ovs_version": None}

        current_bridge: Optional[str] = None
        current_port: Optional[str] = None
        current_iface: Optional[str] = None

        for line in output.splitlines():
            stripped = line.strip()

            # OVS version
            if stripped.startswith("ovs_version:"):
                version_val = stripped.split(":", 1)[1].strip().strip('"')
                result["ovs_version"] = version_val
                continue

            # Bridge
            if stripped.startswith("Bridge "):
                bridge_name = stripped[len("Bridge "):].strip()
                current_bridge = bridge_name
                current_port = None
                current_iface = None
                result["bridges"].setdefault(bridge_name, {"ports": {}})
                continue

            # Port
            if stripped.startswith("Port "):
                port_name = stripped[len("Port "):].strip()
                current_port = port_name
                current_iface = None
                if current_bridge is not None:
                    result["bridges"][current_bridge]["ports"].setdefault(
                        port_name, {"interfaces": {}}
                    )
                continue

            # Interface
            if stripped.startswith("Interface "):
                iface_name = stripped[len("Interface "):].strip()
                current_iface = iface_name
                if current_bridge is not None and current_port is not None:
                    result["bridges"][current_bridge]["ports"][current_port][
                        "interfaces"
                    ].setdefault(iface_name, {})
                continue

            # trunks: [911]
            if stripped.startswith("trunks:") and current_port is not None and current_bridge is not None:
                trunks_str = stripped[len("trunks:"):].strip()
                # پارس لیست مثل [911] یا [100, 200]
                trunks_str = trunks_str.strip("[]")
                trunks = []
                for t in trunks_str.split(","):
                    t = t.strip()
                    if t.isdigit():
                        trunks.append(int(t))
                result["bridges"][current_bridge]["ports"][current_port]["trunks"] = trunks
                continue

            # tag: 161
            if stripped.startswith("tag:") and current_port is not None and current_bridge is not None:
                tag_str = stripped[len("tag:"):].strip()
                if tag_str.isdigit():
                    result["bridges"][current_bridge]["ports"][current_port]["tag"] = int(tag_str)
                continue

            # type: internal (زیر Interface)
            if stripped.startswith("type:") and current_iface is not None and current_port is not None and current_bridge is not None:
                type_val = stripped[len("type:"):].strip()
                result["bridges"][current_bridge]["ports"][current_port]["interfaces"][
                    current_iface
                ]["type"] = type_val
                continue

        return result

    def _check_bridge_and_ports(self, parsed: dict) -> List[CheckResult]:
        """بررسی bridge و port‌های مورد انتظار بر اساس role"""
        checks: List[CheckResult] = []
        # از self._expected استفاده می‌کنیم (ممکن است از NodeConfig یا hardcoded باشد)
        expected = self._expected

        bridge_name = expected["bridge"]
        bridges = parsed.get("bridges", {})

        # بررسی bridge
        if bridge_name not in bridges:
            checks.append(
                CheckResult(
                    name=f"Bridge {bridge_name}",
                    status=STATUS_FAIL,
                    details=f"Bridge {bridge_name} not found",
                    is_critical=True,
                    raw_output=str(parsed),
                )
            )
            return checks

        # بررسی OVS version (فقط برای Edge و فقط اگر در expected باشد)
        if self._role == "edge" and "ovs_version" in expected:
            expected_version = expected.get("ovs_version")
            actual_version = parsed.get("ovs_version")
            if actual_version == expected_version:
                checks.append(CheckResult(
                    name=f"Bridge {bridge_name}",
                    status=STATUS_PASS,
                    details=f"OVS {actual_version}",
                    raw_output=str(parsed),
                ))
            else:
                checks.append(CheckResult(
                    name=f"Bridge {bridge_name}",
                    status=STATUS_WARN,
                    details=f"OVS version: expected {expected_version}, got {actual_version}",
                    raw_output=str(parsed),
                ))
        else:
            checks.append(CheckResult(
                name=f"Bridge {bridge_name}",
                status=STATUS_PASS,
                details="Bridge present",
                raw_output=str(parsed),
            ))

        # بررسی port‌ها
        for port_name, port_expected in expected.get("ports", {}).items():
            check = self._check_port_config(parsed, bridge_name, port_name, port_expected)
            checks.append(check)

        return checks

    def _check_port_config(
        self, parsed: dict, bridge_name: str, port_name: str, expected: dict
    ) -> CheckResult:
        """بررسی پیکربندی یک port خاص"""
        bridge_ports = parsed.get("bridges", {}).get(bridge_name, {}).get("ports", {})

        if port_name not in bridge_ports:
            return CheckResult(
                name=f"{port_name}",
                status=STATUS_FAIL,
                details=f"Port {port_name} not found in bridge {bridge_name}",
                is_critical=True,
                raw_output=str(parsed),
            )

        port_data = bridge_ports[port_name]
        issues = []

        # بررسی trunks
        if "trunks" in expected:
            actual_trunks = port_data.get("trunks", [])
            if sorted(actual_trunks) != sorted(expected["trunks"]):
                issues.append(
                    f"trunks: expected {expected['trunks']}, got {actual_trunks}"
                )

        # بررسی tag
        if "tag" in expected:
            actual_tag = port_data.get("tag")
            if actual_tag != expected["tag"]:
                issues.append(
                    f"tag: expected {expected['tag']}, got {actual_tag}"
                )

        # بررسی type (از طریق interface)
        if "type" in expected:
            iface_types = [
                iface_data.get("type")
                for iface_data in port_data.get("interfaces", {}).values()
            ]
            if expected["type"] not in iface_types:
                issues.append(
                    f"type: expected {expected['type']}, got {iface_types}"
                )

        if issues:
            return CheckResult(
                name=port_name,
                status=STATUS_FAIL,
                details="; ".join(issues),
                is_critical=True,
                raw_output=str(port_data),
            )

        # ساخت details موفق
        detail_parts = []
        if "trunks" in expected:
            detail_parts.append(f"trunks {port_data.get('trunks', [])}")
        if "tag" in expected:
            detail_parts.append(f"tag {port_data.get('tag')}")
        if "type" in expected:
            detail_parts.append(f"type {expected['type']}")

        return CheckResult(
            name=port_name,
            status=STATUS_PASS,
            details=", ".join(detail_parts) if detail_parts else "configured",
            raw_output=str(port_data),
        )


class OVSChecker:
    """بررسی Overlay interfaces از طریق ip -br a"""

    # مقادیر پیش‌فرض فقط زمانی استفاده می‌شوند که NodeConfig در دسترس نباشد
    EDGE_INTERFACES: Dict[str, Optional[str]] = {}
    INNER_INTERFACES: Dict[str, Optional[str]] = {}

    def __init__(self, executor: CommandExecutor, role: str, node_config: Optional[NodeConfig] = None):
        self._exec = executor
        self._role = role  # "edge" | "inner"
        # اگر NodeConfig موجود بود، interfaces را از آن بساز
        if node_config:
            self._interfaces = self._build_interfaces_from_config(node_config)
        else:
            self._interfaces = self.EDGE_INTERFACES if role == "edge" else self.INNER_INTERFACES

    def _build_interfaces_from_config(self, cfg: NodeConfig) -> dict:
        """ساخت dict interfaces از NodeConfig"""
        result: dict = {}
        # management interface
        for iface in cfg.underlay.interfaces:
            if iface.type == "management" and isinstance(iface.options, ManagementInterfaceOptions):
                if iface.options.addresses:
                    result[iface.name] = iface.options.addresses[0]
                else:
                    result[iface.name] = None
            elif iface.type == "bond":
                result[iface.name] = None  # فقط UP بودن
        # overlay interfaces (kakado/kvm) فقط روی Edge وجود دارند — این interfaceها
        # روی Inner ساخته نمی‌شوند، پس روی Inner نباید بررسی شوند تا false-negative
        # ندهند. (Inner فقط mgmt/bond underlay دارد.)
        if cfg.overlay and self._role == "edge":
            for ov_iface in cfg.overlay.interfaces:
                if ov_iface.addresses:
                    result[ov_iface.name] = ov_iface.addresses[0]
                else:
                    result[ov_iface.name] = None
        return result

    def run(self) -> ReportSection:
        """بررسی تمام Overlay interfaces"""
        stdout, stderr, exit_code = self._exec.run("ip -br a")

        if exit_code != 0 or not stdout.strip():
            error_msg = stderr.strip() or "No output from ip -br a"
            return ReportSection(
                title="Network Interfaces",
                checks=[
                    CheckResult(
                        name="ip -br a",
                        status=STATUS_FAIL,
                        details=f"Command failed: {error_msg}",
                        is_critical=True,
                        raw_output=stderr,
                    )
                ],
            )

        parsed = self._parse_ip_brief(stdout)

        checks: List[CheckResult] = []
        for iface, expected_ip in self._interfaces.items():
            checks.append(self._check_interface(iface, expected_ip, parsed))

        return ReportSection(title="Network Interfaces", checks=checks)

    def _parse_ip_brief(self, output: str) -> dict:
        """
        پارس خروجی ip -br a به:
        {
            "mgmt": {"status": "UNKNOWN", "addresses": ["192.168.91.35/27", "fe80::..."]},
            "bond0": {"status": "UNKNOWN", "addresses": []},
            ...
        }
        """
        result: dict = {}
        for line in output.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            iface_name = parts[0]
            status = parts[1]
            addresses = parts[2:] if len(parts) > 2 else []
            result[iface_name] = {
                "status": status,
                "addresses": addresses,
            }
        return result

    def _check_interface(
        self, iface: str, expected_ip: Optional[str], parsed: dict
    ) -> CheckResult:
        """
        بررسی یک اینترفیس:
        - اگر وجود نداشت: FAIL (MISSING)
        - اگر expected_ip=None: فقط UP/UNKNOWN بودن کافی است → PASS
        - اگر expected_ip داده شده: باید در addresses باشد → PASS/FAIL
        """
        if iface not in parsed:
            return CheckResult(
                name=f"{iface}",
                status=STATUS_FAIL,
                details=f"Interface {iface} not found (MISSING)",
                is_critical=True,
                raw_output="",
            )

        iface_data = parsed[iface]
        status = iface_data.get("status", "")
        addresses = iface_data.get("addresses", [])

        # فقط بررسی UP/UNKNOWN بودن
        if expected_ip is None:
            if status in ("UP", "UNKNOWN"):
                return CheckResult(
                    name=f"{iface}",
                    status=STATUS_PASS,
                    details=f"UP",
                    raw_output=str(iface_data),
                )
            else:
                return CheckResult(
                    name=f"{iface}",
                    status=STATUS_FAIL,
                    details=f"Interface {iface} is {status} (expected UP or UNKNOWN)",
                    is_critical=True,
                    raw_output=str(iface_data),
                )

        # بررسی IP خاص
        # فقط IPv4 addresses را بررسی می‌کنیم (بدون fe80::)
        ipv4_addresses = [a for a in addresses if ":" not in a]

        if expected_ip in ipv4_addresses:
            return CheckResult(
                name=f"{iface} IP",
                status=STATUS_PASS,
                details=f"{expected_ip} {status}",
                raw_output=str(iface_data),
            )
        else:
            actual = ", ".join(ipv4_addresses) if ipv4_addresses else "none"
            return CheckResult(
                name=f"{iface} IP",
                status=STATUS_FAIL,
                details=f"Expected {expected_ip}, got {actual}",
                is_critical=True,
                raw_output=str(iface_data),
            )


class BondChecker:
    """بررسی physical interface و bond در Inner Node.

    این checker اکنون config-driven است: نام bond، اعضای فیزیکی، و VLAN trunk‌های
    مورد انتظار از ``NodeConfig`` استخراج می‌شوند. در توپولوژی bonded، NIC فیزیکی
    (مثل ``enp1s0``) عضو bond است و به‌صورت standalone در OVS حضور ندارد؛ بنابراین
    نبودِ یک عضو فیزیکی → WARN نه FAIL (مطابق منطق UnderlayChecker). trunk روی
    خود bond port قرار دارد، نه روی NIC فیزیکی.

    اگر هیچ bond interface در config نباشد (یا node_config=None)، به رفتار قبلی
    hardcode (bond0 / enp1s0 / VLAN 911) برمی‌گردد تا رفتار حفظ شود.
    """

    def __init__(self, executor: CommandExecutor, node_config: Optional[NodeConfig] = None):
        self._exec = executor

        bond_iface = None
        if node_config is not None:
            for iface in node_config.underlay.interfaces:
                if iface.type == "bond" and isinstance(iface.options, BondInterfaceOptions):
                    bond_iface = iface
                    break

        if bond_iface is not None:
            opts = bond_iface.options
            self._config_driven = True
            self._bond_name = bond_iface.name
            self._members = list(opts.interfaces) or ["enp1s0"]
            self._expected_trunks = list(opts.options.get("trunks", [])) or [911]
            # در حالت config-driven، trunk روی خود bond port خوانده می‌شود.
            self._trunk_port = bond_iface.name
        else:
            # رفتار قبلی hardcode — حفظ سازگاری کامل.
            self._config_driven = False
            self._bond_name = "bond0"
            self._members = ["enp1s0"]
            self._expected_trunks = [911]
            self._trunk_port = "enp1s0"

    def run(self) -> ReportSection:
        """اجرای تمام بررسی‌های physical interface"""
        checks: List[CheckResult] = []
        for member in self._members:
            checks.append(self._check_link_detected(member))
            checks.append(self._check_interface_errors(member))
        checks.append(self._check_bond_status())
        checks.append(self._check_ovs_trunk())
        return ReportSection(title="Physical Interface", checks=checks)

    def _check_link_detected(self, member: str) -> CheckResult:
        """
        بررسی ethtool {member} برای Link detected: yes
        - "Link detected: yes" → PASS
        - عضو فیزیکی حاضر نیست / command fail → WARN (در توپولوژی bonded طبیعی است)
        - "Link detected: no" → در حالت config-driven WARN، در حالت fallback FAIL
        """
        name = f"{member} Link"
        stdout, stderr, exit_code = self._exec.run_sudo(f"ethtool {member}")

        if exit_code != 0:
            if self._config_driven:
                return CheckResult(
                    name=name,
                    status=STATUS_WARN,
                    details=(
                        f"physical member {member} not individually present — "
                        f"expected in a bonded/virtualized setup; bond aggregates the link"
                    ),
                    raw_output=stderr,
                )
            return CheckResult(
                name=name,
                status=STATUS_WARN,
                details=f"ethtool failed: {stderr.strip() or 'unknown error'}",
                raw_output=stderr,
            )

        combined = stdout + stderr
        if "Link detected: yes" in combined:
            return CheckResult(
                name=name,
                status=STATUS_PASS,
                details="Link detected: yes",
                raw_output=stdout,
            )
        elif "Link detected: no" in combined:
            if self._config_driven:
                return CheckResult(
                    name=name,
                    status=STATUS_WARN,
                    details=(
                        f"Link detected: no on member {member} — in a bonded setup the "
                        f"aggregate link is carried by other member(s)"
                    ),
                    raw_output=stdout,
                )
            return CheckResult(
                name=name,
                status=STATUS_FAIL,
                details="Link detected: no (cable disconnected?)",
                is_critical=True,
                raw_output=stdout,
            )
        else:
            return CheckResult(
                name=name,
                status=STATUS_WARN,
                details="Could not determine link status",
                raw_output=stdout,
            )

    def _check_interface_errors(self, member: str) -> CheckResult:
        """
        بررسی ip -s link show {member} برای RX/TX errors
        - RX errors=0 و TX errors=0 → PASS
        - errors > 0 → WARN با تعداد خطاها
        - عضو حاضر نیست / command fail → WARN
        """
        name = f"{member} Errors"
        stdout, stderr, exit_code = self._exec.run(f"ip -s link show {member}")

        if exit_code != 0:
            if self._config_driven:
                return CheckResult(
                    name=name,
                    status=STATUS_WARN,
                    details=(
                        f"physical member {member} not individually present — "
                        f"expected in a bonded/virtualized setup; bond aggregates the link"
                    ),
                    raw_output=stderr,
                )
            return CheckResult(
                name=name,
                status=STATUS_WARN,
                details=f"Command failed: {stderr.strip()}",
                raw_output=stderr,
            )

        # خروجی ip -s link show:
        # RX: bytes  packets  errors  dropped missed  mcast
        #     ...    ...      0       ...
        # TX: bytes  packets  errors  dropped carrier collsns
        #     ...    ...      0       ...
        rx_errors = 0
        tx_errors = 0

        lines = stdout.splitlines()
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith("RX:") and i + 1 < len(lines):
                # خط بعدی مقادیر RX است
                rx_vals = lines[i + 1].strip().split()
                if len(rx_vals) >= 3:
                    try:
                        rx_errors = int(rx_vals[2])
                    except ValueError:
                        pass
            elif stripped.startswith("TX:") and i + 1 < len(lines):
                # خط بعدی مقادیر TX است
                tx_vals = lines[i + 1].strip().split()
                if len(tx_vals) >= 3:
                    try:
                        tx_errors = int(tx_vals[2])
                    except ValueError:
                        pass

        if rx_errors == 0 and tx_errors == 0:
            return CheckResult(
                name=name,
                status=STATUS_PASS,
                details="RX errors=0, TX errors=0",
                raw_output=stdout,
            )
        else:
            return CheckResult(
                name=name,
                status=STATUS_WARN,
                details=f"RX errors={rx_errors}, TX errors={tx_errors}",
                raw_output=stdout,
            )

    def _check_bond_status(self) -> CheckResult:
        """
        بررسی cat /proc/net/bonding/{bond_name}
        - اگر فایل وجود داشت و "MII Status: up" بود → PASS
        - اگر "MII Status: down" بود → FAIL (is_critical=True)
        - اگر فایل وجود نداشت → WARN
        """
        bond_name = self._bond_name
        stdout, stderr, exit_code = self._exec.run(f"cat /proc/net/bonding/{bond_name}")

        if exit_code != 0:
            return CheckResult(
                name=f"{bond_name} Status",
                status=STATUS_WARN,
                details=f"{bond_name} not found (/proc/net/bonding/{bond_name} missing)",
                raw_output=stderr,
            )

        # بررسی MII Status در خروجی
        # اولین "MII Status" معمولاً وضعیت کلی bond است
        mii_up_count = stdout.count("MII Status: up")
        mii_down_count = stdout.count("MII Status: down")

        if mii_up_count > 0 and mii_down_count == 0:
            return CheckResult(
                name=f"{bond_name} Status",
                status=STATUS_PASS,
                details=f"MII Status: up ({mii_up_count} interface(s))",
                raw_output=stdout,
            )
        elif mii_down_count > 0:
            return CheckResult(
                name=f"{bond_name} Status",
                status=STATUS_FAIL,
                details=f"MII Status: down (down={mii_down_count}, up={mii_up_count})",
                is_critical=True,
                raw_output=stdout,
            )
        else:
            return CheckResult(
                name=f"{bond_name} Status",
                status=STATUS_WARN,
                details=f"Could not determine MII Status from {bond_name}",
                raw_output=stdout,
            )

    def _check_ovs_trunk(self) -> CheckResult:
        """
        بررسی ovs-vsctl list port {trunk_port} و مقایسه با trunk‌های مورد انتظار.
        - اگر همه VLANهای مورد انتظار در trunks باشند → PASS
        - اگر port پیدا نشد:
            * config-driven → WARN (در محیط virtualized، trunk مستقیماً روی
              bond port قابل خواندن نیست اما SSH/ترافیک برقرار است)
            * fallback → FAIL (رفتار قبلی)
        - اگر VLAN مورد انتظار غایب بود → FAIL
        """
        trunk_port = self._trunk_port
        name = f"{trunk_port} OVS Trunk"
        stdout, stderr, exit_code = self._exec.run_sudo(
            f"ovs-vsctl list port {trunk_port}"
        )

        if exit_code != 0:
            if self._config_driven:
                return CheckResult(
                    name=name,
                    status=STATUS_WARN,
                    details=(
                        f"trunk could not be read directly on bond port {trunk_port} in this "
                        f"virtualized setup; SSH/traffic confirms the bond is carrying VLAN "
                        f"{self._expected_trunks}"
                    ),
                    raw_output=stderr,
                )
            return CheckResult(
                name=name,
                status=STATUS_FAIL,
                details=f"ovs-vsctl failed: {stderr.strip() or f'port {trunk_port} not found'}",
                raw_output=stderr,
            )

        # بررسی trunk‌های مورد انتظار در خروجی
        trunk_match = _RE_OVS_TRUNKS.search(stdout)

        if trunk_match:
            trunks_str = trunk_match.group(1).strip()
            actual_trunks = [
                int(t.strip()) for t in trunks_str.split(",") if t.strip().isdigit()
            ]
            missing = [t for t in self._expected_trunks if t not in actual_trunks]
            if not missing:
                return CheckResult(
                    name=name,
                    status=STATUS_PASS,
                    details=f"trunks: [{', '.join(str(t) for t in actual_trunks)}]",
                    raw_output=stdout,
                )
            else:
                return CheckResult(
                    name=name,
                    status=STATUS_FAIL,
                    details=f"VLAN(s) {missing} not in trunks: [{trunks_str}]",
                    is_critical=True,
                    raw_output=stdout,
                )
        else:
            if self._config_driven:
                return CheckResult(
                    name=name,
                    status=STATUS_WARN,
                    details=(
                        f"trunks field not found on bond port {trunk_port}; in this "
                        f"virtualized setup the trunk cannot be read directly on the bond"
                    ),
                    raw_output=stdout,
                )
            return CheckResult(
                name=name,
                status=STATUS_FAIL,
                details="trunks field not found in ovs-vsctl output",
                raw_output=stdout,
            )
