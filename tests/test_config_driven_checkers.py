"""Tests for the config-driven behavior of BondChecker, RoutingChecker, and
SmartNetworkChecker._test_inner_vlan_tag.

These checkers were made config-driven so they stop producing false negatives
in a bonded topology, where the physical NIC is a bond member with no standalone
OVS presence, the VLAN trunk lives on the bond port, and the management gateway
comes from the node config rather than a fixed value.

Behavior-preservation rule: when ``node_config`` is ``None`` or lacks the needed
fields, each checker must behave exactly as before (hardcoded
enp1s0/bond0/911/192.168.91.62). All tests run offline via
:class:`tests.fakes.FakeCommandExecutor`.
"""

from __future__ import annotations

from audit.checkers import BondChecker, RoutingChecker, SmartNetworkChecker
from audit.constants import STATUS_FAIL, STATUS_PASS, STATUS_WARN
from audit.models import (
    BondInterfaceOptions,
    InterfaceConfig,
    ManagementInterfaceOptions,
    NodeConfig,
    UnderlayConfig,
)
from tests.fakes import FakeCommandExecutor


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------

def _bonded_inner_config(
    members=("enp1s0", "enp1s1"),
    trunks=(911,),
    mgmt_name="mgmt",
    mgmt_tag=911,
    gateway="192.168.92.1",
) -> NodeConfig:
    """An inner NodeConfig with a bonded data interface (bond0)."""
    return NodeConfig(
        node_type="INNER",
        underlay=UnderlayConfig(
            bridge="br0",
            interfaces=[
                InterfaceConfig(
                    name=mgmt_name,
                    type="management",
                    options=ManagementInterfaceOptions(
                        tag=mgmt_tag,
                        addresses=["192.168.92.4/24"],
                        gateway=gateway,
                    ),
                ),
                InterfaceConfig(
                    name="bond0",
                    type="bond",
                    options=BondInterfaceOptions(
                        interfaces=list(members),
                        type="trunks",
                        options={"trunks": list(trunks)},
                    ),
                ),
            ],
        ),
    )


def _find(checks, name):
    for c in checks:
        if c.name == name:
            return c
    return None


# ----------------------------------------------------------------------------
# BondChecker — config-driven
# ----------------------------------------------------------------------------

def test_bond_checker_config_driven_trunk_pass_on_bond_port():
    """Trunk check reads the bond port (bond0) and passes when VLAN present."""
    executor = FakeCommandExecutor()
    # ethtool / ip link for present member enp1s0
    executor.set_match("ethtool enp1s0", ("Link detected: yes\n", "", 0))
    executor.set_match("ip -s link show enp1s0", ("2: enp1s0:\n    RX:\n 0 0 0\n    TX:\n 0 0 0\n", "", 0))
    executor.set_match("/proc/net/bonding/bond0", ("MII Status: up\n", "", 0))
    # The OVS trunk now lives on the bond port, not enp1s0.
    executor.set_match("ovs-vsctl list port bond0", ("name : bond0\ntrunks: [911]\n", "", 0))

    section = BondChecker(executor, _bonded_inner_config()).run()
    assert section.title == "Physical Interface"

    trunk = _find(section.checks, "bond0 OVS Trunk")
    assert trunk is not None
    assert trunk.status == STATUS_PASS


def test_bond_checker_config_driven_missing_member_is_warn_not_fail():
    """A bond member with no standalone presence yields WARN, never FAIL."""
    executor = FakeCommandExecutor()
    executor.set_match("ethtool enp1s0", ("Link detected: yes\n", "", 0))
    executor.set_match("ip -s link show enp1s0", ("2: enp1s0:\n    RX:\n 0 0 0\n    TX:\n 0 0 0\n", "", 0))
    # enp1s1 is bonded and not individually present → command fails.
    executor.set_match("ethtool enp1s1", ("", "Cannot get device settings", 1))
    executor.set_match("ip -s link show enp1s1", ("", "Device does not exist", 1))
    executor.set_match("/proc/net/bonding/bond0", ("MII Status: up\n", "", 0))
    executor.set_match("ovs-vsctl list port bond0", ("trunks: [911]\n", "", 0))

    section = BondChecker(executor, _bonded_inner_config()).run()

    link = _find(section.checks, "enp1s1 Link")
    errors = _find(section.checks, "enp1s1 Errors")
    assert link is not None and link.status == STATUS_WARN
    assert errors is not None and errors.status == STATUS_WARN
    # And definitely not FAIL anywhere for the missing member.
    assert link.status != STATUS_FAIL
    assert errors.status != STATUS_FAIL


def test_bond_checker_config_driven_missing_bond_port_is_warn():
    """If the bond port can't be read directly, trunk check is WARN not FAIL."""
    executor = FakeCommandExecutor()
    executor.set_match("ethtool enp1s0", ("Link detected: yes\n", "", 0))
    executor.set_match("ip -s link show enp1s0", ("RX:\n 0 0 0\nTX:\n 0 0 0\n", "", 0))
    executor.set_match("/proc/net/bonding/bond0", ("MII Status: up\n", "", 0))
    # bond port not directly readable in the virtualized setup.
    executor.set_match("ovs-vsctl list port bond0", ("", "no row bond0", 1))

    section = BondChecker(executor, _bonded_inner_config(members=("enp1s0",))).run()
    trunk = _find(section.checks, "bond0 OVS Trunk")
    assert trunk is not None
    assert trunk.status == STATUS_WARN


def test_bond_checker_fallback_without_config():
    """node_config=None falls back to enp1s0/bond0/911 behavior."""
    executor = FakeCommandExecutor()
    section = BondChecker(executor, None).run()
    assert section.title == "Physical Interface"
    # Falls back to legacy command set (enp1s0 + bond0).
    assert executor.commands == [
        "ethtool enp1s0",
        "ip -s link show enp1s0",
        "cat /proc/net/bonding/bond0",
        "ovs-vsctl list port enp1s0",
    ]
    # Legacy names preserved.
    assert _find(section.checks, "enp1s0 Link") is not None
    assert _find(section.checks, "enp1s0 OVS Trunk") is not None


# ----------------------------------------------------------------------------
# RoutingChecker — config-driven inner default route
# ----------------------------------------------------------------------------

def test_routing_checker_inner_config_driven_gateway_pass():
    """Inner default route expectation comes from config gateway (not hardcoded)."""
    executor = FakeCommandExecutor()
    executor.set_match(
        "ip route show table main",
        ("default via 192.168.92.1 dev mgmt\n", "", 0),
    )
    cfg = _bonded_inner_config(gateway="192.168.92.1")
    section = RoutingChecker(executor, "inner", cfg).run()

    check = _find(section.checks, "default via 192.168.92.1 dev mgmt")
    assert check is not None
    assert check.status == STATUS_PASS


def test_routing_checker_inner_config_driven_old_hardcoded_gateway_would_fail():
    """The expected route now comes from config; the old hardcoded gateway is gone.

    The routing table only contains the config gateway (192.168.92.1). The old
    hardcoded expectation (192.168.91.62) is not present, so a config-driven
    checker passes while a hardcoded one would have failed.
    """
    executor = FakeCommandExecutor()
    executor.set_match(
        "ip route show table main",
        ("default via 192.168.92.1 dev mgmt\n", "", 0),
    )
    cfg = _bonded_inner_config(gateway="192.168.92.1")
    section = RoutingChecker(executor, "inner", cfg).run()

    # Config-driven check passes for the actual gateway.
    assert _find(section.checks, "default via 192.168.92.1 dev mgmt").status == STATUS_PASS
    # The old hardcoded expectation is not used at all.
    assert _find(section.checks, "default via 192.168.91.62 dev mgmt") is None


def test_routing_checker_inner_fallback_without_config():
    """node_config=None falls back to the hardcoded 192.168.91.62 expectation."""
    executor = FakeCommandExecutor()
    executor.set_match(
        "ip route show table main",
        ("default via 192.168.91.62 dev mgmt\n", "", 0),
    )
    section = RoutingChecker(executor, "inner", None).run()
    check = _find(section.checks, "default via 192.168.91.62 dev mgmt")
    assert check is not None
    assert check.status == STATUS_PASS


# ----------------------------------------------------------------------------
# SmartNetworkChecker._test_inner_vlan_tag — config-driven
# ----------------------------------------------------------------------------

def test_smart_inner_vlan_tag_config_driven_pass():
    """Trunk is matched on the bond port (bond0), mgmt tag from config → PASS."""
    ovs_show = (
        "    Bridge br0\n"
        "        Port mgmt\n"
        "            tag: 911\n"
        "            Interface mgmt\n"
        "                type: internal\n"
        "        Port bond0\n"
        "            trunks: [911]\n"
        "            Interface enp1s0\n"
    )
    executor = FakeCommandExecutor()
    executor.set_match("ovs-vsctl show", (ovs_show, "", 0))

    checker = SmartNetworkChecker(
        executor, "inner", node_config=_bonded_inner_config()
    )
    result = checker._test_inner_vlan_tag()
    assert result.status == STATUS_PASS


def test_smart_inner_vlan_tag_fallback_without_config():
    """node_config=None falls back to mgmt/enp1s0/911 matching."""
    ovs_show = (
        "    Bridge br0\n"
        "        Port mgmt\n"
        "            tag: 911\n"
        "        Port enp1s0\n"
        "            trunks: [911]\n"
    )
    executor = FakeCommandExecutor()
    executor.set_match("ovs-vsctl show", (ovs_show, "", 0))

    checker = SmartNetworkChecker(executor, "inner", node_config=None)
    result = checker._test_inner_vlan_tag()
    assert result.status == STATUS_PASS


# ----------------------------------------------------------------------------
# OVSChecker — overlay interfaces are edge-only
# ----------------------------------------------------------------------------

from audit.checkers import OVSChecker  # noqa: E402
from audit.models import OverlayConfig, OverlayInterface  # noqa: E402


def _config_with_overlay(node_type: str) -> NodeConfig:
    """A NodeConfig that defines kakado/kvm overlay interfaces (as the shared
    config does for both nodes), plus a management interface."""
    return NodeConfig(
        node_type=node_type,
        underlay=UnderlayConfig(
            bridge="br0",
            interfaces=[
                InterfaceConfig(
                    name="mgmt",
                    type="management",
                    options=ManagementInterfaceOptions(
                        tag=911, addresses=["192.168.92.4/27"], gateway="192.168.92.30"
                    ),
                ),
            ],
        ),
        overlay=OverlayConfig(
            interfaces=[
                OverlayInterface(name="kvm", type="kvm", tag=160, addresses=["172.16.0.254/24"]),
                OverlayInterface(name="kakado", type="kakado", tag=161, addresses=["172.16.1.254/24"]),
            ],
        ),
    )


def test_ovs_checker_inner_skips_overlay_interfaces():
    """On the inner role, overlay interfaces (kakado/kvm) must NOT be checked —
    they exist only on the edge, so checking them on inner is a false negative."""
    executor = FakeCommandExecutor()
    # mgmt is present and UP; no kakado/kvm lines at all.
    executor.set_match("ip -br a", ("mgmt UNKNOWN 192.168.92.4/27\nbond0 UP\n", "", 0))

    section = OVSChecker(executor, "inner", _config_with_overlay("INNER")).run()
    names = [c.name for c in section.checks]

    assert not any("kakado" in n for n in names), f"kakado checked on inner: {names}"
    assert not any("kvm" in n for n in names), f"kvm checked on inner: {names}"
    # mgmt is still checked.
    assert any("mgmt" in n for n in names)


def test_ovs_checker_edge_still_checks_overlay_interfaces():
    """On the edge role, overlay interfaces ARE checked (behavior preserved)."""
    executor = FakeCommandExecutor()
    executor.set_match(
        "ip -br a",
        (
            "mgmt UNKNOWN 192.168.92.3/27\n"
            "kvm UNKNOWN 172.16.0.254/24\n"
            "kakado UNKNOWN 172.16.1.254/24\n",
            "",
            0,
        ),
    )

    section = OVSChecker(executor, "edge", _config_with_overlay("EDGE")).run()
    names = [c.name for c in section.checks]

    assert any("kakado" in n for n in names)
    assert any("kvm" in n for n in names)
