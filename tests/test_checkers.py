"""Property and example tests for the checker interface (Task 4.6).

Covers:
- Property 9: every per-host checker class exposes a callable ``run()`` that
  returns a :class:`~audit.models.ReportSection` when executed against a
  ``CommandExecutor`` test double.
- Example tests asserting each representative checker issues the exact set /
  sequence of commands expected for a given role/config (Requirements 2.1,
  11.6).

All tests drive the checkers through :class:`tests.fakes.FakeCommandExecutor`,
so no live SSH is required. ``IntegrationScenarioRunner`` is intentionally
excluded from Property 9: it is a cross-host scenario runner (``run_all()`` with
two executors), not a per-host ``Checker``.
"""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from audit.checkers import (
    BondChecker,
    Checker,
    ConnectivityChecker,
    DNSChecker,
    KvmConnectivityChecker,
    NFTablesChecker,
    OVSChecker,
    OVSConfigChecker,
    RoutingChecker,
    ServiceChecker,
    SmartNetworkChecker,
    TransactionRunner,
    UnderlayChecker,
)
from audit.models import (
    CheckResult,
    InterfaceConfig,
    ManagementInterfaceOptions,
    NodeConfig,
    OverlayConfig,
    OverlayInterface,
    ReportSection,
    UnderlayConfig,
)
from tests.fakes import FakeCommandExecutor


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------

def make_node_config() -> NodeConfig:
    """A small but representative NodeConfig exercising underlay + overlay."""
    return NodeConfig(
        node_type="EDGE",
        port=8000,
        underlay=UnderlayConfig(
            bridge="br0",
            interfaces=[
                InterfaceConfig(
                    name="mgmt",
                    type="management",
                    options=ManagementInterfaceOptions(
                        tag=911,
                        addresses=["192.168.91.35/27"],
                        gateway="192.168.91.62",
                    ),
                ),
            ],
            dns_servers=["192.168.1.58"],
        ),
        overlay=OverlayConfig(
            interfaces=[
                OverlayInterface(
                    name="kvm", type="kvm", tag=160, addresses=["172.16.0.254/24"]
                ),
                OverlayInterface(
                    name="kakado", type="kakado", tag=161, addresses=["172.16.1.254/24"]
                ),
            ],
        ),
    )


# Registry of (name, factory) for every per-host Checker. Each factory accepts
# the executor, a sampled role, and an optional NodeConfig and returns a checker
# instance with sensible default arguments. Checkers that genuinely require a
# NodeConfig synthesize one when none is supplied.
CHECKER_FACTORIES = [
    ("UnderlayChecker", lambda ex, role, nc: UnderlayChecker(ex, nc or make_node_config())),
    ("TransactionRunner", lambda ex, role, nc: TransactionRunner(ex)),
    ("ServiceChecker", lambda ex, role, nc: ServiceChecker(ex, role)),
    ("OVSConfigChecker", lambda ex, role, nc: OVSConfigChecker(ex, role, nc)),
    ("OVSChecker", lambda ex, role, nc: OVSChecker(ex, role, nc)),
    ("BondChecker", lambda ex, role, nc: BondChecker(ex)),
    ("NFTablesChecker", lambda ex, role, nc: NFTablesChecker(ex, role)),
    ("RoutingChecker", lambda ex, role, nc: RoutingChecker(ex, role)),
    ("ConnectivityChecker", lambda ex, role, nc: ConnectivityChecker(ex, role)),
    ("DNSChecker", lambda ex, role, nc: DNSChecker(ex, nc)),
    ("SmartNetworkChecker", lambda ex, role, nc: SmartNetworkChecker(ex, role, nc)),
    ("KvmConnectivityChecker", lambda ex, role, nc: KvmConnectivityChecker(ex, nc)),
]


# ----------------------------------------------------------------------------
# Property 9
# ----------------------------------------------------------------------------

@settings(max_examples=100)
@given(
    idx=st.integers(min_value=0, max_value=len(CHECKER_FACTORIES) - 1),
    role=st.sampled_from(["edge", "inner"]),
    use_canned=st.booleans(),
    pass_config=st.booleans(),
)
# Feature: monitor-refactor, Property 9: For any checker class in the package, it exposes a callable `run()` that returns a `ReportSection` when executed against a `CommandExecutor` test double.
def test_property_9_checkers_expose_run_returning_report_section(
    idx, role, use_canned, pass_config
):
    """Validates: Requirements 4.1, 4.3, 2.1"""
    name, factory = CHECKER_FACTORIES[idx]

    # Two canned-output variants: the empty default and a benign multi-line
    # payload. Either way run() must complete and return a ReportSection.
    if use_canned:
        default = (
            "line one\n0% packet loss\nrtt min/avg/max/mdev = 1.0/2.0/3.0/0.5 ms",
            "",
            0,
        )
    else:
        default = ("", "", 0)

    executor = FakeCommandExecutor(default_result=default)
    node_config = make_node_config() if pass_config else None
    checker = factory(executor, role, node_config)

    # (a) The instance satisfies the runtime-checkable Checker protocol and
    #     exposes a callable run().
    assert isinstance(checker, Checker), f"{name} is not a Checker"
    assert callable(checker.run), f"{name}.run is not callable"

    # (b) run() returns a ReportSection whose checks are a list of CheckResult.
    section = checker.run()
    assert isinstance(section, ReportSection), f"{name}.run() did not return a ReportSection"
    assert isinstance(section.title, str) and section.title
    assert isinstance(section.checks, list)
    for check in section.checks:
        assert isinstance(check, CheckResult), (
            f"{name}.run() produced a non-CheckResult entry"
        )


# ----------------------------------------------------------------------------
# Example tests: exact command sets per checker (Requirements 2.1, 11.6)
# ----------------------------------------------------------------------------

def test_service_checker_inner_command_set():
    """Inner ServiceChecker checks both services then the SSH port."""
    executor = FakeCommandExecutor()
    ServiceChecker(executor, "inner").run()
    assert executor.commands == [
        "systemctl is-active openvswitch-switch",
        "systemctl is-active ssh",
        "ss -tulpn",
    ]


def test_service_checker_edge_command_set():
    """Edge ServiceChecker checks only libvirtd and never inspects the SSH port."""
    executor = FakeCommandExecutor()
    ServiceChecker(executor, "edge").run()
    assert executor.commands == ["systemctl is-active libvirtd"]


def test_routing_checker_inner_command_set():
    """RoutingChecker reads the main routing table exactly once."""
    executor = FakeCommandExecutor()
    RoutingChecker(executor, "inner").run()
    assert executor.commands == ["ip route show table main"]


def test_bond_checker_command_set():
    """BondChecker issues link, error, bond-status, and OVS-trunk commands."""
    executor = FakeCommandExecutor()
    BondChecker(executor).run()
    assert executor.commands == [
        "ethtool enp1s0",
        "ip -s link show enp1s0",
        "cat /proc/net/bonding/bond0",
        "ovs-vsctl list port enp1s0",
    ]


def test_dns_checker_command_set():
    """DNSChecker reads resolv.conf, resolvectl status, then resolves a name."""
    executor = FakeCommandExecutor()
    DNSChecker(executor).run()
    assert executor.commands == [
        "cat /etc/resolv.conf",
        "resolvectl status",
        "host google.com 192.168.1.58",
    ]
