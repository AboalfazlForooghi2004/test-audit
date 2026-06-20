"""Real-world correctness regression tests for the audit package.

Each test below targets a confirmed real-world issue from a live audit run and
uses *self-documenting* assertion messages: every assertion explains, in plain
terms, WHY a check is expected to pass or fail. The three issues covered are:

1. DNAT rule-count duplication (the "65 rules" bug): nftables can dump the same
   logical prerouting chain under multiple tables (``table ip nat`` and
   ``table inet nat``), so the same DNAT rules appear in more than one chain
   body. Both ``NFTablesChecker._check_dnat`` (network.py) and
   ``SmartNetworkChecker._test_dnat_port80`` (smart_network.py) must deduplicate
   so each published service is counted/tested exactly once.

2. Bond interface with NO individually-present members: in a bonded/virtualized
   setup the physical members frequently don't exist standalone because the bond
   aggregates them. Since SSH connectivity itself proves the bond is active, this
   must be WARN (non-critical), not a critical FAIL.

3. GitLab comment count: the orchestrator must post exactly TWO comments (Edge +
   Inner per-host reports). The Integration Scenarios report and the
   "Changes Since Last Run" diff report must remain in the saved JSON / used by
   correlation+diff, but must NOT be posted as separate GitLab comments.
"""

from __future__ import annotations

from unittest import mock

from audit.checkers.infrastructure import UnderlayChecker
from audit.checkers.firewall import NFTablesChecker
from audit.checkers.smart_network import SmartNetworkChecker
from audit.models import (
    BondInterfaceOptions,
    Config,
    HostConfig,
    InterfaceConfig,
    NodeConfig,
    ReportSection,
    UnderlayConfig,
)
from audit.orchestrator import AuditOrchestrator
from tests.fakes import FakeCommandExecutor


# A ruleset where the SAME 2 DNAT rules (:80 and :7676) appear in TWO prerouting
# chains under two different tables (``table ip nat`` and ``table inet nat``),
# each rule wrapping a nested ``meta l4proto { tcp, udp }`` brace block. A naive
# checker joins both chain bodies and counts the DNAT lines twice (4, or with
# more tables the "65" the user saw), even though only 2 services are published.
DUPLICATED_PREROUTING_RULESET = """
table ip nat {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr 192.168.92.3 meta l4proto { tcp, udp } th dport 80 dnat to 172.16.1.1:80
        ip daddr 192.168.92.3 meta l4proto { tcp, udp } th dport 7676 dnat to 172.16.1.1:7676
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "mgmt" masquerade
    }
}
table inet nat {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr 192.168.92.3 meta l4proto { tcp, udp } th dport 80 dnat to 172.16.1.1:80
        ip daddr 192.168.92.3 meta l4proto { tcp, udp } th dport 7676 dnat to 172.16.1.1:7676
    }
}
"""


# ---------------------------------------------------------------------------
# FIX 1a — DNAT dedup in network.py (NFTablesChecker._check_dnat)
# ---------------------------------------------------------------------------

def test_network_dnat_dedupes_duplicate_prerouting_chains_across_tables():
    executor = FakeCommandExecutor()
    executor.set_match("nft list ruleset", (DUPLICATED_PREROUTING_RULESET, "", 0))
    section = NFTablesChecker(executor, "edge").run()

    dnat = next((c for c in section.checks if c.name == "NAT prerouting DNAT"), None)
    assert dnat is not None, (
        "the 'NAT prerouting DNAT' check must exist in the firewall section"
    )
    assert dnat.status == "PASS", (
        f"DNAT should PASS with 2 dedup'd rules but got {dnat.status}: {dnat.details}"
    )
    assert "2 DNAT rule(s)" in dnat.details, (
        "duplicate prerouting chains across tables must be deduplicated to 2 rules, "
        f"but details report: {dnat.details}"
    )
    assert "4 DNAT rule(s)" not in dnat.details, (
        "the raw 4 duplicated DNAT lines must NOT be counted; only 2 unique "
        f"services are published, but details report: {dnat.details}"
    )
    assert dnat.details.count("172.16.1.1:80") == 1, (
        "the :80 service must appear exactly once after dedup, not be repeated "
        f"per table, but details report: {dnat.details}"
    )
    assert dnat.details.count("172.16.1.1:7676") == 1, (
        "the :7676 service must appear exactly once after dedup, not be repeated "
        f"per table, but details report: {dnat.details}"
    )


# ---------------------------------------------------------------------------
# FIX 1b — DNAT dedup in smart_network.py (_test_dnat_port80)
# ---------------------------------------------------------------------------

def test_smart_network_dnat_dedupes_and_tests_each_service_once():
    executor = FakeCommandExecutor()
    executor.set_match("nft list ruleset", (DUPLICATED_PREROUTING_RULESET, "", 0))
    # Every `nc` probe to a private target succeeds (default result exit code 0).
    section = SmartNetworkChecker(executor, "edge").run()

    dnat = next((c for c in section.checks if c.name == "DNAT published services"), None)
    assert dnat is not None, (
        "the 'DNAT published services' smart check must exist"
    )
    assert dnat.status == "PASS", (
        f"DNAT should PASS when both dedup'd services respond to nc but got "
        f"{dnat.status}: {dnat.details}"
    )
    assert ("2 rule(s)" in dnat.details or "2 DNAT rule(s)" in dnat.details), (
        "duplicate prerouting chains across tables must dedup to 2 services, "
        f"but details report: {dnat.details}"
    )
    assert "4 rule(s)" not in dnat.details and "4 DNAT rule(s)" not in dnat.details, (
        "the raw 4 duplicated DNAT lines must NOT be counted, only 2 unique "
        f"services exist, but details report: {dnat.details}"
    )
    assert dnat.details.count(":80 → 172.16.1.1:80") == 1, (
        "the :80 service label must appear exactly once (no repetition across "
        f"duplicate tables), but details report: {dnat.details}"
    )
    assert dnat.details.count(":7676 → 172.16.1.1:7676") == 1, (
        "the :7676 service label must appear exactly once (no repetition across "
        f"duplicate tables), but details report: {dnat.details}"
    )

    # Each unique service is probed exactly once: 2 nc commands, not 4.
    nc_cmds = [c for c in executor.commands if c.startswith("nc -zw3")]
    assert len(nc_cmds) == 2, (
        "each published service must be tested with nc exactly once after dedup; "
        f"expected 2 nc probes but ran {len(nc_cmds)}: {nc_cmds}"
    )
    assert sorted(nc_cmds) == sorted(
        ["nc -zw3 172.16.1.1 80", "nc -zw3 172.16.1.1 7676"]
    ), (
        "the two nc probes must target the two unique published services once "
        f"each, but ran: {nc_cmds}"
    )


# ---------------------------------------------------------------------------
# FIX 2 — bond with NO present members → WARN (not critical FAIL)
# ---------------------------------------------------------------------------

def _bond_only_node_config() -> NodeConfig:
    """A NodeConfig with a single bond whose members we will mark all-absent."""
    return NodeConfig(
        node_type="INNER",
        underlay=UnderlayConfig(
            bridge="br0",
            interfaces=[
                InterfaceConfig(
                    name="bond0",
                    type="bond",
                    options=BondInterfaceOptions(
                        interfaces=["enp1s0", "enp1s1"],
                        type="trunks",
                        options={"trunks": [911]},
                    ),
                )
            ],
        ),
    )


def test_bond_with_no_present_members_is_warn_not_fail():
    node_config = _bond_only_node_config()
    executor = FakeCommandExecutor()
    # Every `ip link show <member>` and the trunk OVS lookup fails (exit != 0),
    # so NO bond member is individually present in the system.
    executor.set_match("ip link show", ("", "device not found", 1))
    executor.set_match("ovs-vsctl list port", ("", "no row", 1))

    section = UnderlayChecker(executor, node_config).run()

    redundancy = next(
        (c for c in section.checks if c.name == "bond0 redundancy"), None
    )
    assert redundancy is not None, (
        "the 'bond0 redundancy' summary check must be produced for a bond "
        "interface"
    )
    assert redundancy.status == "WARN", (
        "a fully-bonded interface with no standalone members must be WARN not "
        f"FAIL because SSH connectivity proves the bond is active; got "
        f"{redundancy.status}: {redundancy.details}"
    )
    assert redundancy.is_critical is False, (
        "no-present-members is non-critical: the bond aggregates its members and "
        "live SSH/traffic already confirms it is active, so it must not be a "
        f"critical failure; is_critical={redundancy.is_critical}"
    )


# ---------------------------------------------------------------------------
# FIX 3 — orchestrator posts EXACTLY two GitLab comments (Edge + Inner)
# ---------------------------------------------------------------------------

class _FakeSSHClient:
    """A stand-in SSHClient whose connect() always succeeds."""

    def __init__(self, host_config, timeout: int = 30) -> None:
        self.host_config = host_config
        self.timeout = timeout

    def connect(self) -> None:
        pass

    def disconnect(self) -> None:
        pass

    def get_transport(self):
        return None


class _FakeScenarioRunner:
    """Stand-in IntegrationScenarioRunner returning a populated section."""

    def __init__(self, *args, **kwargs) -> None:
        pass

    def run_all(self) -> ReportSection:
        from audit.models import CheckResult

        return ReportSection(
            title="Integration Scenarios",
            checks=[CheckResult(name="scenario", status="PASS", details="ok")],
        )


class _FakeDiffReporter:
    """Diff reporter that returns a non-empty diff section but never posts."""

    def load_previous(self):
        return {}

    def generate_diff_section(self, all_reports, previous):
        from audit.models import CheckResult

        return ReportSection(
            title="Changes Since Last Run",
            checks=[CheckResult(name="changed", status="WARN", details="diff")],
        )

    def save_results(self, all_reports) -> None:
        self.saved = all_reports

    def cleanup_old_files(self) -> None:
        pass


class _FakeReporter:
    """Records every post_comment call so we can count GitLab comments."""

    def __init__(self) -> None:
        self.calls: list = []

    def post_comment(self, markdown: str, host_name: str) -> bool:
        self.calls.append((markdown, host_name))
        return True


class _FakeBuilder:
    """Builder returning marker markdown for any report."""

    def build(self, report, *args, **kwargs) -> str:
        return f"MD:{report.host_name}"


def _make_host(name: str, role: str) -> HostConfig:
    return HostConfig(
        name=name,
        ip="10.0.0.1" if role == "edge" else "10.0.0.2",
        username="user",
        password="secret",
        role=role,
        node_config_path=None,
    )


def test_orchestrator_posts_exactly_two_comments_edge_and_inner():
    edge = _make_host("Edge Node", "edge")
    inner = _make_host("Inner Node", "inner")
    config = Config(
        hosts=[edge, inner],
        gitlab_url="https://gitlab.example/",
        gitlab_token="token",
        gitlab_project_id=1,
        gitlab_issue_iid=0,
        ssh_timeout=30,
        command_timeout=120,
    )
    orch = AuditOrchestrator(config)

    reporter = _FakeReporter()
    orch._reporter = reporter
    orch._compact_builder = _FakeBuilder()
    orch._report_builder = _FakeBuilder()
    orch._diff_reporter = _FakeDiffReporter()

    with mock.patch("audit.orchestrator.SSHClient", _FakeSSHClient), mock.patch(
        "audit.orchestrator.IntegrationScenarioRunner", _FakeScenarioRunner
    ), mock.patch.object(AuditOrchestrator, "_get_checkers", return_value=[]):
        orch.run()

    posted_hosts = [host_name for _, host_name in reporter.calls]
    assert len(reporter.calls) == 2, (
        "only Edge and Inner reports should be posted to GitLab; integration & "
        f"diff stay in JSON, so exactly 2 post_comment calls expected but got "
        f"{len(reporter.calls)}: {posted_hosts}"
    )
    assert set(posted_hosts) == {"Edge Node", "Inner Node"}, (
        "the two posted comments must be the Edge and Inner per-host reports, "
        f"not Integration Scenarios or Changes Since Last Run; got: {posted_hosts}"
    )
    assert "Integration Scenarios" not in posted_hosts, (
        "Integration Scenarios must NOT be posted as a separate GitLab comment "
        "(it stays in the saved JSON only)"
    )
    assert "Changes Since Last Run" not in posted_hosts, (
        "the diff report must NOT be posted as a separate GitLab comment "
        "(it stays in the saved JSON only)"
    )
