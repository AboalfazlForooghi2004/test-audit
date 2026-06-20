"""Property and example tests for the orchestrator (Task 9.3).

Covers the three orchestrator correctness properties and two example-test
groups, all driven offline (no live SSH, GitLab, or LLM):

- Property 10: per-checker error isolation in ``_audit_host_with_executor`` — a
  raising checker yields a critical ``CheckResult`` and every other checker
  still runs.
- Property 11: report-builder fallback in ``run()`` Phase 1.6 — if the primary
  (compact) builder raises, the orchestrator falls back to ``ReportBuilder`` and
  still posts output.
- Property 12: SSH cleanup — every opened ``SSHClient`` is disconnected after a
  run finishes normally, after a handled error, or after an interrupt.

Example tests cover per-role checker selection (exact checker type sequence;
``UnderlayChecker`` present iff underlay interfaces exist) and connection retry
(always-fail → exactly 3 attempts then ``connection_error`` set).

The orchestrator's ``run()`` is highly defensive (each phase wraps its work in
``try/except``), so these tests drive it with fakes substituted onto the
orchestrator instance and onto module-level names (``SSHClient``,
``IntegrationScenarioRunner``, ``CorrelationEngine``, ``time.sleep``). Property
11/12 drive the real ``run()`` for fidelity; Property 10 drives
``_audit_host_with_executor`` directly because that is where the per-checker
try/except lives.
"""

from __future__ import annotations

from unittest import mock

from hypothesis import given, settings
from hypothesis import strategies as st

from audit.checkers import (
    BondChecker,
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
    Config,
    HostConfig,
    InterfaceConfig,
    ManagementInterfaceOptions,
    NodeConfig,
    ReportSection,
    UnderlayConfig,
)
from audit.orchestrator import AuditOrchestrator
from tests.fakes import FakeCommandExecutor


# ----------------------------------------------------------------------------
# Test doubles
# ----------------------------------------------------------------------------

class FakeSSHClient:
    """Records connect/disconnect; ``connect()`` always succeeds.

    All instances register themselves on the class-level ``instances`` list so a
    test can inspect every client opened during a run regardless of how many
    hosts the orchestrator iterated.
    """

    instances: list = []

    def __init__(self, host_config, timeout: int = 30) -> None:
        self.host_config = host_config
        self.timeout = timeout
        self.connect_calls = 0
        self.disconnect_calls = 0
        self.connected = False
        FakeSSHClient.instances.append(self)

    def connect(self) -> None:
        self.connect_calls += 1
        self.connected = True

    def disconnect(self) -> None:
        self.disconnect_calls += 1
        self.connected = False

    def get_transport(self):
        return None


class FailingSSHClient:
    """``connect()`` always raises; counts attempts across all instances."""

    connect_count = 0
    error_message = "conn fail"

    def __init__(self, host_config, timeout: int = 30) -> None:
        self.host_config = host_config
        self.timeout = timeout

    def connect(self) -> None:
        FailingSSHClient.connect_count += 1
        raise Exception(FailingSSHClient.error_message)

    def disconnect(self) -> None:
        pass

    def get_transport(self):
        return None


class OKChecker:
    """A checker whose ``run()`` returns a uniquely-titled passing section."""

    def __init__(self, marker: str) -> None:
        self.marker = marker

    def run(self) -> ReportSection:
        return ReportSection(
            title=self.marker,
            checks=[CheckResult(name=self.marker, status="PASS", details="ok")],
        )


class RaisingChecker:
    """A checker whose ``run()`` always raises."""

    def __init__(self, message: str) -> None:
        self.message = message

    def run(self) -> ReportSection:
        raise RuntimeError(self.message)


class FakeReporter:
    """Records ``post_comment`` calls; can be told to raise."""

    def __init__(self, raise_exc: BaseException | None = None) -> None:
        self.calls: list = []
        self._raise_exc = raise_exc

    def post_comment(self, markdown: str, host_name: str) -> bool:
        self.calls.append((markdown, host_name))
        if self._raise_exc is not None:
            raise self._raise_exc
        return True


class FakeCompactBuilder:
    """Primary builder whose ``build`` always raises (forces fallback)."""

    def build(self, report, findings, node_config=None) -> str:
        raise RuntimeError("compact build failed")


class FakeReportBuilder:
    """Fallback builder: records calls and returns a marker markdown string."""

    def __init__(self) -> None:
        self.calls: list = []

    def build(self, report) -> str:
        self.calls.append(report.host_name)
        return f"FALLBACK:{report.host_name}"


class FakeDiffReporter:
    """No-op differential reporter so ``run()`` never touches the filesystem."""

    def load_previous(self):
        return {}

    def generate_diff_section(self, all_reports, previous):
        return None

    def save_results(self, all_reports) -> None:
        pass

    def cleanup_old_files(self) -> None:
        pass


class FakeScenarioRunner:
    """Stand-in for ``IntegrationScenarioRunner``."""

    def __init__(self, *args, **kwargs) -> None:
        pass

    def run_all(self) -> ReportSection:
        return ReportSection(title="Integration Scenarios", checks=[])


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------

def make_host(name: str, role: str) -> HostConfig:
    """A HostConfig with ``node_config_path=None`` so the orchestrator uses a
    default NodeConfig (no NodeConfigLoader / SSH config read)."""
    return HostConfig(
        name=name,
        ip="10.0.0.1" if role == "edge" else "10.0.0.2",
        username="user",
        password="secret",
        role=role,
        node_config_path=None,
    )


def make_config(hosts: list) -> Config:
    return Config(
        hosts=hosts,
        gitlab_url="https://gitlab.example/",
        gitlab_token="token",
        gitlab_project_id=1,
        gitlab_issue_iid=0,
        ssh_timeout=30,
        command_timeout=120,
    )


def node_config_with_underlay() -> NodeConfig:
    return NodeConfig(
        node_type="EDGE",
        underlay=UnderlayConfig(
            bridge="br0",
            interfaces=[
                InterfaceConfig(
                    name="eth0",
                    type="management",
                    options=ManagementInterfaceOptions(
                        tag=10, addresses=["10.0.0.1/24"], gateway="10.0.0.254"
                    ),
                )
            ],
        ),
    )


# ----------------------------------------------------------------------------
# Property 10 — per-checker error isolation
# ----------------------------------------------------------------------------

# Feature: monitor-refactor, Property 10: For any sequence of checkers in which an arbitrary checker raises during `run()`, the orchestrator records a critical `CheckResult` describing the exception and still runs every other checker.
@settings(max_examples=100)
@given(
    flags=st.lists(st.booleans(), min_size=1, max_size=8),
    raise_pos=st.integers(min_value=0, max_value=7),
)
def test_property_10_checker_error_isolation(flags, raise_pos):
    """Validates: Requirements 4.4

    Build a mixed sequence of OK and raising checkers (guaranteeing at least
    one raising checker) and assert ``_audit_host_with_executor`` produces
    exactly one section per checker: a passing section for each OK checker and a
    critical-failure section for each raising checker.
    """
    # Guarantee at least one raising checker.
    flags = list(flags)
    flags[raise_pos % len(flags)] = True

    checkers = []
    ok_markers = []
    for i, is_raising in enumerate(flags):
        if is_raising:
            checkers.append(RaisingChecker(f"boom-{i}"))
        else:
            marker = f"ok-{i}"
            ok_markers.append(marker)
            checkers.append(OKChecker(marker))

    config = make_config([make_host("edge-node", "edge")])
    orch = AuditOrchestrator(config)

    with mock.patch("audit.orchestrator.SSHClient", FakeSSHClient), mock.patch.object(
        AuditOrchestrator, "_get_checkers", return_value=checkers
    ):
        report, executor, node_cfg, ssh = orch._audit_host_with_executor(
            config.hosts[0]
        )

    # Every checker contributes exactly one section.
    assert len(report.sections) == len(checkers)

    # Each OK checker's passing section is present.
    section_titles = [s.title for s in report.sections]
    for marker in ok_markers:
        assert section_titles.count(marker) == 1
        section = next(s for s in report.sections if s.title == marker)
        assert section.checks[0].status == "PASS"

    # Each raising checker produced exactly one critical exception section.
    num_raising = sum(1 for f in flags if f)
    critical_sections = [
        s
        for s in report.sections
        if s.checks
        and s.checks[0].is_critical
        and s.checks[0].details.startswith("Checker raised exception:")
    ]
    assert len(critical_sections) == num_raising
    for s in critical_sections:
        assert s.title == "RaisingChecker"
        assert s.checks[0].status == "FAIL"


# ----------------------------------------------------------------------------
# Property 11 — report-builder fallback
# ----------------------------------------------------------------------------

# Feature: monitor-refactor, Property 11: For any host report, if the primary report builder raises while rendering, the orchestrator falls back to the simpler `ReportBuilder` and still produces report output.
@settings(max_examples=100)
@given(host_name=st.text(min_size=1, max_size=20).filter(lambda s: s.strip() != ""))
def test_property_11_report_builder_fallback(host_name):
    """Validates: Requirements 7.4

    Drive the real ``run()`` with a single host that connects successfully and
    no checkers. The primary compact builder raises while rendering, so the
    orchestrator must fall back to ``ReportBuilder`` and still post output.
    """
    config = make_config([make_host(host_name, "edge")])
    orch = AuditOrchestrator(config)

    fallback_builder = FakeReportBuilder()
    reporter = FakeReporter()
    orch._compact_builder = FakeCompactBuilder()
    orch._report_builder = fallback_builder
    orch._reporter = reporter
    orch._diff_reporter = FakeDiffReporter()

    FakeSSHClient.instances = []
    with mock.patch("audit.orchestrator.SSHClient", FakeSSHClient), mock.patch.object(
        AuditOrchestrator, "_get_checkers", return_value=[]
    ):
        orch.run()

    # Fallback builder rendered the host report.
    assert host_name in fallback_builder.calls
    # The fallback markdown was posted for the host.
    assert (f"FALLBACK:{host_name}", host_name) in reporter.calls


# ----------------------------------------------------------------------------
# Property 12 — SSH cleanup across exit modes
# ----------------------------------------------------------------------------

# Feature: monitor-refactor, Property 12: For any set of SSH clients opened during a run, after the run finishes (normal, error, or interrupted) every opened client is disconnected.
@settings(max_examples=100, deadline=None)
@given(exit_mode=st.sampled_from(["normal", "error", "interrupted"]))
def test_property_12_ssh_cleanup_across_exit_modes(exit_mode):
    """Validates: Requirements 9.1, 9.2, 9.3

    Run the real ``run()`` with two hosts that connect successfully, then verify
    every opened ``FakeSSHClient`` was disconnected — whether the run finishes
    normally, after a handled error during correlation, or after an interrupt
    raised while posting reports.
    """
    config = make_config([make_host("edge-node", "edge"), make_host("inner-node", "inner")])
    orch = AuditOrchestrator(config)

    orch._compact_builder = FakeCompactBuilder()  # forces fallback path
    orch._report_builder = FakeReportBuilder()
    orch._diff_reporter = FakeDiffReporter()

    if exit_mode == "interrupted":
        # KeyboardInterrupt is not caught by run()'s `except Exception`; it
        # propagates through the `finally` cleanup block.
        orch._reporter = FakeReporter(raise_exc=KeyboardInterrupt())
    else:
        orch._reporter = FakeReporter()

    FakeSSHClient.instances = []

    patches = [
        mock.patch("audit.orchestrator.SSHClient", FakeSSHClient),
        mock.patch("audit.orchestrator.IntegrationScenarioRunner", FakeScenarioRunner),
        mock.patch.object(AuditOrchestrator, "_get_checkers", return_value=[]),
    ]
    if exit_mode == "error":
        # A handled error during correlation: connections are already open.
        patches.append(
            mock.patch(
                "audit.orchestrator.CorrelationEngine",
                side_effect=RuntimeError("correlation boom"),
            )
        )

    with patches[0], patches[1], patches[2]:
        cm = patches[3] if exit_mode == "error" else None
        try:
            if cm is not None:
                with cm:
                    orch.run()
            else:
                orch.run()
        except (KeyboardInterrupt, Exception):
            pass

    # Two hosts connected → two clients opened, and every connected client must
    # have been disconnected.
    connected = [c for c in FakeSSHClient.instances if c.connect_calls > 0]
    assert len(connected) == 2
    for client in connected:
        assert client.disconnect_calls >= 1


# ----------------------------------------------------------------------------
# Example tests — per-role checker selection (Requirement 2.5)
# ----------------------------------------------------------------------------

EDGE_SEQUENCE_NO_UNDERLAY = [
    "TransactionRunner",
    "ServiceChecker",
    "OVSConfigChecker",
    "OVSChecker",
    "NFTablesChecker",
    "RoutingChecker",
    "ConnectivityChecker",
    "DNSChecker",
    "KvmConnectivityChecker",
    "SmartNetworkChecker",
]

INNER_SEQUENCE_NO_UNDERLAY = [
    "TransactionRunner",
    "ServiceChecker",
    "OVSConfigChecker",
    "OVSChecker",
    "BondChecker",
    "RoutingChecker",
    "ConnectivityChecker",
    "DNSChecker",
    "SmartNetworkChecker",
]


def _orchestrator_with_both_roles() -> AuditOrchestrator:
    config = make_config(
        [make_host("edge-node", "edge"), make_host("inner-node", "inner")]
    )
    return AuditOrchestrator(config)


def test_edge_checker_sequence_without_underlay():
    orch = _orchestrator_with_both_roles()
    executor = FakeCommandExecutor()
    node_cfg = NodeConfig(node_type="EDGE")  # default underlay has no interfaces

    checkers = orch._get_checkers(executor, "edge", node_cfg)

    assert [type(c).__name__ for c in checkers] == EDGE_SEQUENCE_NO_UNDERLAY
    assert UnderlayChecker not in [type(c) for c in checkers]


def test_edge_checker_sequence_with_underlay():
    orch = _orchestrator_with_both_roles()
    executor = FakeCommandExecutor()
    node_cfg = node_config_with_underlay()

    checkers = orch._get_checkers(executor, "edge", node_cfg)

    expected = list(EDGE_SEQUENCE_NO_UNDERLAY)
    expected.insert(2, "UnderlayChecker")
    assert [type(c).__name__ for c in checkers] == expected
    # UnderlayChecker present and at index 2.
    assert type(checkers[2]) is UnderlayChecker


def test_inner_checker_sequence_without_underlay():
    orch = _orchestrator_with_both_roles()
    executor = FakeCommandExecutor()
    node_cfg = NodeConfig(node_type="INNER")

    checkers = orch._get_checkers(executor, "inner", node_cfg)

    assert [type(c).__name__ for c in checkers] == INNER_SEQUENCE_NO_UNDERLAY
    assert UnderlayChecker not in [type(c) for c in checkers]


def test_inner_checker_sequence_with_underlay():
    orch = _orchestrator_with_both_roles()
    executor = FakeCommandExecutor()
    node_cfg = node_config_with_underlay()

    checkers = orch._get_checkers(executor, "inner", node_cfg)

    expected = list(INNER_SEQUENCE_NO_UNDERLAY)
    expected.insert(2, "UnderlayChecker")
    assert [type(c).__name__ for c in checkers] == expected
    assert type(checkers[2]) is UnderlayChecker


# ----------------------------------------------------------------------------
# Example test — connection retry (Requirement 9.4)
# ----------------------------------------------------------------------------

def test_connection_retry_exhausts_three_attempts():
    """An always-failing connection is retried exactly 3 times, after which the
    report has ``connection_error`` set and the executor/config/ssh are None."""
    config = make_config([make_host("edge-node", "edge")])
    orch = AuditOrchestrator(config)

    FailingSSHClient.connect_count = 0

    with mock.patch("audit.orchestrator.SSHClient", FailingSSHClient), mock.patch(
        "audit.orchestrator.time.sleep", lambda *a, **k: None
    ):
        report, executor, node_cfg, ssh = orch._audit_host_with_executor(
            config.hosts[0]
        )

    assert FailingSSHClient.connect_count == 3
    assert report.connection_error == FailingSSHClient.error_message
    assert (executor, node_cfg, ssh) == (None, None, None)
