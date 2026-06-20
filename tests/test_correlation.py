"""Property tests for the correlation engine (Task 5.2).

Covers three correctness properties of :class:`audit.correlation.CorrelationEngine`
and the shared compiled patterns in :mod:`audit.patterns`:

- Property 6: an all-``PASS`` set of host reports yields no findings.
- Property 7: a single rule raising during evaluation does not prevent the other
  rules from running and contributing their findings (per-rule ``try/except``
  isolation).
- Property 8: the compiled patterns extract the original value embedded in the
  corresponding command-output template (VLAN tag, packet-loss percentage, RTT).

All tests are offline and drive the engine purely from in-memory reports and
node configs (the engine performs no SSH).
"""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from audit.correlation import CorrelationEngine
from audit.models import (
    CheckResult,
    HostReport,
    NodeConfig,
    ReportSection,
)
from audit.patterns import _RE_LOSS_PCT, _RE_OVS_TAG, _RE_RTT_AVG


# ----------------------------------------------------------------------------
# Strategies
# ----------------------------------------------------------------------------

_text = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",)),
    min_size=0,
    max_size=40,
)


def _pass_check_strategy() -> st.SearchStrategy[CheckResult]:
    """A CheckResult whose status is strictly ``PASS``."""
    return st.builds(
        CheckResult,
        name=_text,
        status=st.just("PASS"),
        details=_text,
        is_critical=st.booleans(),
        raw_output=_text,
    )


def _pass_section_strategy() -> st.SearchStrategy[ReportSection]:
    return st.builds(
        ReportSection,
        title=_text,
        checks=st.lists(_pass_check_strategy(), min_size=0, max_size=5),
    )


def _pass_report_strategy() -> st.SearchStrategy[HostReport]:
    return st.builds(
        HostReport,
        host_name=st.text(min_size=1, max_size=20),
        host_ip=st.just("10.0.0.1"),
        timestamp=st.just("2024-01-01T00:00:00"),
        sections=st.lists(_pass_section_strategy(), min_size=0, max_size=4),
    )


# ----------------------------------------------------------------------------
# Property 6
# ----------------------------------------------------------------------------

# Feature: monitor-refactor, Property 6: For any set of host reports in which every `CheckResult` has status `PASS`, `CorrelationEngine.analyze()` returns an empty finding list.
@settings(max_examples=100)
@given(reports=st.lists(_pass_report_strategy(), min_size=0, max_size=4))
def test_all_pass_reports_yield_no_findings(reports):
    """Validates: Requirements 11.4

    With every CheckResult at PASS (and no WARN), no correlation rule appends a
    finding, so analyze() must return an empty list regardless of node configs.
    """
    node_configs = {r.host_name: NodeConfig(node_type="EDGE") for r in reports}
    engine = CorrelationEngine(reports, node_configs)
    assert engine.analyze() == []


# ----------------------------------------------------------------------------
# Property 7
# ----------------------------------------------------------------------------

_RULE_METHOD_NAMES = [
    "_rule_overlay_provisioning_failure",
    "_rule_ovs_configuration_mismatch",
    "_rule_connectivity_failure",
    "_rule_service_failure",
    "_rule_firewall_policy_violation",
    "_rule_inner_agent_unreachable",
]


def _report_with_service_failure() -> HostReport:
    """A report that triggers exactly one finding via _rule_service_failure."""
    return HostReport(
        host_name="edge1",
        host_ip="10.0.0.1",
        timestamp="2024-01-01T00:00:00",
        sections=[
            ReportSection(
                title="Services",
                checks=[
                    CheckResult(
                        name="libvirtd",
                        status="FAIL",
                        details="inactive (dead)",
                    )
                ],
            )
        ],
    )


# Feature: monitor-refactor, Property 7: For any single correlation rule that raises during evaluation, `analyze()` still evaluates the remaining rules and returns the findings they produce.
@settings(max_examples=100)
@given(rule_to_break=st.sampled_from(_RULE_METHOD_NAMES))
def test_rule_isolation_preserves_other_findings(rule_to_break):
    """Validates: Requirements 8.5

    Forcing one rule method to raise must not abort analyze(); the service
    failure finding produced by _rule_service_failure (when it is not the broken
    rule) must still be returned, and analyze() must never raise.
    """
    report = _report_with_service_failure()
    engine = CorrelationEngine([report], {})

    def _boom():
        raise RuntimeError("boom")

    # Override one bound rule method on the instance with a raising stub.
    setattr(engine, rule_to_break, _boom)

    findings = engine.analyze()  # must not raise

    if rule_to_break == "_rule_service_failure":
        # The only finding-producing rule for this report was broken; the
        # remaining rules legitimately produce nothing.
        assert findings == []
    else:
        # The service failure finding from the surviving rule must be present.
        assert len(findings) >= 1
        assert any(
            f.issue_type == "service_failure" and "libvirtd" in f.title
            for f in findings
        )


# ----------------------------------------------------------------------------
# Property 8
# ----------------------------------------------------------------------------

# Feature: monitor-refactor, Property 8: For any integer VLAN tag, integer packet-loss percentage, and float RTT embedded in the corresponding command-output template, the associated compiled pattern extracts the original value.
@settings(max_examples=100)
@given(
    tag=st.integers(min_value=0, max_value=4095),
    pct=st.integers(min_value=0, max_value=100),
    rtt=st.floats(
        min_value=0, max_value=10000, allow_nan=False, allow_infinity=False
    ),
)
def test_patterns_extract_embedded_values(tag, pct, rtt):
    """Validates: Requirements 11.5

    Each compiled pattern must recover the value embedded in its corresponding
    command-output template.
    """
    # VLAN tag — _RE_OVS_TAG matches r'tag\s*:\s*(\d+)'
    tag_template = f"tag: {tag}"
    tag_match = _RE_OVS_TAG.search(tag_template)
    assert tag_match is not None
    assert int(tag_match.group(1)) == tag

    # Packet loss — _RE_LOSS_PCT matches r'(\d+)%\s+packet\s+loss'
    loss_template = f"{pct}% packet loss"
    loss_match = _RE_LOSS_PCT.search(loss_template)
    assert loss_match is not None
    assert int(loss_match.group(1)) == pct

    # RTT average — _RE_RTT_AVG captures the avg field. Compare formatted
    # strings to avoid float-repr equality pitfalls.
    rtt_str = f"{rtt:.3f}"
    rtt_template = f"rtt min/avg/max/mdev = 0.111/{rtt_str}/9.999/1.234 ms"
    rtt_match = _RE_RTT_AVG.search(rtt_template)
    assert rtt_match is not None
    assert rtt_match.group(1) == rtt_str
