"""Tests for the LLM-assisted "smart" network checks.

The SmartNetworkChecker decisions stay deterministic (PASS/FAIL/WARN come from
real command output). The LLM only *adds* a Persian root-cause/next-step
diagnosis to checks that already failed or warned. These tests verify that:

- a diagnosis line is appended to FAIL/WARN checks,
- PASS checks are never touched,
- the check status is never changed by the LLM,
- when no LLM is supplied (or it returns nothing), the report is unchanged,
- an LLM exception never breaks the run.

A fake LLM is used so the tests stay offline and deterministic.
"""

from __future__ import annotations

from audit.checkers.smart_network import SmartNetworkChecker
from tests.fakes import FakeCommandExecutor

_DIAGNOSIS = "ریشه‌ی محتمل: قانون NAT تنظیم نشده. اقدام: nft list ruleset را بررسی کنید."


class _FakeLLM:
    """Records diagnose() calls and returns a fixed diagnosis string."""

    def __init__(self, reply: str = _DIAGNOSIS, raise_exc: bool = False) -> None:
        self.reply = reply
        self.raise_exc = raise_exc
        self.calls = []

    def diagnose(self, intent, status, details, raw_output="") -> str:
        self.calls.append((intent, status, details))
        if self.raise_exc:
            raise RuntimeError("llm down")
        return self.reply


def _edge_executor_all_failing() -> FakeCommandExecutor:
    """An executor that makes the edge smart checks FAIL/WARN (empty ruleset,
    no routes, no overlay IPs)."""
    # default ("", "", 0) → no masquerade, no DNAT, no routes, no overlay IP.
    return FakeCommandExecutor(default_result=("", "", 0))


def test_diagnosis_appended_to_failing_checks():
    llm = _FakeLLM()
    checker = SmartNetworkChecker(
        _edge_executor_all_failing(), "edge", node_config=None, peer_ip="10.0.0.2", llm=llm
    )
    section = checker.run()

    # At least one check failed/warned, and every such check got the diagnosis.
    problem = [c for c in section.checks if c.status in ("FAIL", "WARN")]
    assert problem, "expected some FAIL/WARN checks in this scenario"
    for c in problem:
        assert "🧠 تشخیص هوشمند" in c.details
        assert _DIAGNOSIS in c.details

    # diagnose() was called exactly once per problem check.
    assert len(llm.calls) == len(problem)


def test_pass_checks_are_not_touched():
    llm = _FakeLLM()
    checker = SmartNetworkChecker(
        _edge_executor_all_failing(), "edge", node_config=None, peer_ip="10.0.0.2", llm=llm
    )
    section = checker.run()

    for c in section.checks:
        if c.status == "PASS":
            assert "🧠 تشخیص هوشمند" not in c.details


def test_status_is_never_changed_by_llm():
    """The LLM must not alter any check's status — only its details text."""
    no_llm = SmartNetworkChecker(
        _edge_executor_all_failing(), "edge", node_config=None, peer_ip="10.0.0.2", llm=None
    ).run()
    with_llm = SmartNetworkChecker(
        _edge_executor_all_failing(), "edge", node_config=None, peer_ip="10.0.0.2", llm=_FakeLLM()
    ).run()

    statuses_no = [(c.name, c.status) for c in no_llm.checks]
    statuses_yes = [(c.name, c.status) for c in with_llm.checks]
    assert statuses_no == statuses_yes


def test_no_llm_leaves_report_unchanged():
    checker = SmartNetworkChecker(
        _edge_executor_all_failing(), "edge", node_config=None, peer_ip="10.0.0.2", llm=None
    )
    section = checker.run()
    for c in section.checks:
        assert "🧠 تشخیص هوشمند" not in c.details


def test_llm_exception_does_not_break_run():
    """If diagnose() raises, run() still completes and no diagnosis is added."""
    llm = _FakeLLM(raise_exc=True)
    checker = SmartNetworkChecker(
        _edge_executor_all_failing(), "edge", node_config=None, peer_ip="10.0.0.2", llm=llm
    )
    section = checker.run()  # must not raise
    for c in section.checks:
        assert "🧠 تشخیص هوشمند" not in c.details
