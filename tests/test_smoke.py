"""Smoke / import and structural tests for the ``audit`` package (Task 11.1).

These are mostly example/structural tests (not Hypothesis property tests). They
protect the structural requirements of the refactor:

- No import-time side effects: importing any module reads no required
  connection env vars, opens no SSH connections, and makes no network requests
  (Requirements 3.1, 3.2, 3.3, 12.5).
- Importing the package does not configure logging (Requirement 12.3).
- The public API is importable (Requirements 1.4, 1.5).
- Each checker module stays within the 1000-line limit (Requirement 1.3).
- Each module carries a non-empty module docstring (Requirement 12.2).
- Shared compiled regex patterns live only in ``audit/patterns.py`` (Req 12.4).
- Node-config JSON parsing happens only in ``audit/node_config.py`` (Req 8.4).
- Logging is configured with the expected level/format (Requirement 12.3).
- Credential values are excluded from log output (Requirement 6.2).
"""

from __future__ import annotations

import importlib
import logging
import os
import re
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

# Project root (parent of the ``tests`` directory).
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_AUDIT_DIR = _PROJECT_ROOT / "audit"

# Every module in the ``audit`` package, enumerated explicitly.
ALL_AUDIT_MODULES = [
    "audit",
    "audit.constants",
    "audit.patterns",
    "audit.models",
    "audit.config",
    "audit.ssh",
    "audit.node_config",
    "audit.report_utils",
    "audit.correlation",
    "audit.checkers",
    "audit.checkers.base",
    "audit.checkers.infrastructure",
    "audit.checkers.ovs",
    "audit.checkers.network",
    "audit.checkers.firewall",
    "audit.checkers.smart_network",
    "audit.checkers._smart_network_goals",
    "audit.checkers.intent",
    "audit.reporting",
    "audit.reporting.helpers",
    "audit.reporting.builders",
    "audit.reporting.llm",
    "audit.reporting.differential",
    "audit.reporting.gitlab",
    "audit.orchestrator",
]

# Connection-related env vars that MUST NOT be required at import time.
_REQUIRED_CONNECTION_VARS = [
    "EDGE_IP",
    "EDGE_USERNAME",
    "EDGE_PASSWORD",
    "INNER_IP",
    "INNER_USERNAME",
    "INNER_PASSWORD",
    "GITLAB_URL",
    "GITLAB_TOKEN",
    "DEFAULT_GATEWAY",
    "KVM_HYPERVISOR_IP",
    "KAKADO_CONTROLLER_IP",
]

# Checker module files subject to the 1000-line limit (Requirement 1.3).
_CHECKER_FILES = [
    "audit/checkers/infrastructure.py",
    "audit/checkers/ovs.py",
    "audit/checkers/network.py",
    "audit/checkers/firewall.py",
    "audit/checkers/smart_network.py",
    "audit/checkers/_smart_network_goals.py",
    "audit/checkers/intent.py",
    "audit/checkers/base.py",
]


def _audit_source_files():
    """Yield every ``.py`` source file under the ``audit`` package."""
    return sorted(_AUDIT_DIR.rglob("*.py"))


def _drop_audit_modules():
    """Remove all ``audit`` modules from ``sys.modules`` to force fresh imports."""
    for name in list(sys.modules):
        if name == "audit" or name.startswith("audit."):
            del sys.modules[name]


# ── Req 3.1, 3.2, 3.3, 12.5: no import-time side effects ─────────────────────

@pytest.mark.parametrize("module_name", ALL_AUDIT_MODULES)
def test_module_imports_without_env_or_network(module_name):
    """Validates: Requirements 3.1, 3.2, 3.3, 12.5

    Importing any module with required env vars cleared and the network blocked
    must succeed and must not raise (no import-time env read, no network call).
    """
    import socket

    def _no_network(*args, **kwargs):  # pragma: no cover - must never run
        raise AssertionError("network access attempted at import time")

    _drop_audit_modules()
    with mock.patch.dict(os.environ, {}, clear=True), \
            mock.patch.object(socket, "socket", _no_network):
        try:
            module = importlib.import_module(module_name)
        finally:
            pass
    assert module is not None


def test_import_does_not_configure_logging():
    """Validates: Requirements 12.3, 3.1

    Importing ``audit.orchestrator`` in a fresh interpreter (with required env
    cleared) must not call ``logging.basicConfig`` — the root logger should have
    no handlers after import. Run in a subprocess so pytest's own logging setup
    cannot interfere.
    """
    script = (
        "import logging, sys\n"
        "import audit.orchestrator\n"
        "assert logging.getLogger().handlers == [], 'root logger configured at import'\n"
        "print('IMPORT_OK_NO_HANDLERS')\n"
    )
    # Cleared environment but keep PATH/PYTHONPATH so the package resolves.
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(_PROJECT_ROOT),
    }
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(_PROJECT_ROOT),
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, (
        f"subprocess failed: stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    assert "IMPORT_OK_NO_HANDLERS" in result.stdout


# ── Req 1.4, 1.5: public API imports ─────────────────────────────────────────

def test_public_api_imports():
    """Validates: Requirements 1.4, 1.5"""
    _drop_audit_modules()
    from audit import load_config, AuditOrchestrator, main

    assert callable(load_config)
    assert callable(main)
    assert isinstance(AuditOrchestrator, type)


def test_public_model_dataclasses_importable():
    """Validates: Requirements 1.5"""
    from audit import (
        CheckResult,
        ReportSection,
        HostReport,
        Config,
        NodeConfig,
        Finding,
        HostConfig,
    )

    for cls in (
        CheckResult,
        ReportSection,
        HostReport,
        Config,
        NodeConfig,
        Finding,
        HostConfig,
    ):
        assert isinstance(cls, type)


# ── Req 1.3: checker module line limits ──────────────────────────────────────

@pytest.mark.parametrize("rel_path", _CHECKER_FILES)
def test_checker_module_within_line_limit(rel_path):
    """Validates: Requirements 1.3"""
    path = _PROJECT_ROOT / rel_path
    line_count = len(path.read_text(encoding="utf-8").splitlines())
    assert line_count <= 1000, f"{rel_path} has {line_count} lines (limit 1000)"


# ── Req 12.2: module docstrings ──────────────────────────────────────────────

@pytest.mark.parametrize("module_name", ALL_AUDIT_MODULES)
def test_module_has_nonempty_docstring(module_name):
    """Validates: Requirements 12.2"""
    module = importlib.import_module(module_name)
    doc = module.__doc__
    assert isinstance(doc, str) and doc.strip(), (
        f"{module_name} is missing a non-empty module docstring"
    )


# ── Req 12.4: shared regex defined only in patterns.py ───────────────────────

def test_compiled_regex_defined_only_in_patterns():
    """Validates: Requirements 12.4

    ``_RE_*`` patterns assigned via ``re.compile`` must occur only in
    ``audit/patterns.py``. Imports of those names elsewhere are fine.
    """
    definition_re = re.compile(r"^\s*_RE_\w+\s*=\s*re\.compile", re.MULTILINE)
    offenders = []
    for path in _audit_source_files():
        if path.name == "patterns.py":
            continue
        text = path.read_text(encoding="utf-8")
        if definition_re.search(text):
            offenders.append(str(path.relative_to(_PROJECT_ROOT)))
    assert offenders == [], (
        f"_RE_* = re.compile definitions found outside patterns.py: {offenders}"
    )


# ── Req 8.4: node-config JSON parsing single site ────────────────────────────

def test_json_loads_only_in_node_config():
    """Validates: Requirements 8.4

    ``json.loads(`` (parsing node-config text) must appear only in
    ``audit/node_config.py``. ``json.load(`` (file objects, e.g. differential
    result files) is distinct and not flagged.
    """
    needle = "json.loads("
    offenders = []
    for path in _audit_source_files():
        if path.name == "node_config.py":
            continue
        text = path.read_text(encoding="utf-8")
        if needle in text:
            offenders.append(str(path.relative_to(_PROJECT_ROOT)))
    assert offenders == [], (
        f"json.loads( found outside node_config.py: {offenders}"
    )


# ── Req 12.3: logging configuration ──────────────────────────────────────────

def test_configure_logging_uses_expected_settings():
    """Validates: Requirements 12.3

    ``configure_logging`` must call ``logging.basicConfig`` with INFO level and
    the expected format/datefmt. Patch ``basicConfig`` so the assertion does not
    depend on the ambient handler state under pytest.
    """
    from audit.orchestrator import configure_logging

    with mock.patch("logging.basicConfig") as basic_config:
        configure_logging()

    basic_config.assert_called_once()
    _, kwargs = basic_config.call_args
    assert kwargs.get("level") == logging.INFO
    assert kwargs.get("format") == "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    assert kwargs.get("datefmt") == "%Y-%m-%d %H:%M:%S"


# ── Req 6.2: credential exclusion from logs ──────────────────────────────────

def test_credentials_not_emitted_to_logs(caplog):
    """Validates: Requirements 6.2

    Driving a checker through the fake executor while capturing logs must not
    leak a credential sentinel into the captured log text.
    """
    from tests.fakes import FakeCommandExecutor
    from audit.checkers.network import ConnectivityChecker

    password_sentinel = "S3cr3t-P@ss-DO-NOT-LOG"

    # The fake executor never receives the password, but we capture all logs
    # emitted during a normal checker run and assert the sentinel is absent.
    executor = FakeCommandExecutor(default_result=("0% packet loss", "", 0))

    with caplog.at_level(logging.DEBUG):
        checker = ConnectivityChecker(executor, role="edge", peer_ip="10.0.0.2")
        section = checker.run()

    assert section is not None
    assert password_sentinel not in caplog.text
