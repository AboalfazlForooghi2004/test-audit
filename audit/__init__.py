"""Tartanak SDN Audit package.

This package is the refactored form of the original monolithic ``monitor.py``
audit script. It is organized into cohesive modules grouped by responsibility
(constants, regex patterns, data models, configuration loading, the SSH layer,
node-config parsing, checkers, correlation, reporting, and orchestration).

Importing this package and any of its modules performs no side effects: it reads
no environment variables, opens no SSH connections, and makes no network
requests. Application configuration is built only by explicitly calling
:func:`~audit.config.load_config` from the entry point.

Public API
----------
- Data models (from :mod:`audit.models`): ``CheckResult``, ``ReportSection``,
  ``HostReport``, ``HostConfig``, ``Config``, the node-config dataclasses, and
  ``Finding``.
- :func:`~audit.config.load_config` — build the application ``Config`` from the
  environment.
- :class:`~audit.orchestrator.AuditOrchestrator` — coordinate an audit run.
- :func:`~audit.orchestrator.main` — CLI entry point (also reachable via
  ``python -m audit``).
"""

from audit.config import load_config
from audit.models import (
    BondInterfaceOptions,
    CheckResult,
    Config,
    Finding,
    HostConfig,
    HostReport,
    InterfaceConfig,
    KvmGuest,
    ManagementInterfaceOptions,
    NodeConfig,
    OverlayConfig,
    OverlayInterface,
    PublishRule,
    ReportSection,
    ScenarioResult,
    SubifInterfaceOptions,
    UnderlayConfig,
)
from audit.orchestrator import AuditOrchestrator, main

__all__ = [
    # Configuration
    "load_config",
    # Orchestration / entry point
    "AuditOrchestrator",
    "main",
    # Core data models
    "CheckResult",
    "ReportSection",
    "HostReport",
    "HostConfig",
    "Config",
    "Finding",
    "ScenarioResult",
    # Node-config data models
    "NodeConfig",
    "UnderlayConfig",
    "OverlayConfig",
    "InterfaceConfig",
    "OverlayInterface",
    "ManagementInterfaceOptions",
    "BondInterfaceOptions",
    "SubifInterfaceOptions",
    "KvmGuest",
    "PublishRule",
]
