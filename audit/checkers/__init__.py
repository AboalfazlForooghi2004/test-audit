"""Checker sub-package for the Tartanak SDN Audit package.

This sub-package holds the unified :class:`~audit.checkers.base.Checker`
protocol and the concrete checker classes, grouped thematically across modules:

- :mod:`audit.checkers.infrastructure` — underlay, ``tta init`` transaction, and
  systemd service checks.
- :mod:`audit.checkers.ovs` — Open vSwitch configuration and physical/bond
  interface checks.
- :mod:`audit.checkers.firewall` — firewall (nftables/iptables) and NAT checks.
- :mod:`audit.checkers.network` — routing, connectivity, and DNS checks.
- :mod:`audit.checkers.smart_network` — functional, intent-based network
  validation.
- :mod:`audit.checkers.intent` — KVM/overlay connectivity and the cross-host
  integration scenario runner.

Every per-host checker exposes a single public ``run() -> ReportSection`` method
(the :class:`Checker` protocol). ``IntegrationScenarioRunner`` is not a per-host
checker: it runs cross-host scenarios via ``run_all()`` after both hosts are
audited.

Importing this package performs no side effects beyond the class-body defaults
already present in the checker modules: it opens no SSH connections and makes no
network requests.
"""

from audit.checkers.base import Checker
from audit.checkers.infrastructure import (
    ServiceChecker,
    TransactionRunner,
    UnderlayChecker,
)
from audit.checkers.firewall import NFTablesChecker
from audit.checkers.intent import (
    IntegrationScenarioRunner,
    KvmConnectivityChecker,
)
from audit.checkers.network import (
    ConnectivityChecker,
    DNSChecker,
    RoutingChecker,
)
from audit.checkers.ovs import (
    BondChecker,
    OVSChecker,
    OVSConfigChecker,
)
from audit.checkers.smart_network import SmartNetworkChecker

__all__ = [
    "Checker",
    "UnderlayChecker",
    "TransactionRunner",
    "ServiceChecker",
    "OVSConfigChecker",
    "OVSChecker",
    "BondChecker",
    "NFTablesChecker",
    "RoutingChecker",
    "ConnectivityChecker",
    "DNSChecker",
    "SmartNetworkChecker",
    "KvmConnectivityChecker",
    "IntegrationScenarioRunner",
]
