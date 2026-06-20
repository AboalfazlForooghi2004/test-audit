"""Shared checker interface for the Tartanak SDN Audit package.

This module defines the single :class:`Checker` protocol that every concrete
checker in the package implements: a callable ``run()`` that performs its checks
against an injected ``CommandExecutor`` and returns a
:class:`~audit.models.ReportSection`. The protocol replaces the orchestrator's
former ``hasattr(checker, "check")`` branching with a uniform ``checker.run()``
dispatch (BC-3, Requirements 4.1, 4.3).

The protocol is marked ``@runtime_checkable`` so the orchestrator and tests can
verify, with ``isinstance(obj, Checker)``, that an object exposes ``run()``.

Importing this module performs no side effects: it reads no environment, opens
no connections, and makes no network requests.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from audit.models import ReportSection


@runtime_checkable
class Checker(Protocol):
    """Structural interface implemented by every per-host checker.

    A checker collects information from a host (typically via an injected
    ``CommandExecutor``) and summarizes the findings as a single
    :class:`~audit.models.ReportSection`. Implementations expose exactly one
    public method, ``run()``; any helper logic is private to the implementing
    class.
    """

    def run(self) -> ReportSection:
        """Execute the checker's checks and return their report section."""
        ...
