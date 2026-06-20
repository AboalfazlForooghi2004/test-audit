"""Reusable test doubles for the Tartanak SDN Audit test suite.

These fakes let tests drive the audit components without live SSH access:

- :class:`FakeCommandExecutor` mimics ``audit.ssh.CommandExecutor`` by returning
  canned ``(stdout, stderr, exit_code)`` triples and recording issued commands.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple


class FakeCommandExecutor:
    """A stand-in for ``audit.ssh.CommandExecutor``.

    By default every ``run``/``run_sudo`` call returns ``default_result``. A
    specific result can be queued for an exact command via ``set_result`` and
    substring matches via ``set_match``. All issued commands are recorded in
    ``commands`` for assertions.
    """

    def __init__(
        self,
        default_result: Tuple[str, str, int] = ("", "", 0),
    ) -> None:
        self.default_result = default_result
        self._exact: Dict[str, Tuple[str, str, int]] = {}
        self._matches: List[Tuple[str, Tuple[str, str, int]]] = []
        self.commands: List[str] = []

    def set_result(self, command: str, result: Tuple[str, str, int]) -> None:
        """Register a canned result for an exact command string."""
        self._exact[command] = result

    def set_match(self, substring: str, result: Tuple[str, str, int]) -> None:
        """Register a canned result for any command containing ``substring``."""
        self._matches.append((substring, result))

    def _lookup(self, command: str) -> Tuple[str, str, int]:
        if command in self._exact:
            return self._exact[command]
        for substring, result in self._matches:
            if substring in command:
                return result
        return self.default_result

    def run(
        self,
        command: str,
        timeout: Optional[int] = None,
        use_sudo: bool = False,
    ) -> Tuple[str, str, int]:
        self.commands.append(command)
        return self._lookup(command)

    def run_sudo(
        self, command: str, timeout: Optional[int] = None
    ) -> Tuple[str, str, int]:
        return self.run(command, timeout, use_sudo=True)
