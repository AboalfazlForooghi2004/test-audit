"""Property and example tests for ``audit.ssh.CommandExecutor`` (Task 2.4).

Covers:
- Property 13: inactive transport -> non-zero exit code + explanatory message.
- Property 14: stdout/stderr chunks + exit code are returned faithfully.
- Property 15: elevated commands use ``sudo -S -p ''`` and keep the password
  off the command line (sent over the channel instead).
- Example: a never-ready channel hits the wall-clock timeout (Req 5.2).

The fakes back each channel with a real ``os.pipe`` so that the executor's
``select.select([channel], ...)`` sees a real file descriptor.
"""

from __future__ import annotations

import os

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from audit.ssh import CommandExecutor


class FakeChannel:
    """A fake Paramiko channel backed by a real pipe fd for ``select``.

    Serves queued stdout/stderr byte chunks one ``recv`` at a time, then reports
    exit-status-ready. When ``never_ready`` is set, it never produces output and
    never becomes exit-ready, so the executor's wall-clock deadline fires.
    """

    def __init__(self, stdout_chunks=None, stderr_chunks=None, exit_code=0,
                 never_ready=False):
        self._stdout = list(stdout_chunks or [])
        self._stderr = list(stderr_chunks or [])
        self._exit_code = exit_code
        self._never_ready = never_ready
        self.sent = []
        self.executed_command = None
        self.timeout = None
        self.closed = False
        self._r, self._w = os.pipe()
        # Make select see the fd as readable for active channels so the read
        # loop spins quickly; never-ready channels leave the pipe empty so
        # select blocks for the (short) poll interval.
        if not never_ready:
            os.write(self._w, b"x")

    def settimeout(self, t):
        self.timeout = t

    def exec_command(self, command):
        self.executed_command = command

    def send(self, data):
        self.sent.append(data)

    def recv_ready(self):
        return bool(self._stdout)

    def recv(self, n):
        return self._stdout.pop(0) if self._stdout else b""

    def recv_stderr_ready(self):
        return bool(self._stderr)

    def recv_stderr(self, n):
        return self._stderr.pop(0) if self._stderr else b""

    def exit_status_ready(self):
        if self._never_ready:
            return False
        return not self._stdout and not self._stderr

    def recv_exit_status(self):
        return self._exit_code

    def fileno(self):
        return self._r

    def close(self):
        self.closed = True
        for fd in (self._r, self._w):
            try:
                os.close(fd)
            except OSError:
                pass


class FakeTransport:
    """A fake transport that hands out a single prepared channel."""

    def __init__(self, channel):
        self._channel = channel
        self.active = True

    def open_session(self):
        return self._channel


class FakeSSHClientForExec:
    """SSH client double whose ``get_transport`` returns a fake transport."""

    def __init__(self, transport):
        self._transport = transport

    def get_transport(self):
        return self._transport


class NoTransportClient:
    """SSH client double whose transport is not active (returns None)."""

    def get_transport(self):
        return None


@settings(max_examples=100)
@given(command=st.text())
# Feature: monitor-refactor, Property 13: For any command string, when the SSH transport is not active, `CommandExecutor.run()` returns a result with a non-zero exit code and a non-empty explanatory message.
def test_inactive_transport_returns_error(command):
    """Validates: Requirements 5.3"""
    executor = CommandExecutor(NoTransportClient(), password="pw", default_timeout=5)
    stdout, stderr, exit_code = executor.run(command)
    assert exit_code != 0
    assert stderr != ""


@settings(max_examples=100)
@given(
    stdout_chunks=st.lists(st.binary(max_size=16), max_size=8),
    stderr_chunks=st.lists(st.binary(max_size=16), max_size=8),
    exit_code=st.integers(min_value=-256, max_value=256),
)
# Feature: monitor-refactor, Property 14: For any sequence of stdout/stderr byte chunks and any integer exit code, `CommandExecutor.run()` returns the full decoded concatenation of stdout, the full decoded concatenation of stderr, and the exit code unchanged.
def test_command_output_assembly(stdout_chunks, stderr_chunks, exit_code):
    """Validates: Requirements 5.4"""
    channel = FakeChannel(stdout_chunks, stderr_chunks, exit_code)
    executor = CommandExecutor(
        FakeSSHClientForExec(FakeTransport(channel)), password="pw", default_timeout=5
    )
    stdout, stderr, returned_code = executor.run("some-command")

    expected_stdout = b"".join(stdout_chunks).decode("utf-8", errors="replace")
    expected_stderr = b"".join(stderr_chunks).decode("utf-8", errors="replace")
    assert stdout == expected_stdout
    assert stderr == expected_stderr
    assert returned_code == exit_code


@settings(max_examples=100)
@given(
    command=st.text(min_size=1),
    password=st.text(min_size=1),
)
# Feature: monitor-refactor, Property 15: For any command and password, when a command runs with elevated privileges the executor issues it via `sudo -S -p ''` and sends the password over the channel, and the password value never appears in the executed command string.
def test_elevated_command_keeps_password_off_command_line(command, password):
    """Validates: Requirements 5.5"""
    # The password must not coincidentally be part of the user's command so the
    # assertion isolates the executor's own handling.
    assume(password not in command)

    channel = FakeChannel(stdout_chunks=[], stderr_chunks=[], exit_code=0)
    executor = CommandExecutor(
        FakeSSHClientForExec(FakeTransport(channel)),
        password=password,
        default_timeout=5,
    )
    executor.run(command, use_sudo=True)

    # The executor builds exactly `sudo -S -p '' {command}` and sends the
    # password over the channel. Asserting the exact command string proves the
    # password is never placed on the command line by the executor (any literal
    # overlap with the fixed `-S` switch is not a leak).
    assert channel.executed_command == f"sudo -S -p '' {command}"
    assert channel.executed_command.startswith("sudo -S -p ''")
    assert command in channel.executed_command
    assert any(password in sent for sent in channel.sent)


def test_never_ready_channel_times_out():
    """A channel that never becomes ready returns a timeout result.

    Validates: Requirements 5.2
    """
    channel = FakeChannel(never_ready=True)
    executor = CommandExecutor(
        FakeSSHClientForExec(FakeTransport(channel)), password="pw", default_timeout=5
    )
    # Small fractional timeout keeps the test fast while exercising the
    # select-based wait at least once before the deadline fires.
    stdout, stderr, exit_code = executor.run("hang-forever", timeout=0.1)

    assert exit_code != 0
    assert "timed out" in stderr
    assert channel.closed


# ---------------------------------------------------------------------------
# LocalCommandExecutor — runs commands on the local machine
# ---------------------------------------------------------------------------

from audit.ssh import LocalCommandExecutor  # noqa: E402


def test_local_executor_runs_command_and_returns_output():
    """A simple local command returns its stdout and a zero exit code."""
    ex = LocalCommandExecutor()
    stdout, stderr, code = ex.run("echo hello-local")
    assert code == 0
    assert "hello-local" in stdout


def test_local_executor_reports_nonzero_exit():
    """A failing local command surfaces a non-zero exit code."""
    ex = LocalCommandExecutor()
    # `false` exits 1 on every POSIX system.
    _, _, code = ex.run("false")
    assert code != 0


def test_local_executor_missing_command_returns_127():
    """An unknown binary returns 127 (command not found) rather than raising."""
    ex = LocalCommandExecutor()
    _, stderr, code = ex.run("definitely-not-a-real-binary-xyz")
    assert code == 127
    assert "not found" in stderr.lower()


def test_local_executor_timeout():
    """A command that exceeds the timeout returns a timeout result, not a hang."""
    ex = LocalCommandExecutor()
    _, stderr, code = ex.run("sleep 5", timeout=1)
    assert code != 0
    assert "timed out" in stderr.lower()
