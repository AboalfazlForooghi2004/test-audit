"""SSH connection and command execution for the Tartanak SDN Audit package.

This module provides the SSH layer used by the rest of the package:

- :class:`SSHClient` manages the lifecycle of a single Paramiko SSH connection
  (connect/disconnect, transport access, and context-manager support) using
  ``AutoAddPolicy`` and the existing connection arguments.
- :class:`CommandExecutor` runs commands over an SSH channel and returns
  ``(stdout, stderr, exit_code)``. Its read loop waits for channel readiness
  without busy-polling and enforces a wall-clock deadline so a command that
  produces no output and never reports an exit status can no longer hang or pin
  a CPU core (BC-2, Requirements 5.1, 5.2).

Importing this module performs no side effects: it reads no environment, opens
no connections, and makes no network requests.
"""

from __future__ import annotations

import select
import shlex
import subprocess
import time
from typing import Any, Optional, Tuple

import paramiko

from audit.models import HostConfig


class SSHClient:
    """مدیریت اتصال SSH با Paramiko"""

    def __init__(self, host_config: HostConfig, timeout: int = 30):
        self._config = host_config
        self._client: Optional[paramiko.SSHClient] = None
        self._timeout = timeout

    def connect(self) -> None:
        """
        اتصال SSH با Paramiko.
        - اگر timeout شود: raise socket.timeout یا paramiko.ssh_exception.NoValidConnectionsError
        - اگر auth fail شود: raise paramiko.AuthenticationException
        - از AutoAddPolicy برای host key استفاده می‌کند
        """
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname=self._config.ip,
            username=self._config.username,
            password=self._config.password,
            timeout=self._timeout,
            allow_agent=False,
            look_for_keys=False,
        )
        self._client = client

    def disconnect(self) -> None:
        """بستن اتصال اگر باز باشد"""
        if self._client is not None:
            self._client.close()
            self._client = None

    def get_transport(self) -> Optional[paramiko.Transport]:
        """برگرداندن transport برای CommandExecutor"""
        if self._client is None:
            return None
        return self._client.get_transport()

    def __enter__(self) -> "SSHClient":
        self.connect()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        self.disconnect()
        return False


class CommandExecutor:
    """اجرای دستورات روی SSH به صورت امن"""

    # حداکثر زمان انتظار برای آماده‌شدن کانال در هر تکرار حلقه (ثانیه).
    # این مقدار باعث می‌شود حلقه به‌جای busy-poll، به صورت بلاک‌شونده
    # منتظر داده/پایان دستور بماند بدون اینکه CPU را اشغال کند.
    _READ_POLL_INTERVAL = 0.1

    def __init__(self, ssh_client: SSHClient, password: str, default_timeout: int = 30):
        self._ssh = ssh_client
        self._password = password
        self._default_timeout = default_timeout

    def run(
        self,
        command: str,
        timeout: Optional[int] = None,
        use_sudo: bool = False,
    ) -> Tuple[str, str, int]:
        effective_timeout = timeout if timeout is not None else self._default_timeout
        transport = self._ssh.get_transport()

        if not transport:
            return "", "SSH transport not active", 1

        channel = transport.open_session()
        channel.settimeout(effective_timeout)

        if use_sudo:
            # استفاده از سوئیچ -S برای خواندن رمز از stdin و خاموش کردن prompt
            # رمز هرگز روی خط فرمان ظاهر نمی‌شود (Req 5.5)
            channel.exec_command(f"sudo -S -p '' {command}")
            # ارسال امن رمز عبور به کانال
            channel.send(self._password + "\n")
        else:
            channel.exec_command(command)

        stdout_bytes = b""
        stderr_bytes = b""

        # ── حلقه‌ی خواندن خروجی ──────────────────────────────────────────────
        # به‌جای busy-poll، با select منتظر آماده‌شدن کانال می‌مانیم و یک
        # deadline زمانی (wall-clock) اعمال می‌کنیم تا دستورهایی که هیچ خروجی
        # و هیچ exit status تولید نمی‌کنند، حلقه را تا ابد اشغال نکنند (BC-2).
        deadline = time.monotonic() + effective_timeout

        while True:
            # ابتدا هر داده‌ی در دسترس را تخلیه می‌کنیم.
            if channel.recv_ready():
                stdout_bytes += channel.recv(4096)
            if channel.recv_stderr_ready():
                stderr_bytes += channel.recv_stderr(4096)

            # اگر دستور تمام شده، بقیه‌ی خروجی را تخلیه و خارج می‌شویم.
            if channel.exit_status_ready():
                while channel.recv_ready():
                    stdout_bytes += channel.recv(4096)
                while channel.recv_stderr_ready():
                    stderr_bytes += channel.recv_stderr(4096)
                break

            # بررسی deadline زمانی پیش از انتظار بعدی (Req 5.2).
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                channel.close()
                timeout_msg = f"Command timed out after {effective_timeout}s"
                if stderr_bytes:
                    stderr = (
                        stderr_bytes.decode("utf-8", errors="replace")
                        + "\n"
                        + timeout_msg
                    )
                else:
                    stderr = timeout_msg
                return (
                    stdout_bytes.decode("utf-8", errors="replace"),
                    stderr,
                    1,
                )

            # انتظار بلاک‌شونده برای آماده‌شدن کانال (بدون busy-poll، Req 5.1).
            # بازه‌ی انتظار را به remaining محدود می‌کنیم تا از deadline عبور نکنیم.
            wait = min(self._READ_POLL_INTERVAL, remaining)
            try:
                select.select([channel], [], [], wait)
            except (ValueError, OSError):
                # کانال بسته/نامعتبر شده؛ از حلقه خارج می‌شویم تا exit status
                # خوانده شود.
                break

        exit_code = channel.recv_exit_status()
        channel.close()

        return (
            stdout_bytes.decode("utf-8", errors="replace"),
            stderr_bytes.decode("utf-8", errors="replace"),
            exit_code,
        )

    def run_sudo(self, command: str, timeout: Optional[int] = None) -> Tuple[str, str, int]:
        return self.run(command, timeout, use_sudo=True)


class LocalCommandExecutor:
    """اجرای دستورات روی همان ماشینی که اسکریپت اجرا می‌شود (نه از طریق SSH).

    این executor همان رابط ``CommandExecutor`` را دارد (``run`` / ``run_sudo`` که
    ``(stdout, stderr, exit_code)`` برمی‌گردانند) اما دستور را به‌صورت محلی با
    ``subprocess`` اجرا می‌کند. برای بررسی‌هایی استفاده می‌شود که باید از دیدِ یک
    کلاینت بیرونی انجام شوند — مثلاً تست عملکردی DNAT که باید از ماشینی خارج از
    Edge/Inner به endpoint عمومی وصل شود (DNAT در زنجیره‌ی prerouting روی ترافیک
    محلیِ خودِ Edge اعمال نمی‌شود، پس تست از روی Edge همیشه شکست می‌خورد).

    وارد کردن این ماژول هیچ side effect ندارد؛ دستور فقط هنگام صدا زدن ``run``
    اجرا می‌شود.
    """

    def __init__(self, default_timeout: int = 30):
        self._default_timeout = default_timeout

    def run(
        self,
        command: str,
        timeout: Optional[int] = None,
        use_sudo: bool = False,
    ) -> Tuple[str, str, int]:
        effective_timeout = timeout if timeout is not None else self._default_timeout
        argv = shlex.split(command)
        if use_sudo:
            argv = ["sudo", "-n", *argv]
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=effective_timeout,
            )
            return proc.stdout, proc.stderr, proc.returncode
        except subprocess.TimeoutExpired:
            return "", f"Command timed out after {effective_timeout}s", 1
        except FileNotFoundError as exc:
            return "", f"Command not found: {exc}", 127
        except Exception as exc:  # pragma: no cover - defensive
            return "", str(exc), 1

    def run_sudo(self, command: str, timeout: Optional[int] = None) -> Tuple[str, str, int]:
        return self.run(command, timeout, use_sudo=True)
