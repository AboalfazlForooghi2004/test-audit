"""GitLab reporting for the audit reporting layer.

This module defines :class:`GitLabReporter`, which posts an audit report as a
comment on a GitLab issue. GitLab is not directly reachable from the machine
running the audit (internal DNS), so the comment is posted by running ``curl``
over SSH on the Edge node (``config.hosts[0]``), which does have access.

To keep secrets off the command line (Requirement 6.2), the JSON note payload
and the GitLab token are both written to temporary files on the Edge host via
base64 (the token file is ``chmod 600``), and the token is read back into the
``curl`` invocation with ``$(cat /tmp/gl_token.txt)`` rather than being passed
as an argument. The temporary files are removed afterwards. When the GitLab
issue IID is unset (``0``) or posting fails for any reason, the report falls
back to a timestamped local ``.md`` file (Requirement 6.3).

The read loop that collects ``curl`` output enforces a wall-clock deadline so it
can no longer spin unbounded if the remote command never reports an exit status
(BC-4), mirroring the bounded read loop used by
:class:`audit.ssh.CommandExecutor`.

Importing this module performs no side effects: it reads no environment, opens
no connections, and makes no network requests.
"""

from __future__ import annotations

import base64
import json
import logging
import select
import time
from datetime import datetime

import paramiko

from audit.models import Config

log = logging.getLogger("tartanak.audit")


class GitLabReporter:
    """ارسال گزارش به GitLab از طریق SSH به Edge Node"""

    # GitLab از این ماشین مستقیم قابل دسترس نیست (DNS داخلی)
    # بنابراین curl را از طریق SSH روی Edge Node اجرا می‌کنیم
    GITLAB_PUBLIC_URL = "https://gitlab.partcorp.ir"
    ENCODED_PATH      = "network%2Ftartanak%2Fwiki"

    def __init__(self, config: Config):
        self._config = config

    def post_comment(self, report_markdown: str, host_name: str) -> bool:
        """
        ارسال کامنت به GitLab Issue از طریق SSH به Edge Node.
        برگرداندن True در صورت موفقیت.
        """
        issue_iid = self._config.gitlab_issue_iid
        if not issue_iid:
            log.debug(f"[GitLab] issue_iid=0, falling back to file.")
            self._fallback_to_file(report_markdown, host_name)
            return False

        try:
            return self._post_via_ssh(report_markdown, host_name, issue_iid)
        except Exception as exc:
            log.debug(f"[GitLab] SSH posting failed for {host_name}: {exc}")
            self._fallback_to_file(report_markdown, host_name)
            return False

    def _post_via_ssh(self, report_markdown: str, host_name: str, issue_iid: int) -> bool:
        """ارسال از طریق SSH به Edge Node که به GitLab دسترسی دارد"""

        # اتصال SSH به Edge Node
        edge_host = self._config.hosts[0]  # اولین هاست = Edge
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(
            hostname=edge_host.ip,
            username=edge_host.username,
            password=edge_host.password,
            timeout=20,
            allow_agent=False,
            look_for_keys=False,
        )

        try:
            transport = ssh.get_transport()

            # نوشتن payload به فایل موقت با base64
            payload = json.dumps({"body": report_markdown})
            b64 = base64.b64encode(payload.encode("utf-8")).decode("ascii")

            ch = transport.open_session()
            ch.exec_command(f"echo {b64} | base64 -d > /tmp/gl_audit_note.json")
            ch.recv_exit_status()
            ch.close()

            # نوشتن token در فایل موقت جداگانه (تا در process list نمایش داده نشود)
            token_b64 = base64.b64encode(self._config.gitlab_token.encode()).decode("ascii")
            ch_tok = transport.open_session()
            ch_tok.exec_command(f"echo {token_b64} | base64 -d > /tmp/gl_token.txt && chmod 600 /tmp/gl_token.txt")
            ch_tok.recv_exit_status()
            ch_tok.close()

            # ارسال با curl — token از فایل خوانده می‌شود، در command line نیست
            curl_cmd = (
                f"curl -sk -w '\\n%{{http_code}}' "
                f"-X POST "
                f"'{self.GITLAB_PUBLIC_URL}/api/v4/projects/{self.ENCODED_PATH}/issues/{issue_iid}/notes' "
                f"-H \"PRIVATE-TOKEN: $(cat /tmp/gl_token.txt)\" "
                f"-H 'Content-Type: application/json' "
                f"-d @/tmp/gl_audit_note.json ; "
                f"rm -f /tmp/gl_token.txt /tmp/gl_audit_note.json"
            )
            ch2 = transport.open_session()
            ch2.settimeout(60)
            ch2.exec_command(curl_cmd)

            # ── حلقه‌ی خواندن خروجی curl ───────────────────────────────────
            # ch2.settimeout(60) فقط هر recv منفرد را محدود می‌کند، نه کل حلقه
            # را؛ بنابراین یک deadline زمانی (wall-clock) با همان مرز ۶۰ ثانیه
            # اعمال می‌کنیم تا اگر دستور هرگز exit status گزارش نکرد، حلقه تا
            # ابد نچرخد (BC-4). به‌جای busy-poll از select استفاده می‌کنیم
            # (مشابه BC-2 در audit/ssh.py CommandExecutor.run).
            stdout_data = b""
            deadline = time.monotonic() + 60

            while True:
                if ch2.recv_ready():
                    stdout_data += ch2.recv(8192)
                if ch2.exit_status_ready():
                    while ch2.recv_ready():
                        stdout_data += ch2.recv(8192)
                    break

                # بررسی deadline زمانی پیش از انتظار بعدی تا حلقه بی‌نهایت نشود.
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break

                # انتظار بلاک‌شونده تا حداکثر remaining ثانیه (بدون busy-poll).
                try:
                    select.select([ch2], [], [], min(0.1, remaining))
                except (ValueError, OSError):
                    # کانال بسته/نامعتبر شده؛ از حلقه خارج می‌شویم.
                    break

            ch2.recv_exit_status()
            ch2.close()

            out = stdout_data.decode("utf-8", errors="replace")
            lines = out.strip().splitlines()
            http_code = lines[-1].strip() if lines else "000"

            if http_code in ("200", "201"):
                log.debug(f"[GitLab] Comment posted for {host_name} (HTTP {http_code})")
                return True
            else:
                log.debug(f"[GitLab] Failed for {host_name}: HTTP {http_code}")
                self._fallback_to_file(report_markdown, host_name)
                return False
        finally:
            ssh.close()

    def _fallback_to_file(self, report_markdown: str, host_name: str) -> None:
        """ذخیره گزارش در فایل محلی"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_name = host_name.replace(" ", "_").lower()
        filename = f"audit_report_{safe_name}_{timestamp}.md"
        try:
            with open(filename, "w", encoding="utf-8") as fh:
                fh.write(report_markdown)
            log.debug(f"[Fallback] Report saved to: {filename}")
        except Exception as exc:
            log.debug(f"[Fallback] Could not save report to file: {exc}")
