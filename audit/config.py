"""Application configuration loading for the Tartanak SDN Audit package.

This module builds the runtime :class:`~audit.models.Config` from environment
variables. All environment access lives inside :func:`load_config`; importing
this module performs no side effects — it does not call ``load_dotenv()``, does
not read environment variables, and constructs no module-level ``CONFIG``
singleton. Configuration is built only when :func:`load_config` is explicitly
invoked by the entry point or another caller (Requirement 3.1–3.4, BC-1).
"""

from __future__ import annotations

import os

from dotenv import load_dotenv

from audit.models import Config, HostConfig


def _require_env(key: str, default: str = "") -> str:
    """خواندن متغیر محیطی — اگر خالی بود و default نداشت، خطا می‌دهد."""
    val = os.environ.get(key, default)
    if not val:
        raise EnvironmentError(
            f"Environment variable '{key}' is not set. "
            f"Please copy .env.example to .env and fill in the values."
        )
    return val


def load_config() -> Config:
    """Build the application Config from environment variables.

    Reads ``.env`` via ``load_dotenv()``, then constructs the two ``HostConfig``
    entries and the GitLab/SSH settings. Raises ``EnvironmentError`` naming the
    first missing required variable. Invoked only by the entry point or a
    deliberate caller — never at import time.
    """
    load_dotenv()

    edge_ip = _require_env("EDGE_IP")
    edge_username = _require_env("EDGE_USERNAME")
    edge_password = _require_env("EDGE_PASSWORD")

    inner_ip = _require_env("INNER_IP")
    inner_username = _require_env("INNER_USERNAME")
    inner_password = _require_env("INNER_PASSWORD")

    gitlab_url = _require_env("GITLAB_URL")
    gitlab_token = _require_env("GITLAB_TOKEN")
    gitlab_project_id = int(_require_env("GITLAB_PROJECT_ID", "0"))
    gitlab_issue_iid = int(os.environ.get("GITLAB_ISSUE_IID", "0"))

    ssh_timeout = int(os.environ.get("SSH_TIMEOUT", "30"))
    command_timeout = int(os.environ.get("COMMAND_TIMEOUT", "120"))

    return Config(
        hosts=[
            HostConfig(
                name="Edge Node",
                ip=edge_ip,
                username=edge_username,
                password=edge_password,
                role="edge",
                node_config_path="/etc/tta/config",  # مسیر فایل کانفیگ روی Edge
            ),
            HostConfig(
                name="Inner Node",
                ip=inner_ip,
                username=inner_username,
                password=inner_password,
                role="inner",
                node_config_path="/etc/tta/config",  # مسیر فایل کانفیگ روی Inner
            ),
        ],
        gitlab_url=gitlab_url,
        gitlab_token=gitlab_token,
        gitlab_project_id=gitlab_project_id,
        gitlab_issue_iid=gitlab_issue_iid,
        ssh_timeout=ssh_timeout,
        command_timeout=command_timeout,
    )
