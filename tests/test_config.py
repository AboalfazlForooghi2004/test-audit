"""Property tests for ``audit.config.load_config`` (Task 2.2).

Covers Property 18: a missing required environment variable is named in the
error raised by ``load_config()``.
"""

from __future__ import annotations

from unittest import mock

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from audit.config import load_config

# The eight environment variables that ``load_config`` treats as required
# (each read via ``_require_env`` with no default).
REQUIRED_VARS = [
    "EDGE_IP",
    "EDGE_USERNAME",
    "EDGE_PASSWORD",
    "INNER_IP",
    "INNER_USERNAME",
    "INNER_PASSWORD",
    "GITLAB_URL",
    "GITLAB_TOKEN",
]

# Optional variables that have defaults; set them so only the omitted required
# variable can trigger the error.
OPTIONAL_VARS = {
    "GITLAB_PROJECT_ID": "0",
    "GITLAB_ISSUE_IID": "0",
    "SSH_TIMEOUT": "30",
    "COMMAND_TIMEOUT": "120",
}


@settings(max_examples=100)
@given(omitted=st.sampled_from(REQUIRED_VARS))
# Feature: monitor-refactor, Property 18: For any single required environment variable, when that variable is absent (and the others are present) `load_config()` raises an error whose message contains the missing variable's name.
def test_missing_required_env_var_is_named(omitted):
    """Validates: Requirements 3.5"""
    # Build the environment: every required var set except the omitted one,
    # plus all optional vars. Use a context manager (not the monkeypatch
    # fixture) so the environment is reset for each generated example.
    env = {f"{var}": f"value-for-{var}" for var in REQUIRED_VARS if var != omitted}
    env.update(OPTIONAL_VARS)

    # Patch load_dotenv to a no-op so a real .env file cannot repopulate vars,
    # and replace os.environ entirely so the omitted var is truly absent.
    with mock.patch("audit.config.load_dotenv", lambda *a, **k: None), \
            mock.patch.dict("os.environ", env, clear=True):
        with pytest.raises(EnvironmentError) as exc_info:
            load_config()

    assert omitted in str(exc_info.value)
