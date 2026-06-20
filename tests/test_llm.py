"""Tests for the LLM client (Task: LLM integration).

These tests run fully OFFLINE: the real LLM endpoint is never contacted.
``requests.post`` is replaced with a fake so the tests are deterministic and
fast. They verify the three behaviors that matter for report quality:

1. On a successful LLM response, ``analyze()`` returns the model's text.
2. The request is well-formed: correct URL, Bearer auth header, model name,
   and a prompt that contains the section title + the checks data.
3. When no API key is configured, or every attempt fails, ``analyze()`` falls
   back to the simple PASS/FAIL/WARN tally (so a report is always produced).

Why no live call here: a real LLM is non-deterministic, network-dependent, and
slow — unsuitable for a unit test. Live reachability is validated separately by
running the audit. The fallback path is what keeps the audit working when the
LLM is down, so that is what we pin down with tests.
"""

from __future__ import annotations

from unittest import mock

from audit.reporting.llm import LLMClient


class _FakeResponse:
    """A stand-in for ``requests.Response``."""

    def __init__(self, status_code: int, content: str = "") -> None:
        self.status_code = status_code
        self._content = content
        self.text = content

    def json(self) -> dict:
        return {"choices": [{"message": {"content": self._content}}]}


def _client_with_key() -> LLMClient:
    with mock.patch.dict(
        "os.environ",
        {
            "LLM_API_URL": "https://llm.example/v1/chat/completions",
            "LLM_API_KEY": "test-key-123",
            "LLM_MODEL": "test-model",
        },
        clear=False,
    ):
        return LLMClient()


def test_analyze_returns_model_text_on_success():
    """A 200 response yields the model's analysis text verbatim (stripped)."""
    client = _client_with_key()
    fake = _FakeResponse(200, "  تحلیل نمونه شبکه  ")

    with mock.patch("audit.reporting.llm.requests.post", return_value=fake) as post:
        result = client.analyze("Firewall", "masquerade: PASS\nDNAT: PASS")

    assert result == "تحلیل نمونه شبکه"
    assert post.call_count == 1


def test_analyze_request_is_well_formed():
    """The POST uses the configured URL, Bearer auth, model, and a prompt that
    embeds the section title and the checks data."""
    client = _client_with_key()
    fake = _FakeResponse(200, "ok")

    with mock.patch("audit.reporting.llm.requests.post", return_value=fake) as post:
        client.analyze("Routing Table", "default route: PASS")

    args, kwargs = post.call_args
    # URL is the first positional arg.
    assert args[0] == "https://llm.example/v1/chat/completions"
    assert kwargs["headers"]["Authorization"] == "Bearer test-key-123"
    payload = kwargs["json"]
    assert payload["model"] == "test-model"
    prompt = payload["messages"][0]["content"]
    assert "Routing Table" in prompt
    assert "default route: PASS" in prompt


def test_analyze_falls_back_when_no_api_key():
    """With no API key, analyze() never calls the network and returns the tally."""
    with mock.patch.dict("os.environ", {"LLM_API_KEY": ""}, clear=False):
        client = LLMClient()

    with mock.patch("audit.reporting.llm.requests.post") as post:
        result = client.analyze("Services", "a: PASS\nb: FAIL\nc: WARN\nd: PASS")

    post.assert_not_called()
    # _fallback counts PASS / FAIL / WARN occurrences.
    assert result == "2 مورد موفق، 1 مورد ناموفق، 1 هشدار."


def test_analyze_falls_back_after_repeated_failures():
    """If every attempt errors, analyze() retries MAX_RETRIES times then falls
    back to the tally (so the report is still produced)."""
    client = _client_with_key()

    with mock.patch("audit.reporting.llm.requests.post",
                    side_effect=Exception("connection refused")) as post, \
            mock.patch("audit.reporting.llm.time.sleep") as sleep:
        result = client.analyze("DNS", "resolv: PASS\nlookup: FAIL")

    assert post.call_count == LLMClient.MAX_RETRIES
    # Slept between attempts but not after the last one.
    assert sleep.call_count == LLMClient.MAX_RETRIES - 1
    assert result == "1 مورد موفق، 1 مورد ناموفق، 0 هشدار."


def test_analyze_falls_back_on_non_200_status():
    """A non-200 response is treated as a failure and falls back."""
    client = _client_with_key()
    fake = _FakeResponse(500, "internal error")

    with mock.patch("audit.reporting.llm.requests.post", return_value=fake), \
            mock.patch("audit.reporting.llm.time.sleep"):
        result = client.analyze("OVS", "bridge: PASS")

    assert result == "1 مورد موفق، 0 مورد ناموفق، 0 هشدار."


# ---------------------------------------------------------------------------
# diagnose() — actionable root-cause for a failing check
# ---------------------------------------------------------------------------


def test_diagnose_returns_model_text_on_success():
    """diagnose() returns the model's short Persian root-cause text."""
    client = _client_with_key()
    fake = _FakeResponse(200, "ریشه: قانون masquerade غایب است. اقدام: nft را بررسی کنید.")

    with mock.patch("audit.reporting.llm.requests.post", return_value=fake) as post:
        result = client.diagnose(
            intent="NAT masquerade active",
            status="FAIL",
            details="No masquerade rule found",
            raw_output="table ip nat { chain postrouting { } }",
        )

    assert "ریشه" in result
    assert post.call_count == 1
    # The prompt embeds the intent, status and details.
    prompt = post.call_args.kwargs["json"]["messages"][0]["content"]
    assert "NAT masquerade active" in prompt
    assert "FAIL" in prompt


def test_diagnose_returns_empty_without_api_key():
    """With no key, diagnose() makes no network call and returns empty string
    (so nothing is forced into the report)."""
    with mock.patch.dict("os.environ", {"LLM_API_KEY": ""}, clear=False):
        client = LLMClient()
    with mock.patch("audit.reporting.llm.requests.post") as post:
        result = client.diagnose("X", "FAIL", "details")
    post.assert_not_called()
    assert result == ""


def test_diagnose_returns_empty_on_failure():
    """If the LLM call fails, diagnose() returns empty (never the tally)."""
    client = _client_with_key()
    with mock.patch("audit.reporting.llm.requests.post",
                    side_effect=Exception("boom")), \
            mock.patch("audit.reporting.llm.time.sleep"):
        result = client.diagnose("X", "WARN", "details")
    assert result == ""
