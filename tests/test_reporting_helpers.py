"""Property tests for the reporting helpers (Task 7.2).

Covers Property 17: the shared raw-output truncation helper never exceeds the
configured length limit, and inputs already within the limit are returned
unchanged.
"""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from audit.reporting.helpers import truncate_raw_output

_TRUNCATION_SUFFIX = "\n[... truncated]"


@settings(max_examples=100)
@given(
    text=st.text(max_size=4000),
    limit=st.integers(min_value=1, max_value=2000),
)
# Feature: monitor-refactor, Property 17: For any raw command-output string, the raw-output block produced by the shared truncation helper does not exceed the existing length limit, and inputs already within the limit are returned unchanged.
def test_truncate_raw_output_respects_limit(text, limit):
    """Validates: Requirements 6.4"""
    result = truncate_raw_output(text, limit)

    if len(text) <= limit:
        # Inputs within the limit are returned unchanged.
        assert result == text
    else:
        # Longer inputs are truncated to exactly the first ``limit`` characters
        # plus the fixed truncation marker.
        assert result == text[:limit] + _TRUNCATION_SUFFIX
        # The retained content (before the marker) never exceeds the limit.
        assert len(result) - len(_TRUNCATION_SUFFIX) <= limit
