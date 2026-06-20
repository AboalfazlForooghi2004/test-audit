"""Tests for comprehensive nftables NAT analysis in :class:`NFTablesChecker`.

These cover the two new edge-path checks:

- ``SNAT rules (NAT postrouting)`` — parses and de-duplicates ``snat to`` rules
  and falls back to a neutral WARN when only masquerade is present.
- ``DNAT functional (published services reachable)`` — runs a real TCP probe to
  the PUBLIC endpoint of each unique DNAT rule (no counters exist in the real
  ruleset, so functional verification must use live connectivity).

All tests are offline and driven by :class:`tests.fakes.FakeCommandExecutor`.
"""

from __future__ import annotations

from audit.checkers.firewall import NFTablesChecker
from tests.fakes import FakeCommandExecutor

# A realistic ruleset modeled on the real edge nftables dump: masquerade on
# VID-920/VID-980, several snat rules (with logically-identical duplicates), and
# two DNAT rules whose match uses a nested ``meta l4proto { tcp, udp }`` block.
REAL_RULESET = """
table ip filter {
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established,related accept
        ct state invalid drop
        ip daddr 192.168.1.39 accept
        jump forward_internal
        jump forward_internet
        jump forward_publish
    }
    chain forward_internal {
        ip saddr 172.16.1.0/24 ip daddr 172.16.2.0/24 tcp dport { 3306,5432,27017 } accept
    }
    chain forward_internet {
        ip saddr 172.16.1.0/24 tcp dport { 80,443,8000-9000 } oifname "eth0" accept
    }
    chain forward_publish {
        ip daddr 172.16.1.1 th dport 80 accept
        ip daddr 172.16.1.1 th dport 7676 accept
    }
    chain input {
        type filter hook input priority filter; policy accept;
    }
    chain output {
    }
}
table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ct state established,related accept
        ct state invalid drop
        oifname "VID-920" masquerade
        oifname "VID-980" masquerade
        ip saddr 172.16.1.0/24 ip daddr 0.0.0.0/0 tcp dport { 80,443,8000-9000 } oifname "eth0" snat to 192.168.53.97
        ip saddr 172.16.1.0/24 ip daddr 0.0.0.0/0 meta l4proto { tcp, udp } th dport 80 oifname "VID-911" snat to 192.168.92.3
        ip saddr 172.16.1.0/24 ip daddr 0.0.0.0/0 tcp dport 81 oifname "VID-911" snat to 192.168.92.3
    }
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ct state established,related accept
        ct state invalid drop
        ip daddr 192.168.92.3 meta l4proto { tcp, udp } th dport 80 dnat to 172.16.1.1:80
        ip daddr 192.168.92.3 meta l4proto { tcp, udp } th dport 7676 dnat to 172.16.1.1:7676
    }
}
"""

# A postrouting with ONLY masquerade (no snat rules) — the neutral WARN path.
MASQ_ONLY_RULESET = """
table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "VID-920" masquerade
        oifname "VID-980" masquerade
    }
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr 192.168.92.3 meta l4proto { tcp, udp } th dport 80 dnat to 172.16.1.1:80
    }
}
"""


def _get_check(section, name):
    return next((c for c in section.checks if c.name == name), None)


# ── _check_snat ──────────────────────────────────────────────────────────────


def test_check_snat_reports_targets_and_dedupes():
    """SNAT check is PASS, lists both snat targets, and collapses the
    logically-identical 192.168.92.3-via-VID-911 rules into a single entry."""
    checker = NFTablesChecker(FakeCommandExecutor(), "edge")
    result = checker._check_snat(REAL_RULESET)

    assert result.status == "PASS"
    assert "192.168.53.97" in result.details
    assert "192.168.92.3" in result.details
    # The VID-911 → 192.168.92.3 rule is repeated (tcp dport 80 / meta l4proto
    # and tcp dport 81) but must appear exactly once after dedup.
    assert result.details.count("via VID-911 → 192.168.92.3") == 1
    # Two unique SNAT rules: eth0→.53.97 and VID-911→.92.3.
    assert "2 SNAT rule(s)" in result.details


def test_check_snat_masquerade_only_is_neutral_warn():
    """With only masquerade and no snat rules, the check is a neutral WARN
    (NOT FAIL) since masquerade is a valid source-NAT config."""
    checker = NFTablesChecker(FakeCommandExecutor(), "edge")
    result = checker._check_snat(MASQ_ONLY_RULESET)

    assert result.status == "WARN"
    assert "masquerade may handle source NAT" in result.details


# ── _check_dnat_functional ───────────────────────────────────────────────────


def test_dnat_functional_pass_probes_public_endpoints():
    """Functional DNAT check probes the PUBLIC endpoints (not the private
    targets) via the LOCAL executor (an external client's view) and is PASS
    when all are reachable."""
    executor = FakeCommandExecutor()
    executor.set_match("nft list ruleset", (REAL_RULESET, "", 0))
    # The functional probe runs on the LOCAL machine, so route the nc results
    # through a separate local executor double.
    local = FakeCommandExecutor()
    local.set_match("nc -zw3 192.168.92.3 80", ("succeeded", "", 0))
    local.set_match("nc -zw3 192.168.92.3 7676", ("succeeded", "", 0))

    section = NFTablesChecker(executor, "edge", local_executor=local).run()
    check = _get_check(section, "DNAT functional (published services reachable)")

    assert check is not None
    assert check.status == "PASS"
    assert "192.168.92.3:80" in check.details
    assert "192.168.92.3:7676" in check.details
    assert "2/2 published endpoint(s) reachable" in check.details

    # The PUBLIC endpoints were probed locally, not the private 172.16.1.1,
    # and the remote (SSH) executor never ran an nc probe.
    assert "nc -zw3 192.168.92.3 80" in local.commands
    assert "nc -zw3 192.168.92.3 7676" in local.commands
    assert not any(c.startswith("nc") for c in executor.commands)
    assert not any("172.16.1.1" in c for c in local.commands if c.startswith("nc"))


def test_dnat_functional_warn_lists_unreachable_endpoint():
    """When a public endpoint is unreachable the check is WARN and names it."""
    executor = FakeCommandExecutor()
    executor.set_match("nft list ruleset", (REAL_RULESET, "", 0))
    local = FakeCommandExecutor()
    local.set_match("nc -zw3 192.168.92.3 80", ("succeeded", "", 0))
    local.set_match("nc -zw3 192.168.92.3 7676", ("", "timed out", 1))

    section = NFTablesChecker(executor, "edge", local_executor=local).run()
    check = _get_check(section, "DNAT functional (published services reachable)")

    assert check is not None
    assert check.status == "WARN"
    assert "192.168.92.3:7676" in check.details
    assert "unreachable" in check.details.lower()


# ── behavior preservation ────────────────────────────────────────────────────


def test_existing_dnat_count_still_two_with_real_ruleset():
    """The existing DNAT count check still reports 2 (deduped) services."""
    executor = FakeCommandExecutor()
    executor.set_match("nft list ruleset", (REAL_RULESET, "", 0))
    section = NFTablesChecker(executor, "edge").run()

    dnat = _get_check(section, "NAT prerouting DNAT")
    assert dnat is not None
    assert dnat.status == "PASS"
    assert "2 DNAT rule(s)" in dnat.details
