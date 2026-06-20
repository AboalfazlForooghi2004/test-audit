"""Regression tests for brace-aware nftables chain-body extraction.

These cover the DNAT false-negative bug: a plain ``chain X { ([^}]*) }`` regex
stops at the first closing brace, so a prerouting chain whose DNAT rules contain
a nested ``meta l4proto { tcp, udp }`` block was truncated before the ``dnat to``
text and reported as "no DNAT rules" even when port-publishing worked.

:func:`audit.patterns.extract_chain_bodies` counts braces so the full chain body
is returned regardless of nesting.
"""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from audit.checkers.firewall import NFTablesChecker
from audit.patterns import extract_chain_bodies
from tests.fakes import FakeCommandExecutor

# A realistic modern-nftables ruleset where DNAT rules contain a nested
# ``meta l4proto { tcp, udp }`` brace block inside the prerouting chain.
NESTED_RULESET = """
table ip nat {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr 192.168.92.3 meta l4proto { tcp, udp } th dport 80 dnat to 172.16.1.1:80
        ip daddr 192.168.92.3 meta l4proto { tcp, udp } th dport 7676 dnat to 172.16.1.1:7676
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "mgmt" masquerade
    }
}
table inet filter {
    chain forward {
        type filter hook forward priority filter; policy drop;
        ip saddr 172.16.0.0/24 accept
    }
    chain forward_publish {
        ip daddr 172.16.1.1 meta l4proto { tcp } th dport 80 accept
    }
}
"""


def test_extract_chain_bodies_handles_nested_braces():
    """The prerouting body must include both DNAT rules despite nested braces."""
    bodies = extract_chain_bodies(NESTED_RULESET, "prerouting")
    assert len(bodies) == 1
    body = bodies[0]
    dnat_lines = [l for l in body.splitlines() if "dnat" in l.lower()]
    assert len(dnat_lines) == 2
    assert "dnat to 172.16.1.1:80" in body
    assert "dnat to 172.16.1.1:7676" in body


def test_dnat_check_detects_published_services_with_nested_braces():
    """Regression: NFTablesChecker must report DNAT PASS (not FAIL) for a
    ruleset whose DNAT rules use nested ``meta l4proto { ... }`` blocks."""
    executor = FakeCommandExecutor()
    # nft list ruleset → the nested ruleset; nc connectivity → success.
    executor.set_match("nft list ruleset", (NESTED_RULESET, "", 0))
    checker = NFTablesChecker(executor, "edge")
    section = checker.run()

    dnat = next((c for c in section.checks if c.name == "NAT prerouting DNAT"), None)
    assert dnat is not None
    assert dnat.status == "PASS", f"expected PASS, got {dnat.status}: {dnat.details}"
    assert "2 DNAT rule(s)" in dnat.details

    # forward_publish (also nested-brace) must parse too.
    fwd_pub = next((c for c in section.checks if c.name == "forward_publish chain"), None)
    assert fwd_pub is not None
    assert fwd_pub.status == "PASS"


@settings(max_examples=100)
@given(
    ports=st.lists(
        st.integers(min_value=1, max_value=65535), min_size=1, max_size=5, unique=True
    ),
)
def test_dnat_count_matches_published_ports(ports):
    """For any set of published ports rendered as nested-brace DNAT rules, the
    DNAT check counts exactly that many rules."""
    rules = "\n".join(
        f"        ip daddr 192.168.92.3 meta l4proto {{ tcp, udp }} "
        f"th dport {p} dnat to 172.16.1.1:{p}"
        for p in ports
    )
    ruleset = (
        "table ip nat {\n"
        "    chain prerouting {\n"
        "        type nat hook prerouting priority dstnat; policy accept;\n"
        f"{rules}\n"
        "    }\n"
        "}\n"
    )
    executor = FakeCommandExecutor()
    executor.set_match("nft list ruleset", (ruleset, "", 0))
    section = NFTablesChecker(executor, "edge").run()
    dnat = next(c for c in section.checks if c.name == "NAT prerouting DNAT")
    assert dnat.status == "PASS"
    assert f"{len(ports)} DNAT rule(s)" in dnat.details


# A ruleset where the SAME prerouting chain (with the same 2 published services)
# is dumped under TWO different tables — exactly what modern nftables does when
# the same logical ruleset appears under both `table ip nat` and
# `table inet nat`. A naive checker joins both bodies and counts the DNAT lines
# twice (4 rules / 65-rule style duplication), even though only 2 services exist.
DUPLICATED_PREROUTING_RULESET = """
table ip nat {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr 192.168.92.3 meta l4proto { tcp, udp } th dport 80 dnat to 172.16.1.1:80
        ip daddr 192.168.92.3 meta l4proto { tcp, udp } th dport 7676 dnat to 172.16.1.1:7676
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "mgmt" masquerade
    }
}
table inet nat {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        ip daddr 192.168.92.3 meta l4proto { tcp, udp } th dport 80 dnat to 172.16.1.1:80
        ip daddr 192.168.92.3 meta l4proto { tcp, udp } th dport 7676 dnat to 172.16.1.1:7676
    }
}
"""


def test_dnat_check_dedupes_prerouting_across_multiple_tables():
    """nftables can dump the same logical chain under multiple tables (e.g.
    `table ip nat` and `table inet nat`), so the same DNAT rules appear in more
    than one prerouting body. The checker MUST deduplicate on
    (pub_port, target_ip, target_port) and report the count of UNIQUE published
    services — here exactly 2 (:80 and :7676), NOT 4.

    This is the regression test for the "65 rule(s)" bug where duplicated
    prerouting bodies inflated the DNAT count and produced repeated entries.
    """
    executor = FakeCommandExecutor()
    executor.set_match("nft list ruleset", (DUPLICATED_PREROUTING_RULESET, "", 0))
    section = NFTablesChecker(executor, "edge").run()

    dnat = next(c for c in section.checks if c.name == "NAT prerouting DNAT")
    assert dnat.status == "PASS"
    # Count reflects UNIQUE services, not the 4 raw DNAT lines.
    assert "2 DNAT rule(s)" in dnat.details
    assert "4 DNAT rule(s)" not in dnat.details
    # No duplicate entries in the summary: each target appears exactly once.
    assert dnat.details.count("172.16.1.1:80") == 1
    assert dnat.details.count("172.16.1.1:7676") == 1


def test_smart_dnat_check_dedupes_and_tests_each_service_once():
    """SmartNetworkChecker._test_dnat_port80 does a live TCP probe per DNAT
    rule. Because nftables can dump the same prerouting chain under multiple
    tables, the checker MUST dedup FIRST (on pub_port, target_ip, target_port)
    so each unique service is probed exactly once and the reported count is the
    number of real published services (2), not the duplicated line count (4).
    """
    from audit.checkers.smart_network import SmartNetworkChecker

    executor = FakeCommandExecutor()
    executor.set_match("nft list ruleset", (DUPLICATED_PREROUTING_RULESET, "", 0))
    # Every nc probe succeeds (exit code 0) via the default result.
    section = SmartNetworkChecker(executor, "edge").run()

    dnat = next(c for c in section.checks if c.name == "DNAT published services")
    assert "2 rule(s)" in dnat.details or "2 DNAT rule(s)" in dnat.details
    assert "4 rule(s)" not in dnat.details and "4 DNAT rule(s)" not in dnat.details

    # Each unique target was probed exactly once (2 nc commands, not 4).
    nc_cmds = [c for c in executor.commands if c.startswith("nc -zw3")]
    assert len(nc_cmds) == 2
    assert sorted(nc_cmds) == sorted(
        ["nc -zw3 172.16.1.1 80", "nc -zw3 172.16.1.1 7676"]
    )
