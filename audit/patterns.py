"""Shared compiled regular expressions for the audit package.

This module is the single definition site for every regex pattern shared across
the audit's output-parsing logic (OVS port output, ping statistics, nftables and
iptables chains, NAT/masquerade rules, IP addresses, and OVS version strings).
Each pattern is compiled exactly once here so that no module duplicates a pattern
definition.

The patterns were moved verbatim from the original ``monitor.py`` to preserve
existing parsing behavior. The module has no import-time side effects beyond
compiling these patterns.

In addition to the compiled patterns, this module provides
:func:`extract_chain_bodies`, a small balanced-brace extractor for nftables
``chain`` blocks. A plain ``chain X { ([^}]*) }`` regex stops at the first
closing brace and therefore truncates a chain whose rules contain nested braces
(for example ``meta l4proto { tcp, udp }``). The helper counts braces so the
full chain body is returned regardless of nesting.
"""

from typing import List

import re

# ── OVS port output ──────────────────────────────────────────────────────────
_RE_OVS_TAG      = re.compile(r'tag\s*:\s*(\d+)')
_RE_OVS_TRUNKS   = re.compile(r'trunks\s*:\s*\[([^\]]*)\]')

# ── Ping / connectivity statistics ───────────────────────────────────────────
_RE_LOSS_PCT     = re.compile(r'(\d+)%\s+packet\s+loss')
_RE_RTT_AVG      = re.compile(r'rtt\s+min/avg/max/mdev\s*=\s*[\d.]+/([\d.]+)/[\d.]+/[\d.]+\s*ms')
_RE_RTT_SHORT    = re.compile(r'rtt.*?=\s*[\d.]+/([\d.]+)/')

# ── IP addresses ─────────────────────────────────────────────────────────────
_RE_IP_ADDR      = re.compile(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
_RE_IPV4_INET    = re.compile(r'inet\s+([\d.]+\.[^\s]+)')

# ── nftables / iptables chains and rules ─────────────────────────────────────
_RE_CHAIN_TYPED  = re.compile(
    r'chain\s+(\w+)\s*\{[^}]*type\s+(\w+)\s+hook\s+(\w+)', re.DOTALL
)
_RE_CHAIN_NAMED  = re.compile(r'chain\s+(\w+)\s*\{')
_RE_POSTROUTING  = re.compile(
    r'chain\s+postrouting\s*\{[^}]*masquerade[^}]*\}', re.DOTALL | re.IGNORECASE
)
_RE_MASQ_IFACE   = re.compile(r'oifname\s+"([^"]+)"\s+masquerade', re.IGNORECASE)
_RE_FWD_DROP_POL = re.compile(
    r'chain\s+forward\s*\{[^}]*policy\s+drop\s*;', re.DOTALL | re.IGNORECASE
)
_RE_DPORT        = re.compile(r'(?:th\s+dport|dport)\s+(\d+)')
_RE_DNAT_TO      = re.compile(r'dnat\s+to\s+([\d.]+(?::\d+)?)')
_RE_SNAT_TO      = re.compile(r'snat\s+to\s+([\d.]+)')
_RE_OIFNAME      = re.compile(r'oifname\s+"([^"]+)"')
_RE_SADDR        = re.compile(r'ip\s+saddr\s+([\d./]+)')
_RE_DADDR        = re.compile(r'ip\s+daddr\s+([\d./]+)')
_RE_CHAIN_POLICY = re.compile(
    r'chain\s+input\s*\{[^}]*type\s+filter\s+hook\s+input[^}]*policy\s+(\w+)\s*;',
    re.DOTALL | re.IGNORECASE,
)
_RE_IPTABLES_POL = re.compile(r'^Chain\s+\S+\s+\(policy\s+(\w+)', re.MULTILINE)

# ── OVS version ──────────────────────────────────────────────────────────────
_RE_OVS_VERSION  = re.compile(r'OVS\s+([\d.]+)')

# ── Integration scenario RTT extraction ──────────────────────────────────────
_RE_RTT_EXTRACT  = re.compile(r'RTT:\s*([\d.]+)ms')


# ── nftables chain-body extraction (brace-aware) ─────────────────────────────
_RE_CHAIN_HEADER = re.compile(r'chain\s+(\w+)\s*\{')


def extract_chain_bodies(ruleset: str, chain_name: str) -> List[str]:
    """Return the bodies of every ``chain {chain_name} {{ ... }}`` block.

    Unlike a ``chain X {{ ([^}}]*) }}`` regex (which stops at the first ``}`` and
    so truncates a chain whose rules contain nested braces such as
    ``meta l4proto {{ tcp, udp }}``), this walks the text and matches braces by
    counting depth, returning the complete body of each matching chain. The
    returned bodies exclude the outer braces. Chain names are matched exactly.
    """
    bodies: List[str] = []
    for header in _RE_CHAIN_HEADER.finditer(ruleset):
        if header.group(1) != chain_name:
            continue
        # Position just after the opening brace of this chain.
        start = header.end()
        depth = 1
        i = start
        while i < len(ruleset) and depth > 0:
            ch = ruleset[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        if depth == 0:
            bodies.append(ruleset[start:i])
    return bodies
