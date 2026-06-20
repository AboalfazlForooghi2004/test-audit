"""Property tests for ``audit.node_config.NodeConfigLoader`` (Task 2.6).

Covers:
- Property 1: parse -> re-serialize round-trip for valid node configs.
- Property 2: ``managment``/``management`` normalization.
- Property 3: malformed interface entries are skipped, valid ones kept.
- Property 4: unusable config sources yield the default ``NodeConfig``.

A :class:`tests.fakes.FakeCommandExecutor` feeds canned ``cat`` output to the
loader so no live SSH is required.
"""

from __future__ import annotations

import json

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from audit.models import (
    BondInterfaceOptions,
    InterfaceConfig,
    ManagementInterfaceOptions,
    NodeConfig,
    SubifInterfaceOptions,
)
from audit.node_config import NodeConfigLoader
from tests.fakes import FakeCommandExecutor

CONFIG_PATH = "/etc/tta/config"


# ----------------------------------------------------------------------------
# Serialization: map a parsed NodeConfig back to a dict of the modeled fields.
# ----------------------------------------------------------------------------

def serialize_interface(iface: InterfaceConfig) -> dict:
    opts = iface.options
    if iface.type == "management" and isinstance(opts, ManagementInterfaceOptions):
        return {
            "type": "management",
            "options": {
                "tag": opts.tag,
                "addresses": opts.addresses,
                "gateway": opts.gateway,
            },
        }
    if iface.type == "bond" and isinstance(opts, BondInterfaceOptions):
        return {
            "type": "bond",
            "options": {
                "interfaces": opts.interfaces,
                "type": opts.type,
                "options": opts.options,
            },
        }
    if iface.type == "subif" and isinstance(opts, SubifInterfaceOptions):
        return {
            "type": "subif",
            "options": {"tag": opts.tag, "addresses": opts.addresses},
        }
    # Unknown type — options stored as a raw dict.
    return {"type": iface.type, "options": opts}


def serialize_node_config(nc: NodeConfig) -> dict:
    underlay = {
        "bridge": nc.underlay.bridge,
        "dns_servers": nc.underlay.dns_servers,
        "interfaces": {
            iface.name: serialize_interface(iface) for iface in nc.underlay.interfaces
        },
    }
    out = {"type": nc.node_type, "port": nc.port, "underlay": underlay}
    if nc.overlay is not None:
        out["overlay"] = {
            "interfaces": {
                i.name: {
                    "type": i.type,
                    "options": {"tag": i.tag, "addresses": i.addresses},
                }
                for i in nc.overlay.interfaces
            },
            "publish_list": [
                {
                    "private_address": r.private_address,
                    "private_port": r.private_port,
                    "public_address": r.public_address,
                    "public_port": r.public_port,
                }
                for r in nc.overlay.publish_list
            ],
            "access_list": nc.overlay.access_list,
            "kvm_guests": [
                {
                    "name": g.name,
                    "ip": g.ip,
                    "ports": g.ports,
                    "description": g.description,
                }
                for g in nc.overlay.kvm_guests
            ],
        }
    return out


# ----------------------------------------------------------------------------
# Hypothesis strategies for valid node-config dictionaries.
# ----------------------------------------------------------------------------

names = st.text(min_size=1, max_size=8)
addresses = st.lists(st.text(max_size=12), max_size=4)
tags = st.integers(min_value=0, max_value=4095)
ports = st.integers(min_value=0, max_value=65535)
small_str = st.text(max_size=12)

management_iface = st.fixed_dictionaries(
    {
        "type": st.just("management"),
        "options": st.fixed_dictionaries(
            {"tag": tags, "addresses": addresses, "gateway": small_str}
        ),
    }
)

bond_iface = st.fixed_dictionaries(
    {
        "type": st.just("bond"),
        "options": st.fixed_dictionaries(
            {
                "interfaces": st.lists(st.text(max_size=8), max_size=4),
                "type": st.sampled_from(["trunks", "access"]),
                "options": st.dictionaries(
                    st.text(max_size=6), st.lists(st.integers(), max_size=3), max_size=3
                ),
            }
        ),
    }
)

subif_iface = st.fixed_dictionaries(
    {
        "type": st.just("subif"),
        "options": st.fixed_dictionaries({"tag": tags, "addresses": addresses}),
    }
)

valid_iface = st.one_of(management_iface, bond_iface, subif_iface)

overlay_iface = st.fixed_dictionaries(
    {
        "type": st.sampled_from(["kakado", "kvm"]),
        "options": st.fixed_dictionaries({"tag": tags, "addresses": addresses}),
    }
)

publish_rule = st.fixed_dictionaries(
    {
        "private_address": small_str,
        "private_port": ports,
        "public_address": small_str,
        "public_port": ports,
    }
)

kvm_guest = st.fixed_dictionaries(
    {
        "name": small_str,
        "ip": small_str,
        "ports": st.lists(ports, max_size=3),
        "description": small_str,
    }
)

overlay_section = st.fixed_dictionaries(
    {
        "interfaces": st.dictionaries(names, overlay_iface, max_size=3),
        "publish_list": st.lists(publish_rule, max_size=3),
        "access_list": st.lists(small_str, max_size=3),
        "kvm_guests": st.lists(kvm_guest, max_size=3),
    }
)


@st.composite
def valid_node_config(draw):
    cfg = {
        "type": draw(st.sampled_from(["EDGE", "INNER"])),
        "port": draw(ports),
        "underlay": {
            "bridge": draw(small_str.filter(lambda s: s != "")),
            "dns_servers": draw(st.lists(small_str, max_size=4)),
            "interfaces": draw(st.dictionaries(names, valid_iface, max_size=4)),
        },
    }
    if draw(st.booleans()):
        cfg["overlay"] = draw(overlay_section)
    return cfg


@settings(max_examples=100)
@given(cfg=valid_node_config())
# Feature: monitor-refactor, Property 1: For any valid node-configuration dictionary (management/bond/subif interfaces and optional overlay), parsing with `NodeConfigLoader` then re-serializing produces equivalent configuration data for the modeled fields.
def test_node_config_round_trip(cfg):
    """Validates: Requirements 11.3, 11.2, 1.5"""
    executor = FakeCommandExecutor(default_result=(json.dumps(cfg), "", 0))
    loader = NodeConfigLoader(executor, CONFIG_PATH)
    parsed = loader.load()
    assert serialize_node_config(parsed) == cfg


@settings(max_examples=100)
@given(
    spelling=st.sampled_from(["managment", "management"]),
    name=names,
    tag=tags,
    addrs=addresses,
    gateway=small_str,
)
# Feature: monitor-refactor, Property 2: For any underlay interface declared with type `managment` or `management`, the parsed `InterfaceConfig.type` equals `management`.
def test_management_type_normalization(spelling, name, tag, addrs, gateway):
    """Validates: Requirements 10.4"""
    cfg = {
        "type": "EDGE",
        "port": 8000,
        "underlay": {
            "bridge": "br0",
            "dns_servers": [],
            "interfaces": {
                name: {
                    "type": spelling,
                    "options": {"tag": tag, "addresses": addrs, "gateway": gateway},
                }
            },
        },
    }
    executor = FakeCommandExecutor(default_result=(json.dumps(cfg), "", 0))
    parsed = NodeConfigLoader(executor, CONFIG_PATH).load()
    assert len(parsed.underlay.interfaces) == 1
    assert parsed.underlay.interfaces[0].type == "management"


# Malformed entries: a non-dict value makes `_parse_interface` raise on `.get`,
# so the loader skips it (per Requirement 10.3).
malformed_value = st.one_of(
    st.integers(),
    st.text(max_size=8),
    st.lists(st.integers(), max_size=3),
    st.none(),
    st.booleans(),
)


@settings(max_examples=100)
@given(
    valid_entries=st.dictionaries(names, valid_iface, max_size=4),
    malformed_entries=st.dictionaries(names, malformed_value, max_size=4),
)
# Feature: monitor-refactor, Property 3: For any underlay `interfaces` mapping mixing valid and malformed entries, the parsed interface list contains exactly the valid entries and the parse does not abort.
def test_malformed_interfaces_are_skipped(valid_entries, malformed_entries):
    """Validates: Requirements 10.3"""
    # Guarantee disjoint key namespaces so valid/malformed don't overwrite.
    valid = {f"valid_{k}": v for k, v in valid_entries.items()}
    malformed = {f"bad_{k}": v for k, v in malformed_entries.items()}
    interfaces = {**valid, **malformed}

    cfg = {
        "type": "EDGE",
        "port": 8000,
        "underlay": {"bridge": "br0", "dns_servers": [], "interfaces": interfaces},
    }
    executor = FakeCommandExecutor(default_result=(json.dumps(cfg), "", 0))
    parsed = NodeConfigLoader(executor, CONFIG_PATH).load()

    parsed_names = {iface.name for iface in parsed.underlay.interfaces}
    assert parsed_names == set(valid.keys())


# Unusable config sources: non-zero exit, empty stdout, or invalid JSON.
@st.composite
def unusable_source(draw):
    kind = draw(st.sampled_from(["nonzero", "empty", "invalid_json"]))
    if kind == "nonzero":
        return (draw(st.text(max_size=20)), "read error", draw(
            st.integers(min_value=1, max_value=255)
        ))
    if kind == "empty":
        return (draw(st.sampled_from(["", "   ", "\n", "\t "])), "", 0)
    # invalid_json: non-empty stdout that json cannot parse.
    text = draw(st.text(min_size=1, max_size=20))
    assume(text.strip() != "")
    try:
        json.loads(text)
        assume(False)  # parseable -> not an invalid-JSON case
    except (json.JSONDecodeError, ValueError):
        pass
    return (text, "", 0)


DEFAULT_DNS_SERVERS = ["192.168.1.58", "192.168.1.100", "192.168.48.206"]


@settings(max_examples=100)
@given(source=unusable_source())
# Feature: monitor-refactor, Property 4: For any unusable config source (non-zero/empty `cat` or invalid JSON), `NodeConfigLoader.load()` returns the default `NodeConfig`.
def test_unusable_source_yields_default(source):
    """Validates: Requirements 10.1, 10.2"""
    executor = FakeCommandExecutor(default_result=source)
    parsed = NodeConfigLoader(executor, CONFIG_PATH).load()

    assert parsed.node_type == "EDGE"
    assert parsed.port == 8000
    assert parsed.underlay.bridge == "br0"
    assert parsed.underlay.interfaces == []
    assert parsed.underlay.dns_servers == DEFAULT_DNS_SERVERS
    assert parsed.overlay is None
