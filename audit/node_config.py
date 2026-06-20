"""Node JSON-configuration loading for the Tartanak SDN Audit package.

This module provides :class:`NodeConfigLoader`, the sole component that reads a
host's JSON configuration file over SSH and parses it into the node-config
dataclasses defined in :mod:`audit.models` (Requirement 8.4).

The loader reads ``cat {config_path}`` via a :class:`~audit.ssh.CommandExecutor`
and falls back to a default :class:`~audit.models.NodeConfig` (logging at debug
level) when the file cannot be read, the content is not valid JSON, or parsing
raises (Requirements 10.1, 10.2). During parsing it normalizes the legacy
``managment`` spelling to ``management`` (Requirement 10.4) and skips individual
underlay interfaces that fail to parse while continuing with the rest
(Requirement 10.3).

Importing this module performs no side effects: it reads no environment, opens
no connections, and makes no network requests. ``logging.getLogger`` is called
at module level (no side effect); logging is configured by the entry point, not
here.
"""

from __future__ import annotations

import json
import logging
from typing import Any, List, Optional

from audit.models import (
    BondInterfaceOptions,
    InterfaceConfig,
    KvmGuest,
    ManagementInterfaceOptions,
    NodeConfig,
    OverlayConfig,
    OverlayInterface,
    PublishRule,
    SubifInterfaceOptions,
    UnderlayConfig,
)
from audit.ssh import CommandExecutor

log = logging.getLogger("tartanak.audit")


# ============================================================
# NODE CONFIG LOADER - خواندن کانفیگ JSON هاست از طریق SSH
# ============================================================

class NodeConfigLoader:
    """خواندن و پارس کردن فایل کانفیگ JSON هاست از طریق SSH"""

    DEFAULT_DNS_SERVERS = ["192.168.1.58", "192.168.1.100", "192.168.48.206"]
    DEFAULT_BRIDGE = "br0"

    def __init__(self, executor: "CommandExecutor", config_path: str):
        self._exec = executor
        self._config_path = config_path

    def load(self) -> NodeConfig:
        """
        خواندن فایل JSON از مسیر config_path روی هاست از طریق SSH.
        اگر فایل وجود نداشت یا JSON نامعتبر بود: log خطا و fallback به مقادیر پیش‌فرض.
        """
        stdout, stderr, exit_code = self._exec.run(f"cat {self._config_path}")
        if exit_code != 0 or not stdout.strip():
            log.debug(f"[NodeConfigLoader] Cannot read {self._config_path}: {stderr.strip() or 'empty output'}")
            return self._default_config()

        try:
            data = json.loads(stdout)
        except json.JSONDecodeError as exc:
            log.debug(f"[NodeConfigLoader] Invalid JSON in {self._config_path}: {exc}")
            return self._default_config()

        try:
            return self._parse(data)
        except Exception as exc:
            log.debug(f"[NodeConfigLoader] Parse error for {self._config_path}: {exc}")
            return self._default_config()

    def _parse(self, data: dict) -> NodeConfig:
        node_type = data.get("type", "EDGE")
        port = data.get("port", 8000)
        underlay = self._parse_underlay(data.get("underlay", {}))
        overlay = self._parse_overlay(data.get("overlay")) if "overlay" in data else None
        return NodeConfig(node_type=node_type, port=port, underlay=underlay, overlay=overlay)

    def _parse_underlay(self, data: dict) -> UnderlayConfig:
        bridge = data.get("bridge", self.DEFAULT_BRIDGE)
        dns_servers = data.get("dns_servers", list(self.DEFAULT_DNS_SERVERS))
        interfaces: List[InterfaceConfig] = []
        for name, iface_data in data.get("interfaces", {}).items():
            try:
                interfaces.append(self._parse_interface(name, iface_data))
            except Exception as exc:
                log.debug(f"[NodeConfigLoader] Skipping interface {name}: {exc}")
        return UnderlayConfig(bridge=bridge, interfaces=interfaces, dns_servers=dns_servers)

    def _parse_interface(self, name: str, iface_data: dict) -> InterfaceConfig:
        iface_type = iface_data.get("type", "")
        opts = iface_data.get("options", {})

        # پشتیبانی از هر دو شکل نوشتاری برای backward compatibility
        if iface_type in ("management", "managment"):
            iface_type = "management"   # نرمال‌سازی
            options: Any = ManagementInterfaceOptions(
                tag=opts.get("tag", 0),
                addresses=opts.get("addresses", []),
                gateway=opts.get("gateway", ""),
            )
        elif iface_type == "bond":
            options = BondInterfaceOptions(
                interfaces=opts.get("interfaces", []),
                type=opts.get("type", "trunks"),
                options=opts.get("options", {}),
            )
        elif iface_type == "subif":
            options = SubifInterfaceOptions(
                tag=opts.get("tag", 0),
                addresses=opts.get("addresses", []),
            )
        else:
            options = opts  # نوع ناشناخته — ذخیره به صورت dict خام

        return InterfaceConfig(name=name, type=iface_type, options=options)

    def _parse_overlay(self, data: dict) -> Optional[OverlayConfig]:
        if not data:
            return None
        interfaces: List[OverlayInterface] = []
        for name, iface_data in data.get("interfaces", {}).items():
            opts = iface_data.get("options", {})
            interfaces.append(OverlayInterface(
                name=name,
                type=iface_data.get("type", ""),
                tag=opts.get("tag", 0),
                addresses=opts.get("addresses", []),
            ))
        publish_list: List[PublishRule] = []
        for rule in data.get("publish_list", []):
            publish_list.append(PublishRule(
                private_address=rule.get("private_address", ""),
                private_port=rule.get("private_port", 0),
                public_address=rule.get("public_address", ""),
                public_port=rule.get("public_port", 0),
            ))
        access_list = data.get("access_list", [])

        # پارس kvm_guests — VM/container های داخل kvm subnet
        kvm_guests: List[KvmGuest] = []
        for guest in data.get("kvm_guests", []):
            kvm_guests.append(KvmGuest(
                name=guest.get("name", "unknown"),
                ip=guest.get("ip", ""),
                ports=[int(p) for p in guest.get("ports", [])],
                description=guest.get("description", ""),
            ))

        return OverlayConfig(
            interfaces=interfaces,
            publish_list=publish_list,
            access_list=access_list,
            kvm_guests=kvm_guests,
        )

    def _default_config(self) -> NodeConfig:
        """برگرداندن NodeConfig با مقادیر پیش‌فرض هنگام خطا"""
        return NodeConfig(
            node_type="EDGE",
            port=8000,
            underlay=UnderlayConfig(
                bridge=self.DEFAULT_BRIDGE,
                interfaces=[],
                dns_servers=list(self.DEFAULT_DNS_SERVERS),
            ),
            overlay=None,
        )
