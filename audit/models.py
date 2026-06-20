"""Data models for the Tartanak SDN Audit package.

This module holds every dataclass used across the audit package: the core
report/configuration models (``CheckResult``, ``ReportSection``, ``HostReport``,
``HostConfig``, ``Config``), the node-config models parsed from a host's JSON
configuration (``ManagementInterfaceOptions``, ``BondInterfaceOptions``,
``SubifInterfaceOptions``, ``InterfaceConfig``, ``OverlayInterface``,
``KvmGuest``, ``PublishRule``, ``UnderlayConfig``, ``OverlayConfig``,
``NodeConfig``), the correlation ``Finding`` model, and the integration
``ScenarioResult`` container.

These types are pure data with no behavior. Importing this module performs no
side effects: it reads no environment, opens no connections, and makes no
network requests.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union


# ============================================================
# DATA CLASSES
# ============================================================


@dataclass
class CheckResult:
    """نتیجه هر بررسی منفرد"""
    name: str
    status: str          # "PASS" | "FAIL" | "WARN" | "SKIP"
    details: str
    is_critical: bool = False
    raw_output: str = ""


@dataclass
class ReportSection:
    """یک بخش از گزارش شامل عنوان و لیست نتایج"""
    title: str
    checks: List[CheckResult] = field(default_factory=list)


@dataclass
class HostReport:
    """گزارش کامل یک هاست"""
    host_name: str
    host_ip: str
    timestamp: str
    sections: List[ReportSection] = field(default_factory=list)
    connection_error: Optional[str] = None


@dataclass
class HostConfig:
    """پیکربندی اتصال به یک هاست"""
    name: str
    ip: str
    username: str
    password: str
    role: str   # "edge" | "inner"
    node_config_path: Optional[str] = None  # مسیر فایل کانفیگ JSON روی هاست


@dataclass
class Config:
    """پیکربندی مرکزی اسکریپت"""
    hosts: List[HostConfig]
    gitlab_url: str
    gitlab_token: str
    gitlab_project_id: int
    gitlab_issue_iid: int
    ssh_timeout: int = 30
    command_timeout: int = 120


# ============================================================
# NODE CONFIG DATA CLASSES - ساختارهای داده کانفیگ JSON هاست
# ============================================================

@dataclass
class ManagementInterfaceOptions:
    """گزینه‌های اینترفیس مدیریتی"""
    tag: int
    addresses: List[str]
    gateway: str = ""


@dataclass
class BondInterfaceOptions:
    """گزینه‌های اینترفیس bond"""
    interfaces: List[str]       # اینترفیس‌های فیزیکی عضو bond
    type: str = "trunks"        # "trunks" | "access"
    options: Dict[str, Any] = field(default_factory=dict)  # {"trunks": [911]}


@dataclass
class SubifInterfaceOptions:
    """گزینه‌های اینترفیس sub-interface"""
    tag: int
    addresses: List[str]


@dataclass
class InterfaceConfig:
    """پیکربندی یک interface در underlay"""
    name: str
    type: str   # "management" | "bond" | "subif"
    options: Union[ManagementInterfaceOptions, BondInterfaceOptions, SubifInterfaceOptions, dict]


@dataclass
class OverlayInterface:
    """یک interface در بخش overlay"""
    name: str
    type: str           # "kakado" | "kvm"
    tag: int
    addresses: List[str]


@dataclass
class KvmGuest:
    """اطلاعات یک VM یا container داخل kvm subnet"""
    name: str           # نام توصیفی — مثلاً "db", "web", "controller"
    ip: str             # آدرس IP داخل kvm subnet (مثلاً 172.16.0.10)
    ports: List[int] = field(default_factory=list)  # پورت‌های TCP که باید چک شوند
    description: str = ""


@dataclass
class PublishRule:
    """یک قانون port forwarding در publish_list"""
    private_address: str
    private_port: int
    public_address: str
    public_port: int


@dataclass
class UnderlayConfig:
    """پیکربندی underlay یک هاست"""
    bridge: str
    interfaces: List[InterfaceConfig] = field(default_factory=list)
    dns_servers: List[str] = field(default_factory=list)


@dataclass
class OverlayConfig:
    """پیکربندی overlay یک هاست"""
    interfaces: List[OverlayInterface] = field(default_factory=list)
    publish_list: List[PublishRule] = field(default_factory=list)
    access_list: List[str] = field(default_factory=list)
    kvm_guests: List[KvmGuest] = field(default_factory=list)  # VM/container های داخل kvm subnet


@dataclass
class NodeConfig:
    """پیکربندی کامل یک هاست (پارس‌شده از فایل JSON)"""
    node_type: str                          # "EDGE" | "INNER"
    port: int = 8000
    underlay: UnderlayConfig = field(default_factory=lambda: UnderlayConfig(bridge="br0"))
    overlay: Optional[OverlayConfig] = None


@dataclass
class Finding:
    """یک issue کشف‌شده توسط CorrelationEngine با metadata کامل"""
    severity: str           # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    title: str
    evidence: str           # شواهد: کدام check‌ها این finding را trigger کردند
    root_cause: str         # توضیح ریشه‌ی مشکل به زبان فنی
    operational_impact: str # تأثیر عملیاتی بر شبکه
    issue_type: str         # "provisioning_failure" | "configuration_mismatch" |
                            # "connectivity_failure" | "service_failure" | "policy_violation"
    affected_hosts: List[str] = field(default_factory=list)


# ============================================================
# INTEGRATION SCENARIO RESULT - نتیجه سناریوهای integration
# ============================================================

@dataclass
class ScenarioResult:
    """نتیجه یک سناریوی integration"""
    scenario_name: str
    hosts_involved: List[str]
    overall_status: str     # "PASS" | "FAIL"
    steps: List[CheckResult] = field(default_factory=list)
