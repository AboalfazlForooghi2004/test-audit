# Design Document

## Overview

اسکریپت `monitor.py` یک ابزار audit شبکه SDN است که از طریق SSH به دو گره Edge و Inner متصل می‌شود، مجموعه‌ای جامع از تست‌های شبکه را اجرا می‌کند و نتایج را به صورت گزارش Markdown در GitLab Issue ثبت می‌نماید.

معماری بر اساس اصل **Single Responsibility** طراحی شده: هر کلاس یک مسئولیت مشخص دارد و ارتباط بین کلاس‌ها از طریق data class‌های ساده انجام می‌شود.

---

## Architecture

### High-Level Component Diagram

```
┌─────────────────────────────────────────────────────────────┐
│                        monitor.py                           │
│                                                             │
│  ┌──────────┐    ┌──────────────────────────────────────┐  │
│  │  Config  │    │           AuditOrchestrator           │  │
│  │ (dataclass)│  │  - run_all_hosts()                   │  │
│  └──────────┘    │  - run_host(host_config)             │  │
│                  └──────────────┬───────────────────────┘  │
│                                 │                           │
│         ┌───────────────────────┼───────────────────────┐  │
│         ▼                       ▼                       ▼  │
│  ┌─────────────┐  ┌──────────────────────┐  ┌──────────┐  │
│  │  SSHClient  │  │   CheckerRegistry    │  │  Report  │  │
│  │  (Paramiko) │  │  (runs all checkers) │  │  Builder │  │
│  └─────────────┘  └──────────────────────┘  └──────────┘  │
│         │                  │                      │         │
│         │         ┌────────┴────────┐             │         │
│         │         ▼                 ▼             ▼         │
│         │  ┌────────────┐  ┌──────────────┐  ┌──────────┐  │
│         │  │  Checkers  │  │  Parsers     │  │ GitLab   │  │
│         │  │  (各 class) │  │  (output)    │  │ Reporter │  │
│         │  └────────────┘  └──────────────┘  └──────────┘  │
│         └──────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

---

## Data Structures

### CheckResult

نتیجه هر بررسی منفرد:

```python
@dataclass
class CheckResult:
    name: str           # نام بررسی (e.g. "OVS Bridge br0")
    status: str         # PASS | FAIL | WARN | SKIP
    details: str        # جزئیات (IP، خطا، مقدار یافت‌شده)
    is_critical: bool = False  # آیا مشکل حیاتی است؟
    raw_output: str = ""       # خروجی خام دستور (برای debug)
```

### HostReport

گزارش کامل یک هاست:

```python
@dataclass
class HostReport:
    host_name: str          # "Edge Node" | "Inner Node"
    host_ip: str            # "192.168.91.35" | "192.168.91.36"
    timestamp: str          # ISO 8601
    sections: List[ReportSection]
    connection_error: Optional[str] = None  # اگر SSH ناموفق بود

@dataclass
class ReportSection:
    title: str              # "Underlay Configuration"
    checks: List[CheckResult]
```

### HostConfig

پیکربندی هر هاست:

```python
@dataclass
class HostConfig:
    name: str
    ip: str
    username: str
    password: str
    role: str   # "edge" | "inner"
```

### Config (پیکربندی مرکزی)

```python
@dataclass
class Config:
    hosts: List[HostConfig]
    gitlab_url: str
    gitlab_token: str
    gitlab_project_id: int
    gitlab_issue_iid: int
    ssh_timeout: int = 30
    command_timeout: int = 120
```

---

## Module Structure

```
monitor.py
├── CONFIG                    # بخش پیکربندی مرکزی (بالای فایل)
├── Data Classes              # CheckResult, HostReport, ReportSection, HostConfig, Config
├── SSHClient                 # مدیریت اتصال SSH
├── CommandExecutor           # اجرای دستورات روی SSH
├── Checkers/
│   ├── ServiceChecker        # بررسی وضعیت سرویس‌های systemd
│   ├── OVSConfigChecker      # بررسی پیکربندی OVS (ovs-vsctl show)
│   ├── NFTablesChecker       # بررسی nftables و iptables
│   ├── ConnectivityChecker   # ping و TCP connectivity
│   ├── DNSChecker            # بررسی DNS
│   ├── RoutingChecker        # بررسی جدول مسیریابی
│   ├── BondChecker           # بررسی physical interface و bond
│   ├── OVSChecker            # بررسی Overlay interfaces
│   └── TransactionRunner     # اجرای tta init و پارس خروجی
├── ReportBuilder             # ساخت Markdown
├── GitLabReporter            # ارسال به GitLab
└── AuditOrchestrator         # هماهنگ‌کننده اصلی
```

---

## Class Designs

### SSHClient

```python
class SSHClient:
    def __init__(self, host_config: HostConfig, timeout: int = 30):
        self._config = host_config
        self._client: Optional[paramiko.SSHClient] = None
        self._timeout = timeout

    def connect(self) -> None:
        """اتصال SSH - raises ConnectionTimeout یا AuthenticationFailed"""

    def disconnect(self) -> None:
        """بستن اتصال"""

    def __enter__(self): ...
    def __exit__(self, *args): ...
```

### CommandExecutor

```python
class CommandExecutor:
    def __init__(self, ssh_client: SSHClient, password: str):
        self._ssh = ssh_client
        self._password = password

    def run(self, command: str, timeout: int = 30, use_sudo: bool = False) -> tuple[str, str, int]:
        """
        اجرای دستور و برگرداندن (stdout, stderr, exit_code)
        اگر use_sudo=True، دستور با sudo -S اجرا می‌شود
        """

    def run_sudo(self, command: str, timeout: int = 30) -> tuple[str, str, int]:
        """shortcut برای run با sudo"""
```

### ServiceChecker

```python
class ServiceChecker:
    """بررسی وضعیت سرویس‌های systemd"""

    EDGE_SERVICES = ["libvirtd", "kakado-cgi.service"]
    INNER_SERVICES = ["openvswitch-switch", "ssh"]

    def __init__(self, executor: CommandExecutor, role: str):
        self._exec = executor
        self._role = role  # "edge" | "inner"

    def check(self) -> ReportSection:
        """اجرای تمام بررسی‌های سرویس برای role مربوطه"""

    def _check_service(self, service_name: str, expected_state: str) -> CheckResult:
        """بررسی یک سرویس خاص"""
        # اجرای: systemctl is-active <service>
        # مقایسه با expected_state
        # برگرداندن CheckResult با PASS/FAIL
```

### OVSConfigChecker

```python
class OVSConfigChecker:
    """بررسی پیکربندی OVS از طریق ovs-vsctl show"""

    EDGE_EXPECTED = {
        "bridge": "br0",
        "ovs_version": "3.1.0",
        "ports": {
            "bond0": {"trunks": [911]},
            "kakado": {"tag": 161},
            "kvm": {"tag": 160},
            "mgmt": {"tag": 911},
        }
    }

    INNER_EXPECTED = {
        "bridge": "br0",
        "ports": {
            "enp1s0": {"trunks": [911]},
            "mgmt": {"tag": 911, "type": "internal"},
        }
    }

    def __init__(self, executor: CommandExecutor, role: str):
        self._exec = executor
        self._role = role

    def check(self) -> ReportSection:
        """اجرای ovs-vsctl show و بررسی پیکربندی"""

    def _parse_ovs_show(self, output: str) -> dict:
        """پارس خروجی ovs-vsctl show به ساختار dict"""

    def _check_port_config(self, parsed: dict, port_name: str, expected: dict) -> CheckResult:
        """بررسی پیکربندی یک port خاص"""
```

### NFTablesChecker

```python
class NFTablesChecker:
    """بررسی nftables و iptables"""

    def __init__(self, executor: CommandExecutor, role: str):
        self._exec = executor
        self._role = role

    def check(self) -> ReportSection:
        """اجرای تمام بررسی‌های فایروال"""

    # --- Edge-specific ---
    def _check_forward_policy(self, ruleset: str) -> CheckResult:
        """بررسی policy chain forward (باید drop باشد)"""

    def _check_forward_publish(self, ruleset: str) -> CheckResult:
        """بررسی chain forward_publish با HTTP به 172.16.1.1"""

    def _check_masquerade(self, ruleset: str) -> CheckResult:
        """بررسی masquerade روی mgmt"""

    def _check_dnat(self, ruleset: str) -> CheckResult:
        """بررسی DNAT از 192.168.91.35:80 به 172.16.1.1:80"""

    # --- Inner-specific ---
    def _check_ruleset_empty(self, ruleset: str) -> CheckResult:
        """بررسی خالی بودن ruleset در Inner"""

    def _check_iptables_accept(self) -> CheckResult:
        """بررسی policy ACCEPT در iptables"""
```

### ConnectivityChecker

```python
class ConnectivityChecker:
    """بررسی اتصال شبکه از طریق ping و TCP"""

    PING_TARGETS_EDGE = [
        ("Gateway", "192.168.91.62"),
        ("Inner Node", "192.168.91.36"),
        ("Overlay Subnet 1", "172.16.1.1"),
        ("KVM Subnet", "172.16.0.1"),
        ("Internet", "8.8.8.8"),
    ]

    PING_TARGETS_INNER = [
        ("Gateway", "192.168.91.62"),
        ("Edge Node", "192.168.91.35"),
        ("Internet", "8.8.8.8"),
    ]

    def __init__(self, executor: CommandExecutor, role: str):
        self._exec = executor
        self._role = role

    def check(self) -> ReportSection:
        """اجرای تمام تست‌های connectivity"""

    def _ping(self, label: str, target: str, count: int = 4) -> CheckResult:
        """اجرای ping و استخراج packet loss و RTT"""

    def _check_tcp_port(self, label: str, host: str, port: int) -> CheckResult:
        """بررسی TCP connectivity با nc -zv"""

    def _check_mgmt_ip(self, expected_ip: str) -> CheckResult:
        """بررسی IP اینترفیس mgmt"""

    def _check_port_8000(self) -> CheckResult:
        """بررسی دسترسی به پورت 8000 با curl (Inner)"""
```

### DNSChecker

```python
class DNSChecker:
    """بررسی پیکربندی DNS"""

    EXPECTED_NAMESERVERS = ["192.168.1.58", "192.168.1.100", "192.168.48.206"]

    def __init__(self, executor: CommandExecutor):
        self._exec = executor

    def check(self) -> ReportSection:
        """اجرای تمام بررسی‌های DNS"""

    def _check_resolv_conf(self) -> CheckResult:
        """بررسی /etc/resolv.conf برای nameserverهای مورد انتظار"""

    def _check_resolvectl(self) -> CheckResult:
        """بررسی resolvectl status"""

    def _check_dns_resolution(self) -> CheckResult:
        """تست host google.com 192.168.1.58"""
```

### RoutingChecker

```python
class RoutingChecker:
    """بررسی جدول مسیریابی"""

    EDGE_EXPECTED_ROUTES = [
        ("172.16.0.0/24", "kvm"),
        ("172.16.1.0/24", "kakado"),
    ]

    INNER_EXPECTED_ROUTES = [
        ("default", "mgmt", "192.168.91.62"),
    ]

    def __init__(self, executor: CommandExecutor, role: str):
        self._exec = executor
        self._role = role

    def check(self) -> ReportSection:
        """بررسی جدول مسیریابی"""

    def _check_route(self, prefix: str, dev: str, via: str = None) -> CheckResult:
        """بررسی وجود یک مسیر خاص در جدول مسیریابی"""
```

### BondChecker

```python
class BondChecker:
    """بررسی physical interface و bond در Inner Node"""

    def __init__(self, executor: CommandExecutor):
        self._exec = executor

    def check(self) -> ReportSection:
        """اجرای تمام بررسی‌های physical interface"""

    def _check_link_detected(self) -> CheckResult:
        """بررسی ethtool enp1s0 برای Link detected: yes"""

    def _check_interface_errors(self) -> CheckResult:
        """بررسی ip -s link show enp1s0 برای RX/TX errors"""

    def _check_bond_status(self) -> CheckResult:
        """بررسی /proc/net/bonding/bond0"""

    def _check_ovs_trunk(self) -> CheckResult:
        """بررسی trunk VLAN 911 در OVS برای enp1s0"""
```

### OVSChecker

```python
class OVSChecker:
    """بررسی Overlay interfaces در Edge Node"""

    EXPECTED_INTERFACES = {
        "mgmt": "192.168.91.35/27",
        "bond0": None,  # فقط UP بودن
        "kakado": "172.16.1.254/24",
        "kvm": "172.16.0.254/24",
    }

    def __init__(self, executor: CommandExecutor):
        self._exec = executor

    def check(self) -> ReportSection:
        """بررسی تمام Overlay interfaces"""

    def _check_interface_ip(self, iface: str, expected_ip: Optional[str]) -> CheckResult:
        """بررسی IP و وضعیت یک اینترفیس"""

    def _parse_ip_brief(self, output: str) -> dict:
        """پارس خروجی ip -br a به dict"""
```

### TransactionRunner

```python
class TransactionRunner:
    """اجرای tta init و پارس خروجی"""

    SECTIONS = ["DATABASE", "FIREWALL", "NETWORK"]
    TIMEOUT = 120

    def __init__(self, executor: CommandExecutor):
        self._exec = executor

    def run(self) -> ReportSection:
        """اجرای sudo tta init و پارس نتایج"""

    def _parse_output(self, output: str) -> List[CheckResult]:
        """
        پارس خروجی tta init:
        - جستجو برای SUCCESS/ERROR/FAILED در هر بخش
        - استخراج متن خطا برای هایلایت
        """
```

### ReportBuilder

```python
class ReportBuilder:
    """ساخت گزارش Markdown"""

    STATUS_ICONS = {
        "PASS": "✅",
        "FAIL": "❌",
        "WARN": "⚠️",
        "SKIP": "⏭️",
    }

    def build(self, report: HostReport) -> str:
        """ساخت گزارش کامل Markdown برای یک هاست"""

    def _build_header(self, report: HostReport) -> str:
        """ساخت header با نام هاست، IP و timestamp"""

    def _build_summary(self, report: HostReport) -> str:
        """ساخت خلاصه: تعداد PASS/FAIL/WARN"""

    def _build_section(self, section: ReportSection) -> str:
        """ساخت جدول Markdown برای یک section"""

    def _build_table(self, checks: List[CheckResult]) -> str:
        """
        ساخت جدول با ستون‌های:
        | Check | Status | Details |
        """

    def _format_status(self, result: CheckResult) -> str:
        """تبدیل status به icon + متن"""
```

### GitLabReporter

```python
class GitLabReporter:
    """ارسال گزارش به GitLab"""

    def __init__(self, config: Config):
        self._config = config

    def post_comment(self, report_markdown: str, host_name: str) -> bool:
        """ارسال کامنت به GitLab Issue - برگرداندن True در صورت موفقیت"""

    def _fallback_to_file(self, report_markdown: str, host_name: str) -> None:
        """ذخیره گزارش در فایل محلی در صورت شکست GitLab"""
```

### AuditOrchestrator

```python
class AuditOrchestrator:
    """هماهنگ‌کننده اصلی - ترتیب اجرا را مدیریت می‌کند"""

    def __init__(self, config: Config):
        self._config = config
        self._reporter = GitLabReporter(config)
        self._report_builder = ReportBuilder()

    def run(self) -> None:
        """
        ترتیب اجرا:
        1. Edge Node
        2. Inner Node
        """

    def _audit_host(self, host_config: HostConfig) -> HostReport:
        """
        اجرای تمام checkerها برای یک هاست:
        1. اتصال SSH
        2. اجرای checkerها بر اساس role
        3. ساخت HostReport
        """

    def _get_checkers(self, executor: CommandExecutor, role: str) -> List[BaseChecker]:
        """برگرداندن لیست checkerهای مناسب برای role"""
```

---

## Execution Flow

```
main()
  │
  ├── load Config (از بالای فایل)
  │
  └── AuditOrchestrator.run()
        │
        ├── [Edge Node]
        │     ├── SSHClient.connect()
        │     ├── CommandExecutor(ssh_client)
        │     ├── checkers = get_checkers("edge")
        │     │     ├── TransactionRunner
        │     │     ├── ServiceChecker (libvirtd, kakado-cgi)
        │     │     ├── OVSConfigChecker
        │     │     ├── OVSChecker (ip -br a)
        │     │     ├── NFTablesChecker (edge mode)
        │     │     ├── RoutingChecker (edge routes)
        │     │     ├── ConnectivityChecker (edge targets)
        │     │     ├── DNSChecker
        │     │     └── NAT/TCP checks (داخل ConnectivityChecker)
        │     ├── HostReport = collect results
        │     ├── markdown = ReportBuilder.build(report)
        │     ├── GitLabReporter.post_comment(markdown, "Edge")
        │     └── SSHClient.disconnect()
        │
        └── [Inner Node]
              ├── SSHClient.connect()
              ├── CommandExecutor(ssh_client)
              ├── checkers = get_checkers("inner")
              │     ├── TransactionRunner
              │     ├── ServiceChecker (openvswitch-switch, ssh)
              │     ├── OVSConfigChecker (inner mode)
              │     ├── BondChecker (enp1s0)
              │     ├── NFTablesChecker (inner mode - empty check)
              │     ├── RoutingChecker (default route)
              │     ├── ConnectivityChecker (inner targets)
              │     └── DNSChecker
              ├── HostReport = collect results
              ├── markdown = ReportBuilder.build(report)
              ├── GitLabReporter.post_comment(markdown, "Inner")
              └── SSHClient.disconnect()
```

---

## Report Format

### ساختار گزارش هر هاست

```markdown
## 🖥️ Edge Node Audit Report
**IP:** 192.168.91.35 | **Time:** 2024-01-15 10:30:00

### Summary
| Total | ✅ Pass | ❌ Fail | ⚠️ Warn |
|-------|---------|---------|---------|
| 28    | 24      | 3       | 1       |

---

### 🔄 TTA Init
| Check | Status | Details |
|-------|--------|---------|
| DATABASE | ✅ Pass | SUCCESS |
| FIREWALL | ✅ Pass | SUCCESS |
| NETWORK  | ❌ Fail | ERROR: Operation not supported |

```
[خروجی کامل خطا در بلوک کد]
```

---

### ⚙️ Services
| Check | Status | Details |
|-------|--------|---------|
| libvirtd | ✅ Pass | active (running) |
| kakado-cgi.service | ✅ Pass | active (running) |

---

### 🌐 OVS Configuration
| Check | Status | Details |
|-------|--------|---------|
| Bridge br0 | ✅ Pass | OVS 3.1.0 |
| bond0 trunk VLAN 911 | ✅ Pass | enp1s0 active |
| kakado tag 161 | ✅ Pass | configured |
| kvm tag 160 | ✅ Pass | configured |
| mgmt tag 911 | ✅ Pass | configured |

---

### 📡 Network Interfaces
| Check | Status | Details |
|-------|--------|---------|
| mgmt IP | ✅ Pass | 192.168.91.35/27 UP |
| bond0 | ✅ Pass | UP |
| kakado IP | ✅ Pass | 172.16.1.254/24 |
| kvm IP | ✅ Pass | 172.16.0.254/24 |

---

### 🔥 Firewall (nftables)
| Check | Status | Details |
|-------|--------|---------|
| forward policy | ✅ Pass | drop |
| forward_publish HTTP→172.16.1.1 | ✅ Pass | present |
| masquerade on mgmt | ✅ Pass | present |
| DNAT 91.35:80→172.16.1.1:80 | ✅ Pass | present |

---

### 🗺️ Routing Table
| Check | Status | Details |
|-------|--------|---------|
| 172.16.0.0/24 dev kvm | ✅ Pass | present |
| 172.16.1.0/24 dev kakado | ✅ Pass | present |

---

### 🔗 Connectivity
| Check | Status | Details |
|-------|--------|---------|
| Gateway 192.168.91.62 | ✅ Pass | RTT: 0.5ms, 0% loss |
| Inner Node 192.168.91.36 | ✅ Pass | RTT: 0.8ms, 0% loss |
| Overlay 172.16.1.1 | ✅ Pass | RTT: 1.2ms, 0% loss |
| KVM 172.16.0.1 | ✅ Pass | RTT: 0.9ms, 0% loss |
| Internet 8.8.8.8 | ✅ Pass | RTT: 15ms, 0% loss |
| TCP 172.16.1.2:5432 | ✅ Pass | open |

---

### 🌍 DNS
| Check | Status | Details |
|-------|--------|---------|
| /etc/resolv.conf | ✅ Pass | 3/3 nameservers present |
| DNS Resolution | ✅ Pass | google.com → 142.250.x.x |
```

---

## GitLab Integration

### API Call

```python
POST /api/v4/projects/{project_id}/issues/{issue_iid}/notes
Headers:
  PRIVATE-TOKEN: {gitlab_token}
  Content-Type: application/json
Body:
  {"body": "<markdown_report>"}
```

### Fallback

اگر GitLab در دسترس نباشد، گزارش در فایل `audit_report_{timestamp}.md` ذخیره می‌شود.

---

## Configuration Section (بالای فایل)

```python
# ============================================================
# CONFIGURATION - تنظیمات اتصال و GitLab
# ============================================================

CONFIG = Config(
    hosts=[
        HostConfig(
            name="Edge Node",
            ip="192.168.91.35",
            username="admin",
            password="YOUR_PASSWORD",
            role="edge",
        ),
        HostConfig(
            name="Inner Node",
            ip="192.168.91.36",
            username="admin",
            password="YOUR_PASSWORD",
            role="inner",
        ),
    ],
    gitlab_url="https://gitlab.example.com",
    gitlab_token="YOUR_GITLAB_TOKEN",
    gitlab_project_id=123,
    gitlab_issue_iid=456,
    ssh_timeout=30,
    command_timeout=120,
)
```

---

## Dependencies (requirements.txt)

```
paramiko>=3.4.0
requests>=2.31.0
```

---

## Error Handling Strategy

| خطا | رفتار |
|-----|-------|
| SSH ConnectionTimeout | ثبت خطا، ادامه به هاست بعدی |
| SSH AuthenticationFailed | ثبت خطا، skip تمام تست‌های هاست |
| Command Timeout | ثبت WARN، ادامه به تست بعدی |
| GitLab API Error | ذخیره در فایل محلی |
| Unexpected Exception | ثبت traceback، ادامه اجرا |

---

## Correctness Properties

### Property 1: Round-Trip پارس خروجی OVS
برای هر خروجی معتبر `ovs-vsctl show`، پارس کردن و سپس بازسازی باید اطلاعات یکسانی تولید کند.

### Property 2: Idempotence اجرای Checker
اجرای هر checker دو بار پشت سر هم باید نتایج یکسانی تولید کند (بدون تغییر وضعیت سیستم).

### Property 3: Completeness گزارش
تعداد کل CheckResult‌ها در HostReport باید برابر مجموع check‌های تمام section‌ها باشد.

### Property 4: Status Consistency
هر CheckResult با `is_critical=True` باید status برابر `FAIL` داشته باشد.

### Property 5: Summary Accuracy
مقادیر خلاصه (pass_count + fail_count + warn_count) باید برابر total_count باشد.
