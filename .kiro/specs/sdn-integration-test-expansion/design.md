# Design Document — SDN Integration Test Expansion

## Overview

این فیچر اسکریپت `monitor.py` را با شش محور اصلی گسترش می‌دهد:

1. **NodeConfigLoader** — خواندن فایل کانفیگ JSON هر هاست از طریق SSH و پارس کردن ساختار `underlay` و `overlay`
2. **UnderlayChecker** — اعتبارسنجی وضعیت واقعی underlay interfaces (bond، subif، management) در مقابل کانفیگ
3. **NFTablesChecker (بهبود)** — پوشش تمام انواع chain و rule به جای چند rule hardcoded
4. **IntegrationScenarioRunner** — اجرای سناریوهای end-to-end بین Edge و Inner (overlay، NAT، masquerade)
5. **DifferentialReporter** — ذخیره نتایج در JSON و مقایسه با اجرای قبلی
6. **بهبود DNSChecker و OVSConfigChecker/OVSChecker** — خواندن مقادیر مورد انتظار از کانفیگ به جای hardcode

تمام تغییرات در همان فایل `monitor.py` اعمال می‌شوند. هیچ فایل جدیدی ایجاد نمی‌شود.

---

## Architecture

### Component Diagram (وضعیت جدید)

```
┌─────────────────────────────────────────────────────────────────────┐
│                            monitor.py                               │
│                                                                     │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │                      AuditOrchestrator                        │  │
│  │  run() → per-host audit → IntegrationScenarioRunner          │  │
│  │        → DifferentialReporter                                 │  │
│  └──────────────────────────────────────────────────────────────┘  │
│         │                                                           │
│  ┌──────┴──────────────────────────────────────────────────────┐   │
│  │  Per-Host Checkers                                           │   │
│  │  ┌─────────────────┐  ┌──────────────────┐                  │   │
│  │  │ NodeConfigLoader│  │  UnderlayChecker  │                  │   │
│  │  │ (NEW)           │  │  (NEW)            │                  │   │
│  │  └─────────────────┘  └──────────────────┘                  │   │
│  │  ┌─────────────────┐  ┌──────────────────┐                  │   │
│  │  │ NFTablesChecker │  │  DNSChecker       │                  │   │
│  │  │ (IMPROVED)      │  │  (IMPROVED)       │                  │   │
│  │  └─────────────────┘  └──────────────────┘                  │   │
│  │  ┌─────────────────┐  ┌──────────────────┐                  │   │
│  │  │OVSConfigChecker │  │  OVSChecker       │                  │   │
│  │  │ (IMPROVED)      │  │  (IMPROVED)       │                  │   │
│  │  └─────────────────┘  └──────────────────┘                  │   │
│  └──────────────────────────────────────────────────────────────┘   │
│                                                                     │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │  Cross-Host Components                                        │  │
│  │  ┌──────────────────────────┐  ┌──────────────────────────┐  │  │
│  │  │ IntegrationScenarioRunner│  │   DifferentialReporter   │  │  │
│  │  │ (NEW)                    │  │   (NEW)                  │  │  │
│  │  └──────────────────────────┘  └──────────────────────────┘  │  │
│  └──────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

### Data Flow

```
JSON Config File (on host)
        │
        ▼
  NodeConfigLoader.load()
        │
        ▼
  NodeConfig (dataclass)
   ├── underlay: UnderlayConfig
   │     ├── bridge: str
   │     ├── interfaces: Dict[str, InterfaceConfig]
   │     └── dns_servers: List[str]
   └── overlay: OverlayConfig
         ├── interfaces: Dict[str, OverlayInterface]
         ├── publish_list: List[PublishRule]
         └── access_list: List[str]
        │
        ├──► UnderlayChecker(node_config)
        ├──► DNSChecker(dns_servers=node_config.underlay.dns_servers)
        ├──► OVSConfigChecker(node_config)
        └──► OVSChecker(node_config)
```

---

## Components and Interfaces

### 1. NodeConfig (dataclass‌های جدید)

```python
@dataclass
class ManagementInterfaceOptions:
    tag: int
    addresses: List[str]
    gateway: str

@dataclass
class BondInterfaceOptions:
    interfaces: List[str]   # اینترفیس‌های فیزیکی عضو bond
    type: str               # "trunks" | "access"
    options: dict           # {"trunks": [911]} یا {"access": 911}

@dataclass
class SubifInterfaceOptions:
    tag: int
    addresses: List[str]

@dataclass
class InterfaceConfig:
    name: str
    type: str               # "managment" | "bond" | "subif"
    options: Union[ManagementInterfaceOptions, BondInterfaceOptions, SubifInterfaceOptions]

@dataclass
class OverlayInterface:
    name: str
    type: str               # "kakado" | "kvm"
    tag: int
    addresses: List[str]

@dataclass
class PublishRule:
    private_address: str
    private_port: int
    public_address: str
    public_port: int

@dataclass
class UnderlayConfig:
    bridge: str
    interfaces: List[InterfaceConfig]
    dns_servers: List[str]

@dataclass
class OverlayConfig:
    interfaces: List[OverlayInterface]
    publish_list: List[PublishRule]
    access_list: List[str]

@dataclass
class NodeConfig:
    node_type: str          # "EDGE" | "INNER"
    port: int
    underlay: UnderlayConfig
    overlay: Optional[OverlayConfig] = None
```

### 2. NodeConfigLoader (کلاس جدید)

```python
class NodeConfigLoader:
    """خواندن و پارس کردن فایل کانفیگ JSON هاست از طریق SSH"""

    DEFAULT_DNS_SERVERS = ["192.168.1.58", "192.168.1.100", "192.168.48.206"]

    def __init__(self, executor: CommandExecutor, config_path: str):
        self._exec = executor
        self._config_path = config_path

    def load(self) -> NodeConfig:
        """
        خواندن فایل JSON از مسیر config_path روی هاست از طریق SSH.
        - اگر فایل وجود نداشت یا قابل پارس نبود: ConfigLoadError log + fallback
        - برگرداندن NodeConfig
        """

    def _parse_underlay(self, data: dict) -> UnderlayConfig:
        """پارس بخش underlay از dict"""

    def _parse_interface(self, name: str, iface_data: dict) -> InterfaceConfig:
        """پارس یک interface بر اساس type آن"""

    def _parse_overlay(self, data: dict) -> Optional[OverlayConfig]:
        """پارس بخش overlay از dict (اگر وجود داشت)"""
```

**رفتار fallback:** اگر فایل کانفیگ قابل خواندن نباشد، `NodeConfigLoader` یک `NodeConfig` با مقادیر پیش‌فرض برمی‌گرداند و خطا را log می‌کند. این اطمینان می‌دهد که checker‌های دیگر بدون crash ادامه می‌دهند.

### 3. تغییر در HostConfig

```python
@dataclass
class HostConfig:
    name: str
    ip: str
    username: str
    password: str
    role: str                           # "edge" | "inner"
    node_config_path: Optional[str] = None  # مسیر فایل کانفیگ JSON روی هاست
```

### 4. UnderlayChecker (کلاس جدید)

```python
class UnderlayChecker:
    """اعتبارسنجی underlay interfaces در مقابل NodeConfig"""

    def __init__(self, executor: CommandExecutor, node_config: NodeConfig):
        self._exec = executor
        self._config = node_config

    def check(self) -> ReportSection:
        """اجرای تمام بررسی‌های underlay"""

    def _check_management_interface(self, iface: InterfaceConfig) -> List[CheckResult]:
        """
        بررسی management interface:
        - وجود interface در سیستم (ip link show)
        - VLAN tag در OVS bridge (ovs-vsctl list port)
        - آدرس IP روی interface (ip addr show)
        - default gateway (ip route show default)
        """

    def _check_bond_interface(self, iface: InterfaceConfig) -> List[CheckResult]:
        """
        بررسی bond interface:
        - وجود اینترفیس‌های فیزیکی عضو (ip link show)
        - VLAN trunk‌ها در OVS port (ovs-vsctl list port)
        """

    def _check_subif_interface(self, iface: InterfaceConfig) -> List[CheckResult]:
        """
        بررسی subif interface:
        - وجود sub-interface با VLAN tag در OVS (ovs-vsctl list port)
        - آدرس IP روی interface (ip addr show)
        """
```

### 5. NFTablesChecker (بهبود)

متدهای جدید به کلاس موجود اضافه می‌شوند:

```python
# متدهای جدید در NFTablesChecker:

def _check_all_chains(self, ruleset: str) -> CheckResult:
    """
    شناسایی تمام chain‌های موجود در ruleset.
    - استخراج نام، نوع (filter/nat) و hook هر chain
    - گزارش تعداد کل chain‌ها
    - اگر هیچ chain‌ای نبود: EMPTY_RULESET
    """

def _check_input_policy(self, ruleset: str) -> CheckResult:
    """
    استخراج و بررسی policy chain input.
    - جستجو برای: chain input { type filter hook input ... policy X; }
    - گزارش policy یافت‌شده
    """

def _check_forward_accept_rules(self, ruleset: str) -> CheckResult:
    """
    استخراج rule‌های accept در chain forward.
    - جستجو برای: ip daddr X accept
    - گزارش مبدأ و مقصد هر rule
    - شمارش تعداد rule‌های accept
    """

def _check_forward_drop_rules(self, ruleset: str) -> CheckResult:
    """
    استخراج rule‌های drop در chain forward.
    - جستجو برای: drop در chain forward
    - گزارش شرایط هر rule
    - شمارش تعداد rule‌های drop
    """

def _count_chain_rules(self, ruleset: str, chain_name: str) -> int:
    """شمارش تعداد rule‌های یک chain خاص"""
```

**تغییر در متد `check()`:** برای role `edge`، متدهای جدید `_check_all_chains`، `_check_input_policy`، `_check_forward_accept_rules` و `_check_forward_drop_rules` به لیست checks اضافه می‌شوند.

### 6. IntegrationScenarioRunner (کلاس جدید)

```python
@dataclass
class ScenarioResult:
    """نتیجه یک سناریوی integration"""
    scenario_name: str
    hosts_involved: List[str]
    overall_status: str     # "PASS" | "FAIL"
    steps: List[CheckResult]

class IntegrationScenarioRunner:
    """اجرای سناریوهای integration بین Edge و Inner"""

    def __init__(
        self,
        edge_executor: CommandExecutor,
        inner_executor: CommandExecutor,
        edge_config: NodeConfig,
        inner_config: NodeConfig,
    ):
        self._edge = edge_executor
        self._inner = inner_executor
        self._edge_cfg = edge_config
        self._inner_cfg = inner_config

    def run_all(self) -> ReportSection:
        """اجرای تمام سناریوها و برگرداندن ReportSection"""

    def _scenario_overlay_connectivity(self) -> ScenarioResult:
        """
        سناریو 1: Overlay bidirectional ping
        - Edge → Inner: ping به آدرس overlay kakado در Inner
        - Inner → Edge: ping به آدرس overlay kvm در Edge
        - وضعیت: BIDIRECTIONAL_PASS | ASYMMETRIC_FAIL | BIDIRECTIONAL_FAIL
        """

    def _scenario_nat_dnat(self) -> ScenarioResult:
        """
        سناریو 2: NAT/DNAT از Inner به Edge
        - برای هر rule در publish_list: TCP connect از Inner به public_address:public_port
        - وضعیت هر rule: WORKING | BROKEN
        - وضعیت کلی: ALL_RULES_WORKING | PARTIAL_FAIL | ALL_BROKEN
        """

    def _scenario_masquerade(self) -> ScenarioResult:
        """
        سناریو 3: Masquerade consistency check
        - ping از Inner به اینترنت (8.8.8.8)
        - بررسی وجود masquerade rule در nftables Edge
        - مقایسه نتیجه ping با وضعیت rule
        - وضعیت: CONSISTENT | INCONSISTENT
        """

    def _ping_from(
        self, executor: CommandExecutor, target: str, label: str
    ) -> CheckResult:
        """اجرای ping از یک executor و برگرداندن CheckResult"""

    def _tcp_connect_from(
        self, executor: CommandExecutor, host: str, port: int, label: str
    ) -> CheckResult:
        """اجرای TCP connect از یک executor"""
```

### 7. DifferentialReporter (کلاس جدید)

```python
class DifferentialReporter:
    """ذخیره نتایج و مقایسه با اجرای قبلی"""

    MAX_HISTORY_FILES = 10
    RESULTS_DIR = "."           # دایرکتوری ذخیره فایل‌های JSON
    FILE_PREFIX = "audit_results_"

    def __init__(self, results_dir: str = "."):
        self._dir = results_dir

    def save_results(self, reports: List[HostReport]) -> str:
        """
        ذخیره نتایج در فایل JSON با timestamp.
        فرمت نام: audit_results_YYYYMMDD_HHMMSS.json
        برگرداندن مسیر فایل ذخیره‌شده.
        """

    def load_previous(self) -> Optional[dict]:
        """
        خواندن آخرین فایل نتیجه (قبل از اجرای جاری).
        اگر فایلی وجود نداشت: None برمی‌گرداند.
        """

    def generate_diff_section(
        self, current: List[HostReport], previous: Optional[dict]
    ) -> Optional[ReportSection]:
        """
        مقایسه نتایج جاری با قبلی.
        - اگر previous=None: None برمی‌گرداند
        - اگر تفاوتی نبود: CheckResult با پیام "No changes since last run"
        - اگر تفاوت بود: CheckResult‌هایی با نماد 🔴 NEW FAIL یا 🟢 FIXED
        """

    def cleanup_old_files(self) -> None:
        """
        حذف فایل‌های قدیمی‌تر از MAX_HISTORY_FILES.
        نگه داشتن MAX_HISTORY_FILES فایل جدیدتر.
        """

    def _serialize_reports(self, reports: List[HostReport]) -> dict:
        """تبدیل HostReport‌ها به dict قابل JSON"""

    def _flatten_checks(self, data: dict) -> Dict[str, str]:
        """
        تبدیل ساختار nested به dict مسطح:
        {"HostName::SectionTitle::CheckName": "PASS|FAIL|WARN"}
        """
```

---

## Data Models

### ساختار فایل JSON ذخیره‌شده توسط DifferentialReporter

```json
{
  "timestamp": "2024-01-15T10:30:00",
  "hosts": {
    "Edge Node": {
      "ip": "192.168.91.35",
      "sections": {
        "TTA Init": {
          "tta init — DATABASE": "PASS",
          "tta init — FIREWALL": "PASS"
        },
        "Firewall (nftables)": {
          "forward policy": "PASS",
          "all chains": "PASS"
        }
      }
    },
    "Inner Node": {
      "ip": "192.168.91.36",
      "sections": {}
    }
  }
}
```

### ساختار ScenarioResult در گزارش

```markdown
### 🔀 Integration Scenarios

#### Scenario 1: Overlay Bidirectional Connectivity
**Hosts:** Edge Node ↔ Inner Node
**Status:** ✅ PASS

| Step | Status | Details |
|------|--------|---------|
| Edge → Inner (kakado) | ✅ PASS | RTT: 1.2ms, 0% loss |
| Inner → Edge (kvm) | ✅ PASS | RTT: 0.9ms, 0% loss |

#### Scenario 2: NAT/DNAT Port Forwarding
**Hosts:** Inner Node → Edge Node
**Status:** ✅ ALL_RULES_WORKING

| Rule | Status | Details |
|------|--------|---------|
| 192.168.91.35:80 → 172.16.1.1:80 | ✅ WORKING | TCP open |
| 192.168.91.35:44000 → 172.16.0.8:22 | ✅ WORKING | TCP open |
```

---

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Config Round-Trip

*For any* valid `NodeConfig` object, serializing it to a JSON-compatible dict and then parsing it back with `NodeConfigLoader` should produce an equivalent `NodeConfig` with identical field values.

**Validates: Requirements 1.9**

---

### Property 2: Interface Completeness

*For any* valid node config JSON with N interfaces in `underlay.interfaces`, parsing it should produce a `NodeConfig` whose `underlay.interfaces` list contains exactly N entries, each with the correct `name`, `type`, and `options` fields.

**Validates: Requirements 1.3, 1.4, 1.5, 1.6**

---

### Property 3: DNS Server Extraction

*For any* valid node config JSON containing a `underlay.dns_servers` list of M entries, the parsed `NodeConfig.underlay.dns_servers` should contain exactly those M entries in the same order.

**Validates: Requirements 1.7, 10.1**

---

### Property 4: NFTables Chain Idempotence

*For any* valid `nft list ruleset` output string, parsing it twice with `_check_all_chains` should produce identical results — the same chain names, types, hooks, and rule counts.

**Validates: Requirements 3.10**

---

### Property 5: NFTables Chain Coverage

*For any* `nft list ruleset` output containing N distinct `chain` blocks, `_check_all_chains` should identify exactly N chains.

**Validates: Requirements 3.1**

---

### Property 6: Overlay Scenario Status Classification

*For any* combination of ping results from Edge→Inner and Inner→Edge (success or failure), the `_scenario_overlay_connectivity` method should classify the status as:
- `BIDIRECTIONAL_PASS` if and only if both pings succeed
- `ASYMMETRIC_FAIL` if and only if exactly one ping succeeds
- `BIDIRECTIONAL_FAIL` if and only if both pings fail

**Validates: Requirements 4.3, 4.4, 4.5**

---

### Property 7: NAT Rule Coverage

*For any* `publish_list` with N entries in the edge node config, `_scenario_nat_dnat` should produce exactly N step results — one TCP connectivity test per rule.

**Validates: Requirements 5.4**

---

### Property 8: Masquerade Consistency Classification

*For any* combination of (ping_to_internet_result, masquerade_rule_present), the `_scenario_masquerade` method should classify the status as:
- `CONSISTENT` if ping succeeds and masquerade rule is present, OR ping fails and masquerade rule is absent
- `INCONSISTENT` if ping succeeds but masquerade rule is absent, OR ping fails but masquerade rule is present

**Validates: Requirements 6.5, 6.6**

---

### Property 9: Differential Status Transition Labeling

*For any* pair of check result sets (previous, current), the `generate_diff_section` method should label every check that changed from PASS to FAIL with `🔴 NEW FAIL`, and every check that changed from FAIL to PASS with `🟢 FIXED`, with no other checks appearing in the diff output.

**Validates: Requirements 7.3, 7.4, 7.5**

---

### Property 10: History File Retention

*For any* number of existing result files N > MAX_HISTORY_FILES, after calling `cleanup_old_files()`, the number of remaining files should be exactly MAX_HISTORY_FILES, and they should be the N most recent files.

**Validates: Requirements 7.7**

---

### Property 11: Underlay Checker Coverage

*For any* `NodeConfig` with M management interfaces, K bond interfaces, and J subif interfaces, `UnderlayChecker.check()` should produce at least M + K + J `CheckResult` entries — one per interface in the config.

**Validates: Requirements 2.1, 2.5, 2.7**

---

## Error Handling

| خطا | کامپوننت | رفتار |
|-----|----------|-------|
| فایل کانفیگ JSON وجود ندارد | NodeConfigLoader | log خطا، برگرداندن NodeConfig با مقادیر پیش‌فرض |
| JSON نامعتبر | NodeConfigLoader | log خطا، برگرداندن NodeConfig با مقادیر پیش‌فرض |
| فیلد اجباری در JSON وجود ندارد | NodeConfigLoader | log warning، استفاده از مقدار پیش‌فرض برای آن فیلد |
| SSH executor برای یک هاست در IntegrationScenarioRunner در دسترس نباشد | IntegrationScenarioRunner | سناریو را با وضعیت SKIP ثبت کن |
| خطا در اجرای دستور در UnderlayChecker | UnderlayChecker | CheckResult با status=FAIL و جزئیات خطا |
| فایل نتیجه قبلی خراب باشد | DifferentialReporter | log warning، ادامه بدون مقایسه |
| دایرکتوری ذخیره نتایج قابل نوشتن نباشد | DifferentialReporter | log خطا، ادامه بدون ذخیره |
| node_config_path در HostConfig تنظیم نشده باشد | AuditOrchestrator | UnderlayChecker را skip کن، DNSChecker با مقادیر hardcoded اجرا شود |

---

## Testing Strategy

### رویکرد دوگانه

**Unit Tests (example-based):**
- تست `NodeConfigLoader` با فایل‌های JSON نمونه (edge config، inner config، config ناقص)
- تست `NFTablesChecker` با رشته‌های ruleset نمونه
- تست `DifferentialReporter.generate_diff_section` با جفت‌های نتیجه مشخص
- تست edge case‌ها: فایل کانفیگ خالی، ruleset خالی، publish_list خالی

**Property-Based Tests:**
- کتابخانه: `hypothesis` (Python)
- حداقل ۱۰۰ iteration برای هر property
- Tag format: `# Feature: sdn-integration-test-expansion, Property N: <property_text>`

**Integration Tests (manual / با SSH mock):**
- تست `UnderlayChecker` با mock SSH executor
- تست `IntegrationScenarioRunner` با mock executor‌های edge و inner
- تست کامل `AuditOrchestrator` با mock SSH

### Property Test Configuration

```python
from hypothesis import given, settings
from hypothesis import strategies as st

@settings(max_examples=100)
@given(st.from_type(NodeConfig))
def test_config_round_trip(node_config):
    # Feature: sdn-integration-test-expansion, Property 1: Config Round-Trip
    ...

@settings(max_examples=100)
@given(st.lists(st.text(), min_size=0, max_size=20))
def test_dns_server_extraction(dns_servers):
    # Feature: sdn-integration-test-expansion, Property 3: DNS Server Extraction
    ...
```

### تست‌های Unit مهم

```python
def test_nftables_empty_ruleset():
    """Requirement 3.9: EMPTY_RULESET برای ruleset خالی"""
    checker = NFTablesChecker(mock_executor, "edge")
    result = checker._check_all_chains("")
    assert result.status == "FAIL"
    assert "EMPTY_RULESET" in result.details

def test_differential_no_changes():
    """Requirement 7.6: پیام No changes وقتی تفاوتی نیست"""
    reporter = DifferentialReporter()
    section = reporter.generate_diff_section(current_reports, same_previous)
    assert "No changes since last run" in section.checks[0].details

def test_config_loader_fallback():
    """Requirement 1.8: fallback به مقادیر پیش‌فرض"""
    loader = NodeConfigLoader(mock_executor_with_missing_file, "/nonexistent.json")
    config = loader.load()
    assert config.underlay.dns_servers == NodeConfigLoader.DEFAULT_DNS_SERVERS
```
