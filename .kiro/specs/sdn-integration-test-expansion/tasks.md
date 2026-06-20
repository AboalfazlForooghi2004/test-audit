# Implementation Plan: SDN Integration Test Expansion


## Overview

گسترش `monitor.py` با اضافه کردن NodeConfigLoader، UnderlayChecker، بهبود NFTablesChecker، IntegrationScenarioRunner، DifferentialReporter و بهبود DNSChecker/OVSChecker. تمام تغییرات در همان فایل `monitor.py` اعمال می‌شوند.

## Tasks

- [x] 1. اضافه کردن NodeConfig dataclasses و NodeConfigLoader به monitor.py
  - [x] 1.1 تعریف dataclass‌های جدید: `ManagementInterfaceOptions`، `BondInterfaceOptions`، `SubifInterfaceOptions`، `InterfaceConfig`، `OverlayInterface`، `PublishRule`، `UnderlayConfig`، `OverlayConfig`، `NodeConfig`
    - این dataclass‌ها را بعد از بخش `DATA CLASSES` موجود در `monitor.py` اضافه کن
    - از `Union` و `Optional` از `typing` استفاده کن
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7_
  - [x] 1.2 پیاده‌سازی کلاس `NodeConfigLoader` با متدهای `load()`، `_parse_underlay()`، `_parse_interface()`، `_parse_overlay()`
    - فایل JSON را از طریق SSH executor بخوان (`cat <config_path>`)
    - اگر فایل وجود نداشت یا JSON نامعتبر بود: log خطا و برگرداندن `NodeConfig` با مقادیر پیش‌فرض (fallback)
    - `DEFAULT_DNS_SERVERS = ["192.168.1.58", "192.168.1.100", "192.168.48.206"]` را به عنوان class attribute تعریف کن
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 1.8_
  - [ ]* 1.3 نوشتن property test برای Config Round-Trip
    - **Property 1: Config Round-Trip**
    - **Validates: Requirements 1.9**
    - با `hypothesis` یک `NodeConfig` تولید کن، آن را به dict سریالایز کن، دوباره پارس کن و مقایسه کن
    - از `@settings(max_examples=100)` استفاده کن
    - Tag: `# Feature: sdn-integration-test-expansion, Property 1: Config Round-Trip`
  - [ ]* 1.4 نوشتن property test برای Interface Completeness
    - **Property 2: Interface Completeness**
    - **Validates: Requirements 1.3, 1.4, 1.5, 1.6**
    - با `hypothesis` یک JSON با N interface تولید کن و تأیید کن که پارس شده دقیقاً N entry دارد
    - Tag: `# Feature: sdn-integration-test-expansion, Property 2: Interface Completeness`
  - [ ]* 1.5 نوشتن property test برای DNS Server Extraction
    - **Property 3: DNS Server Extraction**
    - **Validates: Requirements 1.7, 10.1**
    - با `hypothesis` یک لیست DNS server تولید کن و تأیید کن که پارس شده همان M entry را به همان ترتیب دارد
    - Tag: `# Feature: sdn-integration-test-expansion, Property 3: DNS Server Extraction`
  - [ ]* 1.6 نوشتن unit test برای fallback رفتار NodeConfigLoader
    - تست `Requirement 1.8`: وقتی فایل وجود ندارد، `dns_servers` باید برابر `DEFAULT_DNS_SERVERS` باشد
    - تست JSON نامعتبر و فیلد اجباری گمشده

- [x] 2. بهبود HostConfig برای پشتیبانی از `node_config_path`
  - [x] 2.1 اضافه کردن فیلد `node_config_path: Optional[str] = None` به dataclass `HostConfig` موجود در `monitor.py`
    - این تغییر backward-compatible است (مقدار پیش‌فرض `None`)
    - _Requirements: 8.1, 8.2_
  - [x] 2.2 به‌روزرسانی نمونه‌های `HostConfig` در `CONFIG` برای اضافه کردن `node_config_path` (می‌تواند `None` بماند تا بعداً تنظیم شود)
    - _Requirements: 8.1, 8.2_

- [x] 3. پیاده‌سازی UnderlayChecker
  - [x] 3.1 پیاده‌سازی کلاس `UnderlayChecker` با متد `check()` و متدهای خصوصی `_check_management_interface()`، `_check_bond_interface()`، `_check_subif_interface()`
    - `_check_management_interface`: بررسی وجود interface (`ip link show`)، VLAN tag در OVS (`ovs-vsctl list port`)، آدرس IP (`ip addr show`)، default gateway (`ip route show default`)
    - `_check_bond_interface`: بررسی وجود اینترفیس‌های فیزیکی عضو (`ip link show`)، VLAN trunk‌ها در OVS port (`ovs-vsctl list port`)
    - `_check_subif_interface`: بررسی وجود sub-interface با VLAN tag در OVS (`ovs-vsctl list port`)، آدرس IP (`ip addr show`)
    - اگر interface یافت نشد: status=`MISSING`، is_critical=True
    - اگر پیکربندی متفاوت بود: status=`MISCONFIGURED`، تفاوت را در details گزارش بده
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9, 2.10_
  - [ ]* 3.2 نوشتن property test برای Underlay Checker Coverage
    - **Property 11: Underlay Checker Coverage**
    - **Validates: Requirements 2.1, 2.5, 2.7**
    - با `hypothesis` یک `NodeConfig` با M management، K bond، J subif interface تولید کن و تأیید کن که `check()` حداقل M+K+J `CheckResult` تولید می‌کند
    - Tag: `# Feature: sdn-integration-test-expansion, Property 11: Underlay Checker Coverage`
  - [ ]* 3.3 نوشتن unit tests برای UnderlayChecker با mock SSH executor
    - تست MISSING interface (Requirement 2.9)
    - تست MISCONFIGURED interface (Requirement 2.10)
    - تست management interface با tag، addresses، gateway

- [x] 4. بهبود NFTablesChecker برای پوشش تمام انواع rule
  - [x] 4.1 اضافه کردن متد `_check_all_chains(self, ruleset: str) -> CheckResult` به کلاس `NFTablesChecker` موجود
    - استخراج نام، نوع (filter/nat) و hook هر chain از ruleset
    - گزارش تعداد کل chain‌ها
    - اگر هیچ chain‌ای نبود: status=`FAIL`، details حاوی `EMPTY_RULESET`
    - _Requirements: 3.1, 3.9_
  - [x] 4.2 اضافه کردن متد `_check_input_policy(self, ruleset: str) -> CheckResult` به `NFTablesChecker`
    - جستجو برای chain input با hook input و استخراج policy
    - _Requirements: 3.3_
  - [x] 4.3 اضافه کردن متدهای `_check_forward_accept_rules(self, ruleset: str) -> CheckResult` و `_check_forward_drop_rules(self, ruleset: str) -> CheckResult` به `NFTablesChecker`
    - `_check_forward_accept_rules`: استخراج rule‌های accept در chain forward، گزارش مبدأ و مقصد، شمارش تعداد
    - `_check_forward_drop_rules`: استخراج rule‌های drop در chain forward، گزارش شرایط، شمارش تعداد
    - _Requirements: 3.7, 3.8_
  - [x] 4.4 اضافه کردن متد `_count_chain_rules(self, ruleset: str, chain_name: str) -> int` و به‌روزرسانی متد `check()` برای role `edge` تا متدهای جدید را فراخوانی کند
    - _Requirements: 3.2, 3.4, 3.5, 3.6_
  - [ ]* 4.5 نوشتن property test برای NFTables Chain Idempotence
    - **Property 4: NFTables Chain Idempotence**
    - **Validates: Requirements 3.10**
    - با `hypothesis` یک رشته ruleset تولید کن و تأیید کن که دو بار فراخوانی `_check_all_chains` نتیجه یکسانی می‌دهد
    - Tag: `# Feature: sdn-integration-test-expansion, Property 4: NFTables Chain Idempotence`
  - [ ]* 4.6 نوشتن property test برای NFTables Chain Coverage
    - **Property 5: NFTables Chain Coverage**
    - **Validates: Requirements 3.1**
    - با `hypothesis` یک ruleset با N chain block تولید کن و تأیید کن که `_check_all_chains` دقیقاً N chain شناسایی می‌کند
    - Tag: `# Feature: sdn-integration-test-expansion, Property 5: NFTables Chain Coverage`
  - [ ]* 4.7 نوشتن unit test برای EMPTY_RULESET
    - تست `Requirement 3.9`: `_check_all_chains("")` باید status=`FAIL` و details حاوی `EMPTY_RULESET` برگرداند

- [x] 5. Checkpoint — اطمینان از صحت کامپوننت‌های پایه
  - Ensure all tests pass, ask the user if questions arise.

- [x] 6. پیاده‌سازی IntegrationScenarioRunner
  - [x] 6.1 تعریف dataclass `ScenarioResult` و پیاده‌سازی کلاس `IntegrationScenarioRunner` با متدهای `run_all()`، `_ping_from()`، `_tcp_connect_from()`
    - `_ping_from`: اجرای `ping -c 3 -W 2 <target>` از executor و پارس کردن latency و packet loss
    - `_tcp_connect_from`: اجرای `nc -zw3 <host> <port>` از executor
    - _Requirements: 4.6, 5.1_
  - [x] 6.2 پیاده‌سازی `_scenario_overlay_connectivity()`
    - Edge → Inner: ping به آدرس overlay kakado در Inner
    - Inner → Edge: ping به آدرس overlay kvm در Edge
    - طبقه‌بندی: `BIDIRECTIONAL_PASS` | `ASYMMETRIC_FAIL` | `BIDIRECTIONAL_FAIL`
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.6_
  - [ ]* 6.3 نوشتن property test برای Overlay Scenario Status Classification
    - **Property 6: Overlay Scenario Status Classification**
    - **Validates: Requirements 4.3, 4.4, 4.5**
    - با `hypothesis` ترکیب‌های (ping_edge_to_inner, ping_inner_to_edge) تولید کن و طبقه‌بندی را تأیید کن
    - Tag: `# Feature: sdn-integration-test-expansion, Property 6: Overlay Scenario Status Classification`
  - [x] 6.4 پیاده‌سازی `_scenario_nat_dnat()`
    - برای هر rule در `publish_list`: TCP connect از Inner به `public_address:public_port`
    - وضعیت هر rule: `WORKING` | `BROKEN`
    - وضعیت کلی: `ALL_RULES_WORKING` | `PARTIAL_FAIL` | `ALL_BROKEN`
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5_
  - [ ]* 6.5 نوشتن property test برای NAT Rule Coverage
    - **Property 7: NAT Rule Coverage**
    - **Validates: Requirements 5.4**
    - با `hypothesis` یک `publish_list` با N entry تولید کن و تأیید کن که `_scenario_nat_dnat` دقیقاً N step result تولید می‌کند
    - Tag: `# Feature: sdn-integration-test-expansion, Property 7: NAT Rule Coverage`
  - [x] 6.6 پیاده‌سازی `_scenario_masquerade()`
    - ping از Inner به `8.8.8.8`
    - بررسی وجود masquerade rule در nftables Edge
    - مقایسه نتیجه ping با وضعیت rule
    - وضعیت: `CONSISTENT` | `INCONSISTENT`
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6_
  - [ ]* 6.7 نوشتن property test برای Masquerade Consistency Classification
    - **Property 8: Masquerade Consistency Classification**
    - **Validates: Requirements 6.5, 6.6**
    - با `hypothesis` ترکیب‌های (ping_result, masquerade_rule_present) تولید کن و طبقه‌بندی را تأیید کن
    - Tag: `# Feature: sdn-integration-test-expansion, Property 8: Masquerade Consistency Classification`
  - [ ]* 6.8 نوشتن unit tests برای IntegrationScenarioRunner با mock executor‌ها
    - تست ASYMMETRIC_FAIL (یک جهت موفق، یک جهت ناموفق)
    - تست PARTIAL_FAIL در NAT/DNAT
    - تست INCONSISTENT در masquerade

- [x] 7. پیاده‌سازی DifferentialReporter
  - [x] 7.1 پیاده‌سازی کلاس `DifferentialReporter` با متدهای `save_results()`، `load_previous()`، `_serialize_reports()`، `_flatten_checks()`
    - `save_results`: ذخیره در `audit_results_YYYYMMDD_HHMMSS.json`
    - `_flatten_checks`: تبدیل به dict مسطح با کلید `"HostName::SectionTitle::CheckName"`
    - _Requirements: 7.1, 7.2_
  - [x] 7.2 پیاده‌سازی `generate_diff_section()` و `cleanup_old_files()`
    - `generate_diff_section`: مقایسه نتایج جاری با قبلی، تولید `🔴 NEW FAIL` و `🟢 FIXED`
    - اگر تفاوتی نبود: پیام `No changes since last run`
    - `cleanup_old_files`: نگه داشتن `MAX_HISTORY_FILES=10` فایل جدیدتر
    - _Requirements: 7.3, 7.4, 7.5, 7.6, 7.7_
  - [ ]* 7.3 نوشتن property test برای Differential Status Transition Labeling
    - **Property 9: Differential Status Transition Labeling**
    - **Validates: Requirements 7.3, 7.4, 7.5**
    - با `hypothesis` جفت‌های (previous_checks, current_checks) تولید کن و تأیید کن که فقط تغییرات PASS→FAIL و FAIL→PASS در diff ظاهر می‌شوند
    - Tag: `# Feature: sdn-integration-test-expansion, Property 9: Differential Status Transition Labeling`
  - [ ]* 7.4 نوشتن property test برای History File Retention
    - **Property 10: History File Retention**
    - **Validates: Requirements 7.7**
    - با `hypothesis` N > MAX_HISTORY_FILES فایل نتیجه تولید کن و تأیید کن که بعد از `cleanup_old_files()` دقیقاً MAX_HISTORY_FILES فایل جدیدتر باقی می‌مانند
    - Tag: `# Feature: sdn-integration-test-expansion, Property 10: History File Retention`
  - [ ]* 7.5 نوشتن unit tests برای DifferentialReporter
    - تست `Requirement 7.6`: وقتی تفاوتی نیست، پیام `No changes since last run` باشد
    - تست فایل نتیجه قبلی خراب (log warning، ادامه بدون مقایسه)
    - تست دایرکتوری غیرقابل نوشتن

- [x] 8. Checkpoint — اطمینان از صحت کامپوننت‌های جدید
  - Ensure all tests pass, ask the user if questions arise.

- [x] 9. بهبود DNSChecker برای خواندن از NodeConfig
  - [x] 9.1 به‌روزرسانی کلاس `DNSChecker` موجود تا `dns_servers` را از `NodeConfig.underlay.dns_servers` بخواند
    - اگر `node_config` موجود نبود یا `dns_servers` خالی بود: از `DEFAULT_DNS_SERVERS` استفاده کن
    - _Requirements: 10.1, 10.2, 10.3, 10.4, 10.5_
  - [ ]* 9.2 نوشتن unit tests برای DNSChecker با NodeConfig
    - تست `CONFIGURED` وقتی DNS servers مطابقت دارند (Requirement 10.3)
    - تست `MISMATCH` وقتی DNS servers مطابقت ندارند (Requirement 10.4)
    - تست fallback به hardcoded وقتی بخش `dns_servers` در کانفیگ نیست (Requirement 10.5)

- [x] 10. بهبود OVSConfigChecker و OVSChecker برای خواندن از NodeConfig
  - [x] 10.1 به‌روزرسانی `OVSConfigChecker` و `OVSChecker` موجود تا expected values را از `NodeConfig` بخوانند
    - bridge name از `node_config.underlay.bridge`
    - overlay interface names از `node_config.overlay.interfaces`
    - اگر `node_config` موجود نبود: از مقادیر hardcoded موجود استفاده کن
    - _Requirements: 8.3, 8.4_
  - [ ]* 10.2 نوشتن unit tests برای OVSConfigChecker/OVSChecker با NodeConfig
    - تست خواندن bridge name از NodeConfig
    - تست fallback به hardcoded وقتی NodeConfig موجود نیست

- [x] 11. یکپارچه‌سازی در AuditOrchestrator
  - [x] 11.1 به‌روزرسانی `AuditOrchestrator` برای اضافه کردن `NodeConfigLoader` به جریان per-host audit
    - اگر `host_config.node_config_path` تنظیم شده بود: `NodeConfigLoader` را اجرا کن و `NodeConfig` را به checker‌ها پاس بده
    - اگر `node_config_path` برابر `None` بود: `UnderlayChecker` را skip کن، `DNSChecker` با مقادیر hardcoded اجرا شود
    - _Requirements: 8.1, 8.2, 8.5, 8.6_
  - [x] 11.2 اضافه کردن `UnderlayChecker` به جریان per-host audit در `AuditOrchestrator`
    - فقط وقتی `node_config_path` تنظیم شده باشد اجرا شود
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8_
  - [x] 11.3 اضافه کردن `IntegrationScenarioRunner` به `AuditOrchestrator` برای اجرای سناریوهای cross-host
    - بعد از تمام per-host audit‌ها اجرا شود
    - نتایج را در بخش جداگانه `Integration Scenarios` در گزارش قرار بده
    - _Requirements: 4.1, 4.2, 5.1, 6.1, 9.1, 9.2, 9.3, 9.4, 9.5, 9.6_
  - [x] 11.4 اضافه کردن `DifferentialReporter` به `AuditOrchestrator`
    - قبل از اجرا: `load_previous()` را فراخوانی کن
    - بعد از اجرا: `save_results()` و `cleanup_old_files()` را فراخوانی کن
    - بخش `Changes Since Last Run` را به گزارش اضافه کن
    - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7_
  - [ ]* 11.5 نوشتن integration tests برای AuditOrchestrator با mock SSH executor‌ها
    - تست کامل جریان با NodeConfig، UnderlayChecker، IntegrationScenarioRunner، DifferentialReporter
    - تست skip کردن هاست غیرقابل دسترس (Requirement 8.6)

- [x] 12. Final Checkpoint — اطمینان از یکپارچگی کامل
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for faster MVP
- تمام تغییرات در `monitor.py` اعمال می‌شوند — هیچ فایل جدیدی ایجاد نمی‌شود
- برای property tests از کتابخانه `hypothesis` استفاده کن
- هر property test باید tag `# Feature: sdn-integration-test-expansion, Property N: <property_text>` داشته باشد
- Fallback رفتار در NodeConfigLoader اطمینان می‌دهد که checker‌های دیگر بدون crash ادامه می‌دهند
- Tasks 1-4 کامپوننت‌های مستقل هستند و می‌توانند موازی پیاده‌سازی شوند
- Tasks 9-10 به Task 1 وابسته‌اند (نیاز به NodeConfig دارند)
- Tasks 11 به تمام tasks قبلی وابسته است
