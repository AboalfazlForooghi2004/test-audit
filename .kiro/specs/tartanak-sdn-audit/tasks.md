# Implementation Plan: Tartanak SDN Audit

## Overview

پیاده‌سازی اسکریپت `monitor.py` به صورت تدریجی انجام می‌شود: ابتدا data class‌ها و زیرساخت SSH، سپس checker‌های مختلف، سپس گزارش‌ساز و GitLab reporter، و در نهایت orchestrator اصلی که همه اجزا را به هم وصل می‌کند.

## Tasks

- [x] 1. ایجاد فایل‌های پایه و data class‌ها
  - ایجاد فایل `monitor.py` با ساختار کلی و بخش CONFIG در ابتدای فایل
  - تعریف data class‌های `CheckResult`، `HostReport`، `ReportSection`، `HostConfig`، `Config`
  - ایجاد فایل `requirements.txt` با وابستگی‌های `paramiko>=3.4.0` و `requests>=2.31.0`
  - _Requirements: 1.1, 10.1, 10.6_

- [x] 2. پیاده‌سازی لایه SSH و اجرای دستورات
  - [x] 2.1 پیاده‌سازی کلاس `SSHClient` با Paramiko
    - متدهای `connect()`، `disconnect()`، context manager (`__enter__`/`__exit__`)
    - مدیریت خطاهای `ConnectionTimeout` و `AuthenticationFailed`
    - _Requirements: 1.1, 1.3, 1.4, 1.5_

  - [x] 2.2 پیاده‌سازی کلاس `CommandExecutor`
    - متد `run()` با پشتیبانی از `use_sudo=True` و تزریق رمز از stdin
    - متد `run_sudo()` به عنوان shortcut
    - مدیریت timeout دستورات
    - _Requirements: 1.2, 2.5_

  - [ ]* 2.3 نوشتن unit test برای `SSHClient` و `CommandExecutor`
    - تست mock برای اتصال موفق و ناموفق
    - تست اجرای دستور با و بدون sudo
    - _Requirements: 1.1, 1.2, 1.3, 1.4_

- [x] 3. پیاده‌سازی `TransactionRunner` و `ServiceChecker`
  - [x] 3.1 پیاده‌سازی `TransactionRunner`
    - اجرای `sudo tta init` با timeout 120 ثانیه
    - متد `_parse_output()` برای استخراج وضعیت بخش‌های DATABASE، FIREWALL، NETWORK
    - تشخیص SUCCESS/ERROR/FAILED و استخراج متن خطا
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6_

  - [ ]* 3.2 نوشتن property test برای `TransactionRunner._parse_output()`
    - **Property 1: Round-Trip پارس خروجی OVS** (اعمال‌شده روی parser عمومی)
    - **Validates: Requirements 2.2, 2.3, 2.4**

  - [x] 3.3 پیاده‌سازی `ServiceChecker`
    - بررسی سرویس‌های Edge: `libvirtd`، `kakado-cgi.service`
    - بررسی سرویس‌های Inner: `openvswitch-switch`، `ssh`
    - بررسی listening پورت 22 با `ss -tulpn`
    - _Requirements: 11.1, 11.2, 11.3, 12.1, 12.2, 12.3, 12.4, 12.5, 12.6, 19.1, 19.2, 19.3, 19.4, 19.5, 19.6_

  - [ ]* 3.4 نوشتن unit test برای `ServiceChecker`
    - تست تشخیص سرویس active/inactive
    - تست بررسی listening port
    - _Requirements: 11.1, 12.1_

- [x] 4. Checkpoint - اطمینان از صحت لایه پایه
  - Ensure all tests pass, ask the user if questions arise.

- [x] 5. پیاده‌سازی `OVSConfigChecker` و `OVSChecker`
  - [x] 5.1 پیاده‌سازی `OVSConfigChecker`
    - اجرای `ovs-vsctl show` و متد `_parse_ovs_show()` برای تبدیل خروجی به dict
    - بررسی bridge `br0`، OVS version، port‌ها و VLAN tag/trunk‌ها برای Edge و Inner
    - متد `_check_port_config()` برای بررسی هر port
    - _Requirements: 11.4, 11.5, 11.6, 11.7, 13.7, 17.1, 17.2, 17.3, 17.4, 17.5, 17.6, 17.7, 17.8, 17.9_

  - [ ]* 5.2 نوشتن property test برای `OVSConfigChecker._parse_ovs_show()`
    - **Property 1: Round-Trip پارس خروجی OVS**
    - **Validates: Requirements 17.1, 11.4**

  - [x] 5.3 پیاده‌سازی `OVSChecker`
    - اجرای `ip -br a` و متد `_parse_ip_brief()` برای تبدیل به dict
    - بررسی IP و وضعیت اینترفیس‌های `mgmt`، `bond0`، `kakado`، `kvm`
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 16.1, 16.2, 16.3, 16.4, 16.5, 16.6, 16.7_

  - [ ]* 5.4 نوشتن unit test برای `OVSChecker`
    - تست پارس `ip -br a` با خروجی‌های مختلف
    - تست تشخیص IP صحیح/ناصحیح
    - _Requirements: 4.3, 4.4, 4.5_

- [x] 6. پیاده‌سازی `NFTablesChecker` و `RoutingChecker`
  - [x] 6.1 پیاده‌سازی `NFTablesChecker`
    - بررسی‌های Edge: `_check_forward_policy()`، `_check_forward_publish()`، `_check_masquerade()`، `_check_dnat()`
    - بررسی‌های Inner: `_check_ruleset_empty()`، `_check_iptables_accept()`
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 15.1, 15.2, 15.3, 15.4, 15.5, 22.1, 22.2, 22.3, 22.4, 22.5, 22.6, 22.7, 22.8, 22.9, 22.10, 22.11_

  - [x] 6.2 پیاده‌سازی `RoutingChecker`
    - اجرای `ip route show table main` و بررسی مسیرهای مورد انتظار
    - بررسی مسیرهای Edge: `172.16.0.0/24 dev kvm`، `172.16.1.0/24 dev kakado`
    - بررسی مسیر Inner: `default via 192.168.91.62 dev mgmt`
    - _Requirements: 11.9, 11.10, 11.11, 21.1, 21.2, 21.3, 21.4, 21.5, 21.6_

  - [ ]* 6.3 نوشتن unit test برای `NFTablesChecker` و `RoutingChecker`
    - تست تشخیص rule‌های nftables با خروجی‌های mock
    - تست بررسی مسیرهای routing
    - _Requirements: 3.1, 22.1, 21.2_

- [x] 7. پیاده‌سازی `ConnectivityChecker`، `DNSChecker`، `BondChecker`
  - [x] 7.1 پیاده‌سازی `ConnectivityChecker`
    - متد `_ping()` با استخراج packet loss و RTT از خروجی
    - متد `_check_tcp_port()` با `nc -zv`
    - متد `_check_mgmt_ip()` برای بررسی IP اینترفیس mgmt
    - متد `_check_port_8000()` با curl برای Inner
    - تارگت‌های Edge و Inner به صورت جداگانه
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 11.8, 11.12, 11.13, 15.6, 18.1, 18.2, 18.3, 18.4, 18.5, 18.6, 18.7, 18.8, 20.1, 20.2, 20.3, 20.4, 20.5_

  - [x] 7.2 پیاده‌سازی `DNSChecker`
    - بررسی `/etc/resolv.conf` برای nameserverهای مورد انتظار
    - اجرای `resolvectl status` و مقایسه DNS serverها
    - تست `host google.com 192.168.1.58`
    - _Requirements: 14.1, 14.2, 14.3, 14.4, 14.5, 14.6, 14.7_

  - [x] 7.3 پیاده‌سازی `BondChecker`
    - بررسی `ethtool enp1s0` برای `Link detected`
    - بررسی `ip -s link show enp1s0` برای RX/TX errors
    - بررسی `/proc/net/bonding/bond0` برای وضعیت bond
    - بررسی trunk VLAN 911 در OVS برای `enp1s0`
    - _Requirements: 7.1, 7.2, 7.3, 13.1, 13.2, 13.3, 13.4, 13.5, 13.6, 13.7_

  - [ ]* 7.4 نوشتن unit test برای `ConnectivityChecker` و `DNSChecker`
    - تست پارس خروجی ping (RTT، packet loss)
    - تست بررسی resolv.conf
    - _Requirements: 5.2, 14.2_

- [x] 8. Checkpoint - اطمینان از صحت تمام checker‌ها
  - Ensure all tests pass, ask the user if questions arise.

- [x] 9. پیاده‌سازی `ReportBuilder`
  - [x] 9.1 پیاده‌سازی `ReportBuilder`
    - متد `build()` برای ساخت گزارش کامل Markdown یک هاست
    - متدهای `_build_header()`، `_build_summary()`، `_build_section()`، `_build_table()`
    - متد `_format_status()` برای تبدیل status به icon (✅/❌/⚠️/⏭️)
    - نمایش خطاهای خاص در بلوک کد Markdown
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 8.7_

  - [ ]* 9.2 نوشتن property test برای `ReportBuilder`
    - **Property 3: Completeness گزارش** - تعداد CheckResult‌ها در HostReport برابر مجموع check‌های تمام section‌ها
    - **Validates: Requirements 8.1, 8.7**

  - [ ]* 9.3 نوشتن property test برای `CheckResult` و `HostReport`
    - **Property 4: Status Consistency** - هر CheckResult با `is_critical=True` باید status برابر `FAIL` داشته باشد
    - **Property 5: Summary Accuracy** - مجموع pass+fail+warn باید برابر total باشد
    - **Validates: Requirements 8.3, 8.4, 8.5, 8.7**

  - [ ]* 9.4 نوشتن unit test برای `ReportBuilder`
    - تست ساخت جدول Markdown با داده‌های نمونه
    - تست نمایش صحیح icon‌ها برای هر status
    - _Requirements: 8.2, 8.3, 8.4, 8.5_

- [x] 10. پیاده‌سازی `GitLabReporter`
  - [x] 10.1 پیاده‌سازی `GitLabReporter`
    - متد `post_comment()` برای ارسال کامنت به GitLab Issue با API
    - هدرهای `PRIVATE-TOKEN` و `Content-Type`
    - متد `_fallback_to_file()` برای ذخیره گزارش در فایل محلی در صورت شکست
    - _Requirements: 9.1, 9.2, 9.3, 9.4, 9.5, 9.6_

  - [ ]* 10.2 نوشتن unit test برای `GitLabReporter`
    - تست mock برای ارسال موفق به GitLab
    - تست fallback به فایل محلی در صورت خطا
    - _Requirements: 9.4, 9.5_

- [x] 11. پیاده‌سازی `AuditOrchestrator` و اتصال نهایی
  - [x] 11.1 پیاده‌سازی `AuditOrchestrator`
    - متد `run()` با ترتیب Edge Node اول، سپس Inner Node
    - متد `_audit_host()` برای اجرای تمام checker‌ها برای یک هاست
    - متد `_get_checkers()` برای برگرداندن لیست checker‌های مناسب بر اساس role
    - مدیریت خطاهای SSH و ادامه به هاست بعدی
    - _Requirements: 1.3, 1.4, 10.3_

  - [x] 11.2 پیاده‌سازی تابع `main()` و بخش `if __name__ == "__main__"`
    - نمایش پیام شروع با تاریخ و زمان
    - فراخوانی `AuditOrchestrator.run()`
    - نمایش خلاصه نهایی نتایج تمام هاست‌ها
    - _Requirements: 10.2, 10.4, 10.5_

  - [ ]* 11.3 نوشتن property test برای `AuditOrchestrator`
    - **Property 2: Idempotence اجرای Checker** - اجرای هر checker دو بار باید نتایج یکسانی تولید کند
    - **Validates: Requirements 10.3**

  - [ ]* 11.4 نوشتن integration test برای جریان کامل
    - تست end-to-end با mock SSH برای Edge و Inner
    - تأیید ترتیب اجرا و ساخت گزارش
    - _Requirements: 10.3, 10.4, 10.5_

- [x] 12. Checkpoint نهایی - اطمینان از صحت کل سیستم
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Task‌های علامت‌گذاری‌شده با `*` اختیاری هستند و می‌توانند برای MVP سریع‌تر نادیده گرفته شوند
- هر task به requirement‌های مشخص ارجاع دارد تا traceability حفظ شود
- Checkpoint‌ها نقاط تأیید تدریجی هستند
- Property test‌ها خواص جهانی صحت را تأیید می‌کنند؛ unit test‌ها مثال‌های خاص و edge case‌ها را
- اجرای اسکریپت: `python monitor.py` (بدون آرگومان اضافی)
