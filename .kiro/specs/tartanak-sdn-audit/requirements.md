# Requirements Document

## Introduction

اسکریپت **Tartanak SDN Audit** یک ابزار جامع تست و مانیتورینگ شبکه SDN است که به صورت خودکار روی دو گره Edge و Inner اجرا می‌شود. این اسکریپت از طریق SSH به هاست‌ها متصل شده، دستورات مدیریتی را با دسترسی sudo اجرا می‌کند، وضعیت لایه‌های مختلف شبکه (دیتابیس، فایروال، شبکه، OVS، NAT) را بررسی می‌کند و گزارش نهایی را به صورت جداول Markdown در GitLab Issue ثبت می‌نماید.

---

## Glossary

- **Audit_Script**: اسکریپت Python اصلی (`monitor.py`) که کل فرآیند تست و گزارش‌دهی را هماهنگ می‌کند.
- **SSH_Client**: کامپوننت مسئول برقراری اتصال SSH به هاست‌های Edge و Inner با استفاده از کتابخانه Paramiko.
- **Command_Executor**: کامپوننت مسئول اجرای دستورات shell روی هاست‌های راه دور از طریق SSH، با پشتیبانی از sudo.
- **Transaction_Runner**: کامپوننت مسئول اجرای دستور `sudo tta init` و پارس کردن خروجی آن.
- **Output_Parser**: کامپوننت مسئول پارس کردن خروجی دستورات و استخراج وضعیت SUCCESS یا ERROR از بخش‌های DATABASE، FIREWALL و NETWORK.
- **NFTables_Checker**: کامپوننت مسئول بررسی وجود رول‌های `forward_publish` و `masquerade` در nftables و بررسی policy chain‌ها.
- **OVS_Checker**: کامپوننت مسئول بررسی وجود و وضعیت اینترفیس‌های Overlay (مانند `kakado` و `kvm`) و پیکربندی OVS bridge.
- **OVS_Config_Checker**: کامپوننت مسئول بررسی پیکربندی کامل OVS شامل bridge `br0`، port‌ها، VLAN trunk‌ها و tag‌ها از طریق `ovs-vsctl show`.
- **Connectivity_Checker**: کامپوننت مسئول بررسی دسترسی شبکه از طریق ping به Gateway، بین هاست‌ها، به شبکه داخلی و به اینترنت.
- **NAT_Checker**: کامپوننت مسئول بررسی رول‌های NAT، DNAT، masquerade و forward chain در هاست Edge.
- **Bond_Checker**: کامپوننت مسئول بررسی وضعیت bond interface‌ها در هاست Inner.
- **DNS_Checker**: کامپوننت مسئول بررسی پیکربندی DNS از طریق `/etc/resolv.conf`، `resolvectl status` و تست resolution واقعی.
- **Service_Checker**: کامپوننت مسئول بررسی وضعیت سرویس‌های سیستمی مانند `openvswitch-switch`، `ssh`، `libvirtd` و `kakado-cgi.service`.
- **Routing_Checker**: کامپوننت مسئول بررسی جدول مسیریابی (`ip route show table main`) و تأیید مسیرهای مورد انتظار.
- **Report_Builder**: کامپوننت مسئول ساخت گزارش Markdown با جداول برای هر هاست.
- **GitLab_Reporter**: کامپوننت مسئول ارسال گزارش‌ها به GitLab Issue به عنوان کامنت.
- **Edge_Node**: گره لبه شبکه SDN با آدرس IP `192.168.91.35`.
- **Inner_Node**: گره داخلی شبکه SDN با آدرس IP `192.168.91.36`.
- **Overlay_Interface**: اینترفیس‌های مجازی شبکه Overlay مانند `kakado` (با IP `172.16.1.254/24`) و `kvm` (با IP `172.16.0.254/24`).
- **Gateway**: گیت‌وی شبکه با آدرس IP `192.168.91.62`.
- **TTA**: ابزار مدیریت شبکه SDN که دستور `tta init` را برای راه‌اندازی اولیه فراهم می‌کند.
- **Management_Interface**: اینترفیس مدیریتی `mgmt` با VLAN tag 911 که برای دسترسی SSH استفاده می‌شود.
- **Bond_Interface**: اینترفیس `bond0` در Edge_Node که از دو فیزیکی `enp1s0` (فعال) و `enp0s8` (missing) تشکیل شده و trunk VLAN 911 است.

---

## Requirements

### Requirement 1: اتصال SSH با دسترسی Sudo

**User Story:** به عنوان مدیر شبکه، می‌خواهم اسکریپت به صورت خودکار به هاست‌های Edge و Inner متصل شود و دستورات sudo را بدون نیاز به دخالت دستی اجرا کند، تا فرآیند audit کاملاً اتوماتیک باشد.

#### Acceptance Criteria

1. THE SSH_Client SHALL به هاست‌های Edge_Node و Inner_Node با استفاده از نام کاربری و رمز عبور تعریف‌شده در پیکربندی متصل شود.
2. WHEN اتصال SSH برقرار می‌شود، THE Command_Executor SHALL دستورات sudo را با استفاده از مکانیزم `sudo -S` و تزریق رمز عبور از طریق stdin اجرا کند.
3. IF اتصال SSH در مدت ۳۰ ثانیه برقرار نشود، THEN THE SSH_Client SHALL یک خطای `ConnectionTimeout` ثبت کرده و به هاست بعدی ادامه دهد.
4. IF احراز هویت SSH ناموفق باشد، THEN THE SSH_Client SHALL یک خطای `AuthenticationFailed` ثبت کرده و اجرای تست‌های آن هاست را متوقف کند.
5. WHEN اتصال SSH پایان می‌یابد، THE SSH_Client SHALL اتصال را به درستی ببندد تا از نشت منابع جلوگیری شود.

---

### Requirement 2: اجرای تراکنش TTA Init

**User Story:** به عنوان مدیر شبکه، می‌خواهم دستور `sudo tta init` روی هر هاست اجرا شود و نتیجه آن به تفکیک بخش‌های DATABASE، FIREWALL و NETWORK پارس شود، تا بدانم کدام بخش موفق و کدام ناموفق بوده است.

#### Acceptance Criteria

1. WHEN اتصال SSH به یک هاست برقرار است، THE Transaction_Runner SHALL دستور `sudo tta init` را روی آن هاست اجرا کند.
2. THE Output_Parser SHALL خروجی دستور `tta init` را برای استخراج وضعیت بخش‌های `DATABASE`، `FIREWALL` و `NETWORK` پارس کند.
3. WHEN کلمه کلیدی `SUCCESS` در خروجی یک بخش یافت می‌شود، THE Output_Parser SHALL وضعیت آن بخش را به عنوان `SUCCESS` ثبت کند.
4. WHEN کلمه کلیدی `ERROR` یا `FAILED` در خروجی یک بخش یافت می‌شود، THE Output_Parser SHALL وضعیت آن بخش را به عنوان `FAILED` ثبت کرده و متن خطا را کامل استخراج کند.
5. IF دستور `tta init` در مدت ۱۲۰ ثانیه پایان نیابد، THEN THE Transaction_Runner SHALL اجرا را متوقف کرده و وضعیت `TIMEOUT` را ثبت کند.
6. THE Output_Parser SHALL خطاهای خاص مانند `Operation not supported` را به عنوان متن هایلایت‌شده در گزارش نهایی علامت‌گذاری کند.

---

### Requirement 3: تأییدیه لایه داده NFTables

**User Story:** به عنوان مدیر شبکه، می‌خواهم پس از اجرای `tta init`، وجود رول‌های حیاتی nftables را تأیید کنم، تا مطمئن شوم فایروال به درستی پیکربندی شده است.

#### Acceptance Criteria

1. WHEN دستور `tta init` روی یک هاست اجرا شد، THE NFTables_Checker SHALL دستور `sudo nft list ruleset` را اجرا کرده و خروجی را برای رول `forward_publish` جستجو کند.
2. THE NFTables_Checker SHALL خروجی `sudo nft list ruleset` را برای رول `masquerade` روی اینترفیس `mgmt` جستجو کند.
3. WHEN رول `forward_publish` در خروجی nftables یافت می‌شود، THE NFTables_Checker SHALL وضعیت آن را به عنوان `PRESENT` ثبت کند.
4. WHEN رول `masquerade` روی اینترفیس `mgmt` در خروجی nftables یافت می‌شود، THE NFTables_Checker SHALL وضعیت آن را به عنوان `PRESENT` ثبت کند.
5. IF رول `forward_publish` در خروجی nftables یافت نشود، THEN THE NFTables_Checker SHALL وضعیت آن را به عنوان `MISSING` ثبت کند.
6. IF رول `masquerade` روی اینترفیس `mgmt` یافت نشود، THEN THE NFTables_Checker SHALL وضعیت آن را به عنوان `MISSING` ثبت کند.

---

### Requirement 4: تأییدیه اینترفیس‌های Overlay در OVS

**User Story:** به عنوان مدیر شبکه، می‌خواهم وجود و وضعیت اینترفیس‌های Overlay را بررسی کنم، تا مطمئن شوم شبکه مجازی به درستی ساخته شده است.

#### Acceptance Criteria

1. WHEN دستور `tta init` روی یک هاست اجرا شد، THE OVS_Checker SHALL دستور `ip addr show kakado` را اجرا کرده و وجود اینترفیس را بررسی کند.
2. THE OVS_Checker SHALL دستور `ip addr show kvm` را اجرا کرده و وجود اینترفیس `kvm` را بررسی کند.
3. WHEN یک Overlay_Interface وجود داشته و یک آدرس IP به آن اختصاص یافته باشد، THE OVS_Checker SHALL وضعیت آن را به عنوان `UP` با آدرس IP مربوطه ثبت کند.
4. WHEN یک Overlay_Interface وجود داشته اما آدرس IP نداشته باشد، THE OVS_Checker SHALL وضعیت آن را به عنوان `NO_IP` ثبت کند.
5. IF یک Overlay_Interface وجود نداشته باشد، THEN THE OVS_Checker SHALL وضعیت آن را به عنوان `MISSING` ثبت کند.

---

### Requirement 5: بررسی اتصال شبکه (Connectivity)

**User Story:** به عنوان مدیر شبکه، می‌خواهم اتصال شبکه از گره Edge به Gateway و بین هاست‌ها در شبکه Overlay را بررسی کنم، تا از صحت مسیریابی اطمینان حاصل کنم.

#### Acceptance Criteria

1. WHEN تست‌های Edge_Node در حال اجرا هستند، THE Connectivity_Checker SHALL دستور `ping -c 4 192.168.91.62` را از Edge_Node اجرا کند.
2. WHEN دستور ping به Gateway پاسخ دریافت کند، THE Connectivity_Checker SHALL وضعیت اتصال به Gateway را به عنوان `REACHABLE` با میانگین RTT ثبت کند.
3. IF دستور ping به Gateway پاسخ دریافت نکند، THEN THE Connectivity_Checker SHALL وضعیت اتصال به Gateway را به عنوان `UNREACHABLE` ثبت کند.
4. THE Connectivity_Checker SHALL اتصال Overlay بین Edge_Node و Inner_Node را از طریق ping به آدرس IP Overlay هاست مقابل بررسی کند.
5. WHEN ping بین هاست‌ها در شبکه Overlay موفق باشد، THE Connectivity_Checker SHALL وضعیت اتصال Overlay را به عنوان `REACHABLE` ثبت کند.
6. IF ping بین هاست‌ها در شبکه Overlay ناموفق باشد, THEN THE Connectivity_Checker SHALL وضعیت اتصال Overlay را به عنوان `UNREACHABLE` ثبت کند.

---

### Requirement 6: بررسی رول‌های NAT و DNAT در Edge Node

**User Story:** به عنوان مدیر شبکه، می‌خواهم رول‌های NAT و DNAT حیاتی را در هاست Edge بررسی کنم، تا مطمئن شوم ترافیک به درستی هدایت می‌شود.

#### Acceptance Criteria

1. WHILE تست‌های Edge_Node در حال اجرا هستند، THE NAT_Checker SHALL وجود رول NAT را در خروجی `sudo nft list ruleset` بررسی کند.
2. WHILE تست‌های Edge_Node در حال اجرا هستند، THE NAT_Checker SHALL وجود رول DNAT برای پورت `8001` به آدرس `172.16.101.2` را در خروجی nftables بررسی کند.
3. WHEN رول NAT در Edge_Node یافت می‌شود، THE NAT_Checker SHALL وضعیت آن را به عنوان `PRESENT` ثبت کند.
4. WHEN رول DNAT برای پورت `8001` به `172.16.101.2` یافت می‌شود، THE NAT_Checker SHALL وضعیت آن را به عنوان `PRESENT` ثبت کند.
5. IF رول NAT در Edge_Node یافت نشود، THEN THE NAT_Checker SHALL وضعیت آن را به عنوان `MISSING` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.
6. IF رول DNAT برای پورت `8001` یافت نشود، THEN THE NAT_Checker SHALL وضعیت آن را به عنوان `MISSING` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.

---

### Requirement 7: بررسی Bond Interface‌ها در Inner Node

**User Story:** به عنوان مدیر شبکه، می‌خواهم وضعیت bond interface‌ها و دسترسی به agent را در هاست Inner بررسی کنم، تا از صحت پیکربندی شبکه داخلی اطمینان حاصل کنم.

#### Acceptance Criteria

1. WHILE تست‌های Inner_Node در حال اجرا هستند، THE Bond_Checker SHALL دستور `cat /proc/net/bonding/bond0` را اجرا کرده و وضعیت bond را بررسی کند.
2. WHEN bond interface در Inner_Node فعال و در وضعیت `up` باشد، THE Bond_Checker SHALL وضعیت آن را به عنوان `ACTIVE` ثبت کند.
3. IF bond interface در Inner_Node در وضعیت `down` یا غیرفعال باشد، THEN THE Bond_Checker SHALL وضعیت آن را به عنوان `INACTIVE` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.
4. WHILE تست‌های Inner_Node در حال اجرا هستند، THE Bond_Checker SHALL دسترسی به agent از طریق بررسی وضعیت سرویس مربوطه را تأیید کند.
5. WHEN سرویس agent در Inner_Node در حال اجرا باشد، THE Bond_Checker SHALL وضعیت آن را به عنوان `RUNNING` ثبت کند.
6. IF سرویس agent در Inner_Node متوقف باشد، THEN THE Bond_Checker SHALL وضعیت آن را به عنوان `STOPPED` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.

---

### Requirement 8: ساخت گزارش Markdown

**User Story:** به عنوان مدیر شبکه، می‌خواهم نتایج تمام تست‌ها به صورت جداول Markdown منظم و خوانا برای هر هاست جداگانه ارائه شود، تا بتوانم وضعیت شبکه را به سرعت ارزیابی کنم.

#### Acceptance Criteria

1. THE Report_Builder SHALL برای هر هاست (Edge_Node و Inner_Node) یک گزارش Markdown جداگانه بسازد.
2. THE Report_Builder SHALL نتایج هر بخش (TTA Init، NFTables، OVS، Connectivity، NAT/Bond) را در جداول Markdown با ستون‌های `Check`، `Status` و `Details` نمایش دهد.
3. WHEN وضعیت یک بررسی `SUCCESS` یا `PRESENT` یا `REACHABLE` یا `ACTIVE` یا `RUNNING` باشد، THE Report_Builder SHALL آن را با نماد `✅` نمایش دهد.
4. WHEN وضعیت یک بررسی `FAILED` یا `MISSING` یا `UNREACHABLE` یا `INACTIVE` یا `STOPPED` باشد، THE Report_Builder SHALL آن را با نماد `❌` نمایش دهد.
5. WHEN وضعیت یک بررسی `TIMEOUT` یا `NO_IP` باشد، THE Report_Builder SHALL آن را با نماد `⚠️` نمایش دهد.
6. WHEN یک خطای خاص مانند `Operation not supported` در خروجی `tta init` وجود داشته باشد، THE Report_Builder SHALL متن کامل خطا را در یک بلوک کد Markdown در گزارش قرار دهد.
7. THE Report_Builder SHALL یک خلاصه کلی در ابتدای هر گزارش هاست شامل تعداد موارد موفق، ناموفق و هشدار قرار دهد.

---

### Requirement 9: گزارش‌دهی در GitLab

**User Story:** به عنوان مدیر شبکه، می‌خواهم گزارش‌های تولیدشده به صورت خودکار به عنوان کامنت در GitLab Issue ثبت شوند، تا تیم بتواند نتایج را در یک مکان مرکزی مشاهده کند.

#### Acceptance Criteria

1. THE GitLab_Reporter SHALL با استفاده از GitLab API و token تعریف‌شده در پیکربندی به GitLab متصل شود.
2. THE GitLab_Reporter SHALL برای هر هاست (Edge_Node و Inner_Node) یک کامنت جداگانه در GitLab Issue ثبت کند.
3. WHEN گزارش یک هاست آماده است، THE GitLab_Reporter SHALL آن را به عنوان یک کامنت جدید در Issue مشخص‌شده ارسال کند.
4. IF اتصال به GitLab ناموفق باشد، THEN THE GitLab_Reporter SHALL گزارش‌ها را در یک فایل محلی با نام `audit_report_{timestamp}.md` ذخیره کند.
5. IF ارسال کامنت به GitLab ناموفق باشد، THEN THE GitLab_Reporter SHALL خطا را ثبت کرده و گزارش را در فایل محلی ذخیره کند.
6. THE GitLab_Reporter SHALL تاریخ و زمان اجرای audit را در ابتدای هر کامنت درج کند.

---

### Requirement 10: پیکربندی و قابلیت استفاده مجدد

**User Story:** به عنوان مدیر شبکه، می‌خواهم اطلاعات اتصال و پیکربندی اسکریپت در یک مکان مرکزی تعریف شوند، تا بتوانم اسکریپت را بدون تغییر در کد اصلی برای محیط‌های مختلف استفاده کنم.

#### Acceptance Criteria

1. THE Audit_Script SHALL تمام اطلاعات پیکربندی شامل آدرس‌های IP هاست‌ها، اطلاعات احراز هویت SSH، URL و token GitLab و شماره Issue را از یک بخش پیکربندی مرکزی در ابتدای فایل بخواند.
2. THE Audit_Script SHALL با اجرای دستور `python monitor.py` بدون نیاز به آرگومان اضافی کار کند.
3. THE Audit_Script SHALL ترتیب اجرا را به صورت Edge_Node اول و سپس Inner_Node حفظ کند.
4. WHEN اسکریپت شروع به اجرا می‌کند، THE Audit_Script SHALL یک پیام شروع با تاریخ و زمان جاری در خروجی استاندارد نمایش دهد.
5. WHEN اسکریپت به پایان می‌رسد، THE Audit_Script SHALL یک خلاصه نهایی از نتایج تمام هاست‌ها در خروجی استاندارد نمایش دهد.
6. THE Audit_Script SHALL وابستگی‌های Python مورد نیاز را در یک فایل `requirements.txt` مستند کند.

---

### Requirement 11: بررسی پیکربندی Underlay در Inner Node

**User Story:** به عنوان مدیر شبکه، می‌خواهم وضعیت لایه Underlay در Inner Node را بررسی کنم، تا مطمئن شوم سرویس OVS، bridge، VLAN trunk، آدرس IP مدیریتی و مسیر پیش‌فرض به درستی پیکربندی شده‌اند.

#### Acceptance Criteria

1. WHILE تست‌های Inner_Node در حال اجرا هستند، THE Service_Checker SHALL وضعیت سرویس `openvswitch-switch` را از طریق `systemctl is-active openvswitch-switch` بررسی کند.
2. WHEN سرویس `openvswitch-switch` در وضعیت `active (exited)` باشد، THE Service_Checker SHALL وضعیت آن را به عنوان `ACTIVE` ثبت کند.
3. IF سرویس `openvswitch-switch` در وضعیت غیرفعال باشد، THEN THE Service_Checker SHALL وضعیت آن را به عنوان `INACTIVE` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.
4. WHILE تست‌های Inner_Node در حال اجرا هستند، THE OVS_Config_Checker SHALL دستور `ovs-vsctl show` را اجرا کرده و وجود bridge `br0` با port `enp1s0` به عنوان trunk VLAN 911 را تأیید کند.
5. THE OVS_Config_Checker SHALL وجود port `mgmt` با tag 911 و type internal در bridge `br0` را در خروجی `ovs-vsctl show` تأیید کند.
6. WHEN bridge `br0` با پیکربندی صحیح در Inner_Node یافت شود، THE OVS_Config_Checker SHALL وضعیت آن را به عنوان `CONFIGURED` ثبت کند.
7. IF bridge `br0` یا port‌های مورد انتظار در Inner_Node یافت نشوند، THEN THE OVS_Config_Checker SHALL وضعیت آن را به عنوان `MISCONFIGURED` ثبت کرده و جزئیات مشکل را ثبت کند.
8. WHILE تست‌های Inner_Node در حال اجرا هستند، THE Connectivity_Checker SHALL آدرس IP اینترفیس `mgmt` را بررسی کرده و تأیید کند که `192.168.91.36/27` با state UP است.
9. WHILE تست‌های Inner_Node در حال اجرا هستند، THE Routing_Checker SHALL جدول مسیریابی را بررسی کرده و وجود مسیر `default via 192.168.91.62 dev mgmt` را تأیید کند.
10. WHEN مسیر پیش‌فرض صحیح در Inner_Node یافت شود، THE Routing_Checker SHALL وضعیت آن را به عنوان `PRESENT` ثبت کند.
11. IF مسیر پیش‌فرض در Inner_Node یافت نشود، THEN THE Routing_Checker SHALL وضعیت آن را به عنوان `MISSING` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.
12. WHILE تست‌های Inner_Node در حال اجرا هستند، THE Connectivity_Checker SHALL دستور `ping -c 4 192.168.91.62` را از Inner_Node اجرا کرده و packet loss را بررسی کند.
13. WHEN ping به Gateway از Inner_Node با 0% packet loss موفق باشد، THE Connectivity_Checker SHALL وضعیت اتصال را به عنوان `REACHABLE` ثبت کند.

---

### Requirement 12: بررسی پیکربندی Management در Inner Node

**User Story:** به عنوان مدیر شبکه، می‌خواهم وضعیت سرویس SSH و دسترسی مدیریتی در Inner Node را بررسی کنم، تا مطمئن شوم هاست از طریق شبکه مدیریتی قابل دسترس است.

#### Acceptance Criteria

1. WHILE تست‌های Inner_Node در حال اجرا هستند، THE Service_Checker SHALL وضعیت سرویس `ssh` را از طریق `systemctl is-active ssh` بررسی کند.
2. WHEN سرویس `ssh` در وضعیت `active (running)` باشد، THE Service_Checker SHALL وضعیت آن را به عنوان `RUNNING` ثبت کند.
3. IF سرویس `ssh` در وضعیت غیرفعال باشد، THEN THE Service_Checker SHALL وضعیت آن را به عنوان `STOPPED` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.
4. WHILE تست‌های Inner_Node در حال اجرا هستند، THE Service_Checker SHALL دستور `ss -tulpn` را اجرا کرده و تأیید کند که پورت 22 روی `0.0.0.0:22` و `[::]:22` در حال listen است.
5. WHEN پورت 22 روی هر دو آدرس IPv4 و IPv6 در حال listen باشد، THE Service_Checker SHALL وضعیت SSH listening را به عنوان `LISTENING` ثبت کند.
6. IF پورت 22 روی آدرس‌های مورد انتظار در حال listen نباشد، THEN THE Service_Checker SHALL وضعیت آن را به عنوان `NOT_LISTENING` ثبت کند.

---

### Requirement 13: بررسی Physical Interface در Inner Node

**User Story:** به عنوان مدیر شبکه، می‌خواهم وضعیت اینترفیس فیزیکی `enp1s0` در Inner Node را بررسی کنم، تا مطمئن شوم لینک فیزیکی برقرار است و خطایی در RX/TX وجود ندارد.

#### Acceptance Criteria

1. WHILE تست‌های Inner_Node در حال اجرا هستند، THE Bond_Checker SHALL دستور `ethtool enp1s0` را اجرا کرده و مقدار `Link detected` را بررسی کند.
2. WHEN مقدار `Link detected: yes` در خروجی ethtool یافت شود، THE Bond_Checker SHALL وضعیت لینک فیزیکی را به عنوان `UP` ثبت کند.
3. IF مقدار `Link detected: no` در خروجی ethtool یافت شود، THEN THE Bond_Checker SHALL وضعیت لینک فیزیکی را به عنوان `DOWN` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.
4. WHILE تست‌های Inner_Node در حال اجرا هستند، THE Bond_Checker SHALL دستور `ip -s link show enp1s0` را اجرا کرده و مقادیر RX errors و TX errors را استخراج کند.
5. WHEN مقادیر RX errors و TX errors هر دو صفر باشند، THE Bond_Checker SHALL وضعیت خطاهای اینترفیس را به عنوان `NO_ERRORS` ثبت کند.
6. IF مقادیر RX errors یا TX errors غیر صفر باشند، THEN THE Bond_Checker SHALL وضعیت را به عنوان `HAS_ERRORS` ثبت کرده و تعداد خطاها را در گزارش درج کند.
7. WHILE تست‌های Inner_Node در حال اجرا هستند، THE OVS_Config_Checker SHALL دستور `ovs-vsctl list port enp1s0` را اجرا کرده و تأیید کند که trunk VLAN 911 تنظیم شده است.

---

### Requirement 14: بررسی پیکربندی DNS در هر دو هاست

**User Story:** به عنوان مدیر شبکه، می‌خواهم پیکربندی DNS را در هر دو هاست Edge و Inner بررسی کنم، تا مطمئن شوم nameserverهای صحیح تنظیم شده‌اند و DNS resolution کار می‌کند.

#### Acceptance Criteria

1. THE DNS_Checker SHALL محتوای فایل `/etc/resolv.conf` را در هر دو هاست Edge_Node و Inner_Node بررسی کند.
2. WHEN فایل `/etc/resolv.conf` حاوی nameserverهای `192.168.1.58`، `192.168.1.100` و `192.168.48.206` باشد، THE DNS_Checker SHALL وضعیت پیکربندی DNS را به عنوان `CONFIGURED` ثبت کند.
3. IF یک یا چند nameserver مورد انتظار در `/etc/resolv.conf` وجود نداشته باشند، THEN THE DNS_Checker SHALL وضعیت را به عنوان `INCOMPLETE` ثبت کرده و nameserverهای غایب را فهرست کند.
4. THE DNS_Checker SHALL دستور `resolvectl status` را اجرا کرده و DNS serverهای فعال را با nameserverهای مورد انتظار مقایسه کند.
5. THE DNS_Checker SHALL دستور `host google.com 192.168.1.58` را اجرا کرده و موفقیت DNS resolution را تأیید کند.
6. WHEN دستور `host google.com 192.168.1.58` یک آدرس IP معتبر برگرداند، THE DNS_Checker SHALL وضعیت DNS resolution را به عنوان `WORKING` ثبت کند.
7. IF دستور `host google.com 192.168.1.58` ناموفق باشد، THEN THE DNS_Checker SHALL وضعیت DNS resolution را به عنوان `FAILED` ثبت کند.

---

### Requirement 15: بررسی Firewall Ruleset در Inner Node

**User Story:** به عنوان مدیر شبکه، می‌خواهم وضعیت فایروال در Inner Node را بررسی کنم، تا مطمئن شوم Inner Node بدون rule فایروال و با policy ACCEPT کار می‌کند.

#### Acceptance Criteria

1. WHILE تست‌های Inner_Node در حال اجرا هستند، THE NFTables_Checker SHALL دستور `sudo nft list ruleset` را اجرا کرده و بررسی کند که خروجی خالی است (بدون rule).
2. WHEN خروجی `nft list ruleset` در Inner_Node خالی باشد، THE NFTables_Checker SHALL وضعیت فایروال را به عنوان `CLEAN` ثبت کند.
3. IF خروجی `nft list ruleset` در Inner_Node حاوی rule باشد، THEN THE NFTables_Checker SHALL وضعیت را به عنوان `HAS_RULES` ثبت کرده و rule‌های یافت‌شده را در گزارش درج کند.
4. WHILE تست‌های Inner_Node در حال اجرا هستند، THE NFTables_Checker SHALL دستور `iptables -L -n -v` را اجرا کرده و تأیید کند که policy تمام chain‌ها `ACCEPT` است.
5. WHEN تمام chain‌های iptables در Inner_Node policy `ACCEPT` داشته باشند، THE NFTables_Checker SHALL وضعیت iptables را به عنوان `ACCEPT_POLICY` ثبت کند.
6. WHILE تست‌های Inner_Node در حال اجرا هستند، THE Connectivity_Checker SHALL دسترسی به پورت 8000 را از طریق curl بررسی کند.

---

### Requirement 16: بررسی خلاصه اینترفیس‌های شبکه در Edge Node

**User Story:** به عنوان مدیر شبکه، می‌خواهم وضعیت تمام اینترفیس‌های شبکه در Edge Node را به صورت یکجا بررسی کنم، تا از صحت پیکربندی IP و وضعیت UP بودن اینترفیس‌ها اطمینان حاصل کنم.

#### Acceptance Criteria

1. WHILE تست‌های Edge_Node در حال اجرا هستند، THE OVS_Checker SHALL دستور `ip -br a` را اجرا کرده و وضعیت تمام اینترفیس‌ها را استخراج کند.
2. WHEN اینترفیس `mgmt` در Edge_Node آدرس IP `192.168.91.35/27` داشته باشد، THE OVS_Checker SHALL وضعیت آن را به عنوان `CONFIGURED` ثبت کند.
3. IF اینترفیس `mgmt` در Edge_Node آدرس IP مورد انتظار را نداشته باشد، THEN THE OVS_Checker SHALL وضعیت آن را به عنوان `MISCONFIGURED` ثبت کند.
4. WHEN اینترفیس `bond0` در Edge_Node در وضعیت UP باشد، THE OVS_Checker SHALL وضعیت آن را به عنوان `UP` ثبت کند.
5. WHEN اینترفیس `kakado` در Edge_Node آدرس IP `172.16.1.254/24` داشته باشد، THE OVS_Checker SHALL وضعیت آن را به عنوان `CONFIGURED` ثبت کند.
6. WHEN اینترفیس `kvm` در Edge_Node آدرس IP `172.16.0.254/24` داشته باشد، THE OVS_Checker SHALL وضعیت آن را به عنوان `CONFIGURED` ثبت کند.
7. IF هر یک از اینترفیس‌های `kakado` یا `kvm` در Edge_Node آدرس IP مورد انتظار را نداشته باشند، THEN THE OVS_Checker SHALL وضعیت آن را به عنوان `MISCONFIGURED` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.

---

### Requirement 17: بررسی پیکربندی کامل OVS در Edge Node

**User Story:** به عنوان مدیر شبکه، می‌خواهم پیکربندی کامل OVS در Edge Node را بررسی کنم، تا مطمئن شوم bridge، bond، VLAN tag‌ها و port‌های مجازی به درستی تنظیم شده‌اند.

#### Acceptance Criteria

1. WHILE تست‌های Edge_Node در حال اجرا هستند، THE OVS_Config_Checker SHALL دستور `ovs-vsctl show` را اجرا کرده و وجود bridge `br0` را تأیید کند.
2. THE OVS_Config_Checker SHALL تأیید کند که OVS version در Edge_Node برابر `3.1.0` است.
3. WHEN bridge `br0` در Edge_Node یافت شود، THE OVS_Config_Checker SHALL وجود port `bond0` به عنوان trunk VLAN 911 را بررسی کند.
4. THE OVS_Config_Checker SHALL تأیید کند که در port `bond0`، اینترفیس `enp1s0` در وضعیت فعال (active) است.
5. THE OVS_Config_Checker SHALL وجود port `kakado` با tag 161 در bridge `br0` را بررسی کند.
6. THE OVS_Config_Checker SHALL وجود port `kvm` با tag 160 در bridge `br0` را بررسی کند.
7. THE OVS_Config_Checker SHALL وجود port `mgmt` با tag 911 در bridge `br0` را بررسی کند.
8. WHEN تمام port‌های مورد انتظار با tag‌های صحیح در Edge_Node یافت شوند، THE OVS_Config_Checker SHALL وضعیت OVS را به عنوان `FULLY_CONFIGURED` ثبت کند.
9. IF هر یک از port‌های مورد انتظار یا tag‌های آن‌ها در Edge_Node یافت نشوند، THEN THE OVS_Config_Checker SHALL وضعیت را به عنوان `MISCONFIGURED` ثبت کرده و جزئیات مشکل را ثبت کند.

---

### Requirement 18: تست‌های اتصال تکمیلی

**User Story:** به عنوان مدیر شبکه، می‌خواهم اتصال شبکه را از هر دو هاست به شبکه داخلی، اینترنت و بین هاست‌ها بررسی کنم، تا از صحت مسیریابی end-to-end اطمینان حاصل کنم.

#### Acceptance Criteria

1. WHILE تست‌های Edge_Node در حال اجرا هستند، THE Connectivity_Checker SHALL دستور `ping -c 4 172.16.1.1` را از Edge_Node اجرا کرده و اتصال به Overlay subnet 1 را بررسی کند.
2. WHILE تست‌های Edge_Node در حال اجرا هستند، THE Connectivity_Checker SHALL دستور `ping -c 4 172.16.0.1` را از Edge_Node اجرا کرده و اتصال به KVM subnet را بررسی کند.
3. THE Connectivity_Checker SHALL اتصال از Inner_Node به Edge_Node را از طریق ping به `192.168.91.35` بررسی کند.
4. THE Connectivity_Checker SHALL اتصال از Edge_Node به Inner_Node را از طریق ping به `192.168.91.36` بررسی کند.
5. THE Connectivity_Checker SHALL اتصال از هر دو هاست به شبکه داخلی را از طریق ping به یک هاست داخلی شناخته‌شده بررسی کند.
6. THE Connectivity_Checker SHALL اتصال به اینترنت را از هر دو هاست از طریق `ping -c 4 8.8.8.8` بررسی کند.
7. WHEN ping به `8.8.8.8` از یک هاست با 0% packet loss موفق باشد، THE Connectivity_Checker SHALL وضعیت اتصال به اینترنت را به عنوان `REACHABLE` ثبت کند.
8. IF ping به `8.8.8.8` از یک هاست ناموفق باشد، THEN THE Connectivity_Checker SHALL وضعیت اتصال به اینترنت را به عنوان `UNREACHABLE` ثبت کند.

---

### Requirement 19: بررسی سرویس‌های Overlay در Edge Node

**User Story:** به عنوان مدیر شبکه، می‌خواهم وضعیت سرویس‌های Overlay در Edge Node را بررسی کنم، تا مطمئن شوم `libvirtd` و `kakado-cgi.service` در حال اجرا هستند.

#### Acceptance Criteria

1. WHILE تست‌های Edge_Node در حال اجرا هستند، THE Service_Checker SHALL وضعیت سرویس `libvirtd` را از طریق `systemctl is-active libvirtd` بررسی کند.
2. WHEN سرویس `libvirtd` در وضعیت `active (running)` باشد، THE Service_Checker SHALL وضعیت آن را به عنوان `RUNNING` ثبت کند.
3. IF سرویس `libvirtd` در وضعیت غیرفعال باشد، THEN THE Service_Checker SHALL وضعیت آن را به عنوان `STOPPED` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.
4. WHILE تست‌های Edge_Node در حال اجرا هستند، THE Service_Checker SHALL وضعیت سرویس `kakado-cgi.service` را از طریق `systemctl is-active kakado-cgi.service` بررسی کند.
5. WHEN سرویس `kakado-cgi.service` در وضعیت `active (running)` باشد، THE Service_Checker SHALL وضعیت آن را به عنوان `RUNNING` ثبت کند.
6. IF سرویس `kakado-cgi.service` در وضعیت غیرفعال باشد، THEN THE Service_Checker SHALL وضعیت آن را به عنوان `STOPPED` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.

---

### Requirement 20: بررسی اتصال Overlay و TCP در Edge Node

**User Story:** به عنوان مدیر شبکه، می‌خواهم اتصال TCP به سرویس‌های Overlay و دسترسی از خارج از طریق NAT را بررسی کنم، تا از صحت عملکرد end-to-end سرویس‌ها اطمینان حاصل کنم.

#### Acceptance Criteria

1. WHILE تست‌های Edge_Node در حال اجرا هستند، THE Connectivity_Checker SHALL اتصال TCP به پورت 5432 در آدرس `172.16.1.2` را از طریق `nc -zv 172.16.1.2 5432` بررسی کند.
2. WHEN اتصال TCP به پورت 5432 در `172.16.1.2` موفق باشد، THE Connectivity_Checker SHALL وضعیت آن را به عنوان `REACHABLE` ثبت کند.
3. IF اتصال TCP به پورت 5432 در `172.16.1.2` ناموفق باشد، THEN THE Connectivity_Checker SHALL وضعیت آن را به عنوان `UNREACHABLE` ثبت کند.
4. WHILE تست‌های Edge_Node در حال اجرا هستند، THE Connectivity_Checker SHALL دسترسی HTTP به `http://172.16.1.2:5432` را از طریق curl بررسی کند تا TCP layer را تأیید کند.
5. WHILE تست‌های Edge_Node در حال اجرا هستند، THE NAT_Checker SHALL دسترسی به پورت 80 هاست Edge از خارج را از طریق curl یا nc بررسی کند تا صحت NAT/Port Forwarding را تأیید کند.

---

### Requirement 21: بررسی جدول مسیریابی در Edge Node

**User Story:** به عنوان مدیر شبکه، می‌خواهم جدول مسیریابی Edge Node را بررسی کنم، تا مطمئن شوم مسیرهای Overlay subnet‌ها به درستی تنظیم شده‌اند.

#### Acceptance Criteria

1. WHILE تست‌های Edge_Node در حال اجرا هستند، THE Routing_Checker SHALL دستور `ip route show table main` را اجرا کرده و جدول مسیریابی را استخراج کند.
2. THE Routing_Checker SHALL وجود مسیر `172.16.0.0/24` به dev `kvm` را در جدول مسیریابی Edge_Node بررسی کند.
3. WHEN مسیر `172.16.0.0/24 dev kvm` در جدول مسیریابی Edge_Node یافت شود، THE Routing_Checker SHALL وضعیت آن را به عنوان `PRESENT` ثبت کند.
4. THE Routing_Checker SHALL وجود مسیر `172.16.1.0/24` به dev `kakado` را در جدول مسیریابی Edge_Node بررسی کند.
5. WHEN مسیر `172.16.1.0/24 dev kakado` در جدول مسیریابی Edge_Node یافت شود، THE Routing_Checker SHALL وضعیت آن را به عنوان `PRESENT` ثبت کند.
6. IF هر یک از مسیرهای مورد انتظار در جدول مسیریابی Edge_Node یافت نشوند، THEN THE Routing_Checker SHALL وضعیت آن را به عنوان `MISSING` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.

---

### Requirement 22: بررسی کامل Firewall Rules در Edge Node

**User Story:** به عنوان مدیر شبکه، می‌خواهم تمام رول‌های فایروال در Edge Node را به صورت جامع بررسی کنم، تا مطمئن شوم policy‌ها، forward chain، NAT masquerade و DNAT به درستی پیکربندی شده‌اند.

#### Acceptance Criteria

1. WHILE تست‌های Edge_Node در حال اجرا هستند، THE NFTables_Checker SHALL دستور `sudo nft list ruleset` را اجرا کرده و policy chain `forward` را بررسی کند.
2. WHEN policy chain `forward` در Edge_Node برابر `drop` باشد، THE NFTables_Checker SHALL وضعیت آن را به عنوان `DROP_POLICY` ثبت کند.
3. IF policy chain `forward` در Edge_Node برابر `drop` نباشد، THEN THE NFTables_Checker SHALL وضعیت آن را به عنوان `INCORRECT_POLICY` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.
4. THE NFTables_Checker SHALL وجود chain `forward_publish` با رول HTTP (port 80) به مقصد `172.16.1.1` را در خروجی nftables بررسی کند.
5. WHEN chain `forward_publish` با رول HTTP به `172.16.1.1` یافت شود، THE NFTables_Checker SHALL وضعیت آن را به عنوان `PRESENT` ثبت کند.
6. IF chain `forward_publish` یا رول HTTP به `172.16.1.1` یافت نشود، THEN THE NFTables_Checker SHALL وضعیت آن را به عنوان `MISSING` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.
7. THE NAT_Checker SHALL وجود رول NAT postrouting با masquerade روی اینترفیس `mgmt` را در خروجی nftables بررسی کند.
8. WHEN رول masquerade روی اینترفیس `mgmt` در NAT postrouting یافت شود، THE NAT_Checker SHALL وضعیت آن را به عنوان `PRESENT` ثبت کند.
9. THE NAT_Checker SHALL وجود رول DNAT در NAT prerouting برای `192.168.91.35:80` به `172.16.1.1:80` را بررسی کند.
10. WHEN رول DNAT برای `192.168.91.35:80` به `172.16.1.1:80` یافت شود، THE NAT_Checker SHALL وضعیت آن را به عنوان `PRESENT` ثبت کند.
11. IF رول masquerade یا رول DNAT مورد انتظار یافت نشوند، THEN THE NAT_Checker SHALL وضعیت آن‌ها را به عنوان `MISSING` ثبت کرده و آن‌ها را به عنوان مشکلات حیاتی علامت‌گذاری کند.
