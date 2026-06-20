# Requirements Document

## Introduction

فیچر **SDN Integration Test Expansion** گسترش قابلیت‌های اسکریپت `monitor.py` است برای پشتیبانی از مانیتورینگ مستمر در طول فرآیند مانور شبکه SDN. این گسترش سه محور اصلی دارد:

1. **تست functionality تمام انواع rule‌ها** — اطمینان از اینکه تمام نوع rule‌های nftables (forward، nat، masquerade، DNAT، accept، drop) به درستی شناسایی و تست می‌شوند.
2. **سناریوهای مختلف برای inner host و edge host** — پوشش سناریوهای integration مختلف که هر دو نوع هاست را درگیر می‌کنند.
3. **پشتیبانی از underlay interfaces در کانفیگ** — خواندن و اعتبارسنجی پیکربندی underlay (شامل bridge، bond، subif، management) از فایل کانفیگ JSON.

---

## Glossary

- **Audit_Script**: اسکریپت Python اصلی (`monitor.py`) که کل فرآیند تست و گزارش‌دهی را هماهنگ می‌کند.
- **Config_Loader**: کامپوننت مسئول خواندن و پارس کردن فایل کانفیگ JSON و استخراج تنظیمات underlay و overlay.
- **Underlay_Config**: بخش `underlay` در فایل کانفیگ JSON که شامل bridge، interfaces (bond، subif، management) و dns_servers است.
- **Overlay_Config**: بخش `overlay` در فایل کانفیگ JSON که شامل interfaces (kakado، kvm)، publish_list و access_list است.
- **Rule_Tester**: کامپوننت مسئول تست functionality تمام انواع rule‌های nftables به صورت جامع.
- **Scenario_Runner**: کامپوننت مسئول اجرای سناریوهای integration مختلف که هر دو هاست Edge و Inner را درگیر می‌کند.
- **Underlay_Checker**: کامپوننت مسئول اعتبارسنجی پیکربندی underlay interfaces (bond، subif، management) در مقابل فایل کانفیگ.
- **Edge_Node**: گره لبه شبکه SDN با نقش `EDGE` در فایل کانفیگ.
- **Inner_Node**: گره داخلی شبکه SDN با نقش `INNER` در فایل کانفیگ.
- **Bond_Interface**: اینترفیس bond که از چند اینترفیس فیزیکی تشکیل شده و می‌تواند از نوع `trunks` یا `access` باشد.
- **Subif_Interface**: اینترفیس sub-interface با VLAN tag مشخص و آدرس IP.
- **Management_Interface**: اینترفیس مدیریتی با VLAN tag و آدرس IP و gateway.
- **NFTables_Rule_Type**: انواع rule‌های nftables شامل `forward_accept`، `forward_drop`، `nat_masquerade`، `nat_dnat`، `input_accept`، `input_drop`.
- **Integration_Scenario**: یک سناریوی تست end-to-end که شامل تنظیم، اجرا و تأیید نتیجه روی هر دو هاست است.
- **Continuous_Monitor**: حالت اجرای مستمر اسکریپت که در طول مانور بارها اجرا می‌شود.

---

## Requirements

### Requirement 1: خواندن پیکربندی Underlay از فایل کانفیگ JSON

**User Story:** به عنوان مدیر شبکه، می‌خواهم اسکریپت پیکربندی underlay interfaces را از فایل کانفیگ JSON بخواند، تا بتوانم بدون تغییر کد، تنظیمات مختلف را برای محیط‌های مختلف اعمال کنم.

#### Acceptance Criteria

1. THE Config_Loader SHALL فایل کانفیگ JSON را از مسیر مشخص‌شده بخواند و بخش `underlay` را استخراج کند.
2. WHEN فایل کانفیگ حاوی بخش `underlay.bridge` باشد، THE Config_Loader SHALL نام bridge را برای استفاده در Underlay_Checker ذخیره کند.
3. WHEN فایل کانفیگ حاوی بخش `underlay.interfaces` باشد، THE Config_Loader SHALL تمام interfaces را با نوع و options آن‌ها پارس کند.
4. THE Config_Loader SHALL interfaces از نوع `managment` را با استخراج `tag`، `addresses` و `gateway` پارس کند.
5. THE Config_Loader SHALL interfaces از نوع `bond` را با استخراج `interfaces` (لیست اینترفیس‌های فیزیکی)، `type` و `options` پارس کند.
6. THE Config_Loader SHALL interfaces از نوع `subif` را با استخراج `tag` و `addresses` پارس کند.
7. WHEN فایل کانفیگ حاوی بخش `underlay.dns_servers` باشد، THE Config_Loader SHALL لیست DNS serverها را استخراج کند.
8. IF فایل کانفیگ وجود نداشته باشد یا قابل پارس نباشد، THEN THE Config_Loader SHALL یک خطای `ConfigLoadError` ثبت کرده و از مقادیر پیش‌فرض hardcoded استفاده کند.
9. FOR ALL فایل‌های کانفیگ معتبر، پارس کردن و سپس بازسازی ساختار باید اطلاعات یکسانی تولید کند (round-trip property).

---

### Requirement 2: اعتبارسنجی Underlay Interfaces در مقابل کانفیگ

**User Story:** به عنوان مدیر شبکه، می‌خواهم وضعیت واقعی underlay interfaces روی هاست را با آنچه در فایل کانفیگ تعریف شده مقایسه کنم، تا از انطباق پیکربندی اطمینان حاصل کنم.

#### Acceptance Criteria

1. WHEN تست‌های یک هاست در حال اجرا هستند، THE Underlay_Checker SHALL برای هر interface از نوع `managment` در کانفیگ، وجود آن interface را در سیستم بررسی کند.
2. WHEN یک Management_Interface در کانفیگ دارای `tag` باشد، THE Underlay_Checker SHALL تأیید کند که VLAN tag مربوطه در OVS bridge پیکربندی شده است.
3. WHEN یک Management_Interface در کانفیگ دارای `addresses` باشد، THE Underlay_Checker SHALL تأیید کند که آدرس IP مربوطه روی interface اعمال شده است.
4. WHEN یک Management_Interface در کانفیگ دارای `gateway` باشد، THE Underlay_Checker SHALL تأیید کند که مسیر default از طریق آن gateway تنظیم شده است.
5. WHEN یک Bond_Interface در کانفیگ تعریف شده باشد، THE Underlay_Checker SHALL تأیید کند که تمام اینترفیس‌های فیزیکی عضو bond در سیستم وجود دارند.
6. WHEN یک Bond_Interface از نوع `trunks` باشد، THE Underlay_Checker SHALL تأیید کند که VLAN trunk‌های مشخص‌شده در OVS port پیکربندی شده‌اند.
7. WHEN یک Subif_Interface در کانفیگ تعریف شده باشد، THE Underlay_Checker SHALL تأیید کند که sub-interface با VLAN tag مربوطه در OVS وجود دارد.
8. WHEN یک Subif_Interface دارای `addresses` باشد، THE Underlay_Checker SHALL تأیید کند که آدرس IP مربوطه روی interface اعمال شده است.
9. IF هر interface در کانفیگ در سیستم یافت نشود، THEN THE Underlay_Checker SHALL وضعیت آن را به عنوان `MISSING` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.
10. IF هر interface در کانفیگ با پیکربندی متفاوتی در سیستم یافت شود، THEN THE Underlay_Checker SHALL وضعیت آن را به عنوان `MISCONFIGURED` ثبت کرده و تفاوت را گزارش دهد.

---

### Requirement 3: تست Functionality تمام انواع Rule‌های NFTables

**User Story:** به عنوان مدیر شبکه، می‌خواهم اطمینان حاصل کنم که تمام انواع rule‌های nftables (نه فقط rule‌های خاص) به درستی شناسایی و تست می‌شوند، تا در طول مانور هیچ نوع rule‌ای از قلم نیفتد.

#### Acceptance Criteria

1. THE Rule_Tester SHALL تمام chain‌های موجود در خروجی `nft list ruleset` را شناسایی و فهرست کند.
2. WHEN یک chain از نوع `filter` با hook `forward` وجود داشته باشد، THE Rule_Tester SHALL policy آن chain را استخراج و بررسی کند.
3. WHEN یک chain از نوع `filter` با hook `input` وجود داشته باشد، THE Rule_Tester SHALL policy آن chain را استخراج و بررسی کند.
4. WHEN یک chain از نوع `nat` با hook `postrouting` وجود داشته باشد، THE Rule_Tester SHALL وجود rule‌های masquerade را بررسی کند.
5. WHEN یک chain از نوع `nat` با hook `prerouting` وجود داشته باشد، THE Rule_Tester SHALL وجود rule‌های DNAT را بررسی کند.
6. THE Rule_Tester SHALL تعداد کل rule‌های هر chain را شمارش و گزارش کند.
7. WHEN یک rule از نوع `accept` در chain `forward` وجود داشته باشد، THE Rule_Tester SHALL مبدأ و مقصد آن rule را استخراج و گزارش کند.
8. WHEN یک rule از نوع `drop` در chain `forward` وجود داشته باشد، THE Rule_Tester SHALL شرایط آن rule را استخراج و گزارش کند.
9. IF هیچ chain‌ای در خروجی nftables یافت نشود، THEN THE Rule_Tester SHALL وضعیت را به عنوان `EMPTY_RULESET` ثبت کند.
10. FOR ALL خروجی‌های معتبر `nft list ruleset`، پارس کردن chain‌ها باید idempotent باشد (اجرای دوباره نتیجه یکسانی تولید کند).

---

### Requirement 4: سناریوی Integration — تست ارتباط Edge به Inner از طریق Overlay

**User Story:** به عنوان مدیر شبکه، می‌خواهم سناریوی ارتباط کامل از Edge به Inner از طریق شبکه Overlay را تست کنم، تا از صحت عملکرد end-to-end در طول مانور اطمینان حاصل کنم.

#### Acceptance Criteria

1. WHEN سناریوی Overlay connectivity در حال اجرا است، THE Scenario_Runner SHALL از Edge_Node به آدرس Overlay اینترفیس kakado در Inner_Node پینگ کند.
2. WHEN سناریوی Overlay connectivity در حال اجرا است، THE Scenario_Runner SHALL از Inner_Node به آدرس Overlay اینترفیس kvm در Edge_Node پینگ کند.
3. WHEN پینگ در هر دو جهت موفق باشد، THE Scenario_Runner SHALL وضعیت سناریو را به عنوان `BIDIRECTIONAL_PASS` ثبت کند.
4. IF پینگ در یک جهت موفق و در جهت دیگر ناموفق باشد، THEN THE Scenario_Runner SHALL وضعیت را به عنوان `ASYMMETRIC_FAIL` ثبت کرده و جهت ناموفق را مشخص کند.
5. IF پینگ در هر دو جهت ناموفق باشد، THEN THE Scenario_Runner SHALL وضعیت را به عنوان `BIDIRECTIONAL_FAIL` ثبت کند.
6. THE Scenario_Runner SHALL latency و packet loss هر دو جهت را در گزارش درج کند.

---

### Requirement 5: سناریوی Integration — تست NAT و Port Forwarding

**User Story:** به عنوان مدیر شبکه، می‌خواهم سناریوی کامل NAT و port forwarding را از دیدگاه یک کلاینت خارجی تست کنم، تا از صحت عملکرد DNAT در طول مانور اطمینان حاصل کنم.

#### Acceptance Criteria

1. WHEN سناریوی NAT در حال اجرا است، THE Scenario_Runner SHALL از Inner_Node به آدرس مدیریتی Edge_Node روی پورت‌های forward شده اتصال TCP برقرار کند.
2. WHEN اتصال TCP از Inner_Node به پورت forward شده در Edge_Node موفق باشد، THE Scenario_Runner SHALL وضعیت NAT forwarding را به عنوان `WORKING` ثبت کند.
3. IF اتصال TCP از Inner_Node به پورت forward شده در Edge_Node ناموفق باشد، THEN THE Scenario_Runner SHALL وضعیت را به عنوان `BROKEN` ثبت کرده و آن را به عنوان یک مشکل حیاتی علامت‌گذاری کند.
4. THE Scenario_Runner SHALL برای هر rule DNAT موجود در کانفیگ، یک تست اتصال جداگانه اجرا کند.
5. WHEN تمام rule‌های DNAT با موفقیت تست شوند، THE Scenario_Runner SHALL وضعیت کلی NAT را به عنوان `ALL_RULES_WORKING` ثبت کند.

---

### Requirement 6: سناریوی Integration — تست Masquerade و اتصال به اینترنت

**User Story:** به عنوان مدیر شبکه، می‌خواهم سناریوی masquerade را تست کنم تا مطمئن شوم ترافیک از شبکه Overlay از طریق Edge_Node به اینترنت می‌رسد.

#### Acceptance Criteria

1. WHEN سناریوی masquerade در حال اجرا است، THE Scenario_Runner SHALL از Inner_Node به یک آدرس اینترنتی شناخته‌شده پینگ کند.
2. WHEN پینگ از Inner_Node به اینترنت موفق باشد، THE Scenario_Runner SHALL تأیید کند که masquerade در Edge_Node فعال است.
3. IF پینگ از Inner_Node به اینترنت ناموفق باشد، THEN THE Scenario_Runner SHALL بررسی کند که آیا مشکل از masquerade rule است یا از routing.
4. THE Scenario_Runner SHALL نتیجه تست masquerade را با وضعیت rule masquerade در nftables Edge_Node مقایسه کند.
5. WHEN نتیجه تست با وضعیت rule مطابقت داشته باشد، THE Scenario_Runner SHALL وضعیت سناریو را به عنوان `CONSISTENT` ثبت کند.
6. IF نتیجه تست با وضعیت rule مطابقت نداشته باشد، THEN THE Scenario_Runner SHALL وضعیت را به عنوان `INCONSISTENT` ثبت کرده و جزئیات ناسازگاری را گزارش دهد.

---

### Requirement 7: اجرای مستمر و گزارش‌دهی تفاضلی

**User Story:** به عنوان مدیر شبکه، می‌خواهم اسکریپت را در طول مانور بارها اجرا کنم و فقط تغییرات نسبت به اجرای قبلی را ببینم، تا بتوانم سریع‌تر مشکلات جدید را شناسایی کنم.

#### Acceptance Criteria

1. THE Audit_Script SHALL نتایج هر اجرا را در یک فایل JSON با timestamp در نام فایل ذخیره کند.
2. WHEN اسکریپت اجرا می‌شود و یک فایل نتیجه قبلی وجود داشته باشد، THE Audit_Script SHALL نتایج جاری را با نتایج قبلی مقایسه کند.
3. WHEN تفاوتی بین نتایج جاری و قبلی وجود داشته باشد، THE Audit_Script SHALL یک بخش `Changes Since Last Run` در گزارش اضافه کند.
4. THE Audit_Script SHALL check‌هایی که از PASS به FAIL تغییر کرده‌اند را با نماد `🔴 NEW FAIL` در بخش تغییرات نمایش دهد.
5. THE Audit_Script SHALL check‌هایی که از FAIL به PASS تغییر کرده‌اند را با نماد `🟢 FIXED` در بخش تغییرات نمایش دهد.
6. IF هیچ تفاوتی بین نتایج جاری و قبلی وجود نداشته باشد، THEN THE Audit_Script SHALL پیام `No changes since last run` را در گزارش درج کند.
7. THE Audit_Script SHALL حداکثر ۱۰ فایل نتیجه قبلی را نگه دارد و فایل‌های قدیمی‌تر را حذف کند.

---

### Requirement 8: پشتیبانی از چندین هاست در کانفیگ

**User Story:** به عنوان مدیر شبکه، می‌خواهم بتوانم بیش از دو هاست را در کانفیگ تعریف کنم، تا در سناریوهای مانور با چندین Edge یا Inner node بتوانم همه را با یک اجرا تست کنم.

#### Acceptance Criteria

1. THE Config_Loader SHALL لیست هاست‌ها را از یک فایل کانفیگ مرکزی (مثلاً `hosts.json`) بخواند.
2. THE Audit_Script SHALL برای هر هاست در لیست، یک HostConfig با نقش (`EDGE` یا `INNER`) ایجاد کند.
3. WHEN فایل کانفیگ هاست حاوی فیلد `type` با مقدار `EDGE` باشد، THE Config_Loader SHALL آن هاست را با نقش `edge` ثبت کند.
4. WHEN فایل کانفیگ هاست حاوی فیلد `type` با مقدار `INNER` باشد، THE Config_Loader SHALL آن هاست را با نقش `inner` ثبت کند.
5. THE Audit_Script SHALL ابتدا تمام هاست‌های با نقش `edge` و سپس تمام هاست‌های با نقش `inner` را audit کند.
6. IF یک هاست در لیست قابل دسترس نباشد، THEN THE Audit_Script SHALL آن هاست را skip کرده و به هاست بعدی ادامه دهد.

---

### Requirement 9: گزارش‌دهی سناریوهای Integration

**User Story:** به عنوان مدیر شبکه، می‌خواهم نتایج سناریوهای integration به صورت جداگانه از نتایج تست‌های منفرد گزارش شوند، تا بتوانم وضعیت end-to-end را از وضعیت component‌های منفرد تفکیک کنم.

#### Acceptance Criteria

1. THE Audit_Script SHALL نتایج سناریوهای integration را در یک بخش جداگانه با عنوان `Integration Scenarios` در گزارش قرار دهد.
2. THE Audit_Script SHALL برای هر سناریو، نام سناریو، هاست‌های درگیر، وضعیت کلی و جزئیات را گزارش دهد.
3. WHEN یک سناریو شامل چندین مرحله باشد، THE Audit_Script SHALL وضعیت هر مرحله را به صورت جداگانه گزارش دهد.
4. WHEN تمام مراحل یک سناریو موفق باشند، THE Audit_Script SHALL وضعیت کلی سناریو را به عنوان `PASS` ثبت کند.
5. IF هر مرحله‌ای از یک سناریو ناموفق باشد، THEN THE Audit_Script SHALL وضعیت کلی سناریو را به عنوان `FAIL` ثبت کرده و مرحله ناموفق را مشخص کند.
6. THE Audit_Script SHALL خلاصه سناریوها را در summary کلی گزارش لحاظ کند.

---

### Requirement 10: اعتبارسنجی DNS Servers از کانفیگ

**User Story:** به عنوان مدیر شبکه، می‌خواهم DNS serverهای مورد انتظار را از فایل کانفیگ بخوانم نه از hardcode، تا بتوانم برای محیط‌های مختلف با DNS serverهای متفاوت از همان اسکریپت استفاده کنم.

#### Acceptance Criteria

1. WHEN فایل کانفیگ حاوی بخش `underlay.dns_servers` باشد، THE Config_Loader SHALL لیست DNS serverها را استخراج کرده و در اختیار DNS_Checker قرار دهد.
2. THE DNS_Checker SHALL DNS serverهای مورد انتظار را از کانفیگ بخواند نه از مقادیر hardcoded.
3. WHEN DNS serverهای کانفیگ با DNS serverهای موجود در `/etc/resolv.conf` مطابقت داشته باشند، THE DNS_Checker SHALL وضعیت را به عنوان `CONFIGURED` ثبت کند.
4. IF DNS serverهای کانفیگ با DNS serverهای موجود در `/etc/resolv.conf` مطابقت نداشته باشند، THEN THE DNS_Checker SHALL تفاوت را گزارش داده و وضعیت را به عنوان `MISMATCH` ثبت کند.
5. IF بخش `underlay.dns_servers` در کانفیگ وجود نداشته باشد، THEN THE DNS_Checker SHALL از مقادیر پیش‌فرض hardcoded استفاده کند.
