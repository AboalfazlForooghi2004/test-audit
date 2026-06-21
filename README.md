# Tartanak SDN Audit

ابزار ممیزی (audit) خودکار برای زیرساخت SDN تَرتَنَک. این ابزار از طریق SSH به نودهای **Edge** و **Inner** متصل می‌شود، مجموعه‌ای از بررسی‌های شبکه و زیرساخت را اجرا می‌کند، نتایج را به‌صورت هوشمند هم‌بسته (correlate) می‌سازد و گزارش‌های حرفه‌ای را روی یک issue در GitLab منتشر می‌کند.

> **A read-only auditor.** این ابزار تنها وضعیت موجود را می‌خواند و گزارش می‌دهد؛ هیچ تغییری روی نودها اعمال نمی‌کند.

---

## فهرست مطالب

- [قابلیت‌ها](#قابلیتها)
- [معماری](#معماری)
- [پیش‌نیازها](#پیشنیازها)
- [نصب](#نصب)
- [پیکربندی](#پیکربندی)
- [اجرا](#اجرا)
- [خروجی و گزارش‌ها](#خروجی-و-گزارشها)
- [ساختار پروژه](#ساختار-پروژه)
- [تست](#تست)
- [امنیت](#امنیت)

---

## قابلیت‌ها

- **ممیزی per-host** برای دو نقش `edge` و `inner` با مجموعه‌ای از checkerهای تخصصی.
- **بررسی زیرساخت**: سرویس‌های systemd، تراکنش `tta init`، و رابط‌های underlay.
- **بررسی Open vSwitch**: پیکربندی OVS و رابط‌های فیزیکی/bond.
- **بررسی فایروال**: قواعد nftables/iptables و NAT (masquerade).
- **بررسی شبکه**: مسیریابی (routing)، اتصال (connectivity) و DNS.
- **اعتبارسنجی هوشمند مبتنی بر intent** از روی فایل کانفیگ JSON نود.
- **سناریوهای یکپارچگی cross-host** که پس از ممیزی هر دو نود اجرا می‌شوند.
- **موتور هم‌بستگی (Correlation Engine)** برای تبدیل یافته‌های پراکنده به findingهای معنادار میان‌نودی.
- **گزارش تفاضلی (differential)** نسبت به اجرای قبلی، با ذخیره‌سازی نتایج در JSON.
- **انتشار خودکار گزارش روی GitLab Issue** به‌صورت کامنت‌های فشرده و خوانا.
- **تحلیل اختیاری با LLM** برای توضیح بهتر یافته‌ها.

## معماری

اجرای ممیزی توسط `AuditOrchestrator` هماهنگ می‌شود و در چند فاز انجام می‌گیرد:

```
load_config()  ─►  AuditOrchestrator.run()
                     │
                     ├─ Phase 1   : ممیزی per-host (Edge سپس Inner)
                     │              SSH → اجرای checkerها → ساخت NodeConfig
                     ├─ Phase 1.5 : CorrelationEngine (هم‌بستگی یافته‌ها)
                     ├─ Phase 1.6 : IntegrationScenarioRunner (سناریوهای cross-host)
                     ├─ Phase 1.7 : ساخت گزارش فشرده + انتشار روی GitLab
                     ├─ Phase 3   : بستن همهٔ اتصالات SSH (در finally)
                     └─ Phase 4   : گزارش تفاضلی + ذخیرهٔ نتایج JSON
```

اصول طراحی:

- **بدون side-effect در زمان import.** هیچ ماژولی هنگام import متغیر محیطی نمی‌خواند، اتصال باز نمی‌کند یا logging پیکربندی نمی‌کند. پیکربندی فقط با فراخوانی صریح `load_config()` ساخته می‌شود.
- **رابط یکپارچهٔ checker.** هر checker متد `run() -> ReportSection` دارد (پروتکل `Checker`).
- **مدیریت امن اتصال.** اتصالات SSH همیشه در بلوک `finally` بسته می‌شوند.

## پیش‌نیازها

- Python **3.10+** (محیط مجازی موجود از `.venv` استفاده می‌کند).
- دسترسی SSH به نودهای Edge و Inner.
- یک GitLab Issue برای انتشار گزارش (اختیاری — می‌توان از آن صرف‌نظر کرد).

## نصب

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## پیکربندی

پیکربندی از طریق متغیرهای محیطی انجام می‌شود. فایل نمونه را کپی کرده و مقادیر را پر کنید:

```bash
cp .env.example .env
```

> ⚠️ فایل `.env` را هرگز commit نکنید (در `.gitignore` قرار دارد).

متغیرهای کلیدی:

| متغیر | توضیح |
|-------|-------|
| `EDGE_IP`, `EDGE_USERNAME`, `EDGE_PASSWORD` | اطلاعات اتصال نود Edge |
| `INNER_IP`, `INNER_USERNAME`, `INNER_PASSWORD` | اطلاعات اتصال نود Inner |
| `GITLAB_URL`, `GITLAB_TOKEN`, `GITLAB_PROJECT_ID` | اتصال به GitLab برای انتشار گزارش |
| `GITLAB_ISSUE_IID` | شمارهٔ issue (می‌توان هنگام اجرا هم وارد کرد؛ `0` یعنی بدون انتشار) |
| `SSH_TIMEOUT`, `COMMAND_TIMEOUT` | timeoutها (ثانیه) — پیش‌فرض ۳۰ و ۱۲۰ |
| `LLM_API_URL`, `LLM_API_KEY`, `LLM_MODEL` | تنظیمات اختیاری LLM برای تحلیل هوشمند |
| `KVM_*`, `KAKADO_*`, `DEFAULT_GATEWAY`, `EXTERNAL_GATEWAY` | توپولوژی overlay و gatewayها |

متغیرهای الزامی در صورت خالی‌بودن باعث `EnvironmentError` با نام دقیق متغیر گمشده می‌شوند.

## اجرا

```bash
python -m audit
```

هنگام اجرا، ابزار شمارهٔ GitLab Issue IID را می‌پرسد. با زدن Enter بدون مقدار، انتشار روی GitLab صرف‌نظر شده و نتایج فقط به‌صورت فایل محلی ذخیره می‌شوند.

## خروجی و گزارش‌ها

- **کامنت‌های GitLab**: برای هر نود (Edge / Inner) یک گزارش فشرده و خوانا منتشر می‌شود که شامل نتایج checkerها، findingهای هم‌بستگی و سناریوهای یکپارچگی است.
- **فایل‌های نتیجهٔ JSON**: نتایج کامل هر اجرا با نام `audit_results_<timestamp>.json` در ریشهٔ پروژه ذخیره می‌شوند و مبنای گزارش تفاضلی اجرای بعدی قرار می‌گیرند. فایل‌های قدیمی به‌صورت خودکار پاک‌سازی می‌شوند.

## ساختار پروژه

```
audit/
├── __main__.py            # نقطهٔ ورود: python -m audit
├── orchestrator.py        # AuditOrchestrator + main()
├── config.py              # load_config() از متغیرهای محیطی
├── models.py              # تمام dataclassهای داده
├── constants.py           # ثابت‌ها (وضعیت‌ها و ...)
├── patterns.py            # الگوهای regex
├── node_config.py         # بارگذاری/پارس فایل کانفیگ JSON نود
├── correlation.py         # CorrelationEngine (یافته‌های میان‌نودی)
├── ssh.py                 # SSHClient + CommandExecutor
├── checkers/              # checkerهای تخصصی per-host و سناریوهای cross-host
│   ├── infrastructure.py  #   underlay / tta init / سرویس‌ها
│   ├── ovs.py             #   OVS و رابط‌های فیزیکی/bond
│   ├── firewall.py        #   nftables/iptables و NAT
│   ├── network.py         #   routing / connectivity / DNS
│   ├── smart_network.py   #   اعتبارسنجی مبتنی بر intent
│   └── intent.py          #   KVM/overlay + IntegrationScenarioRunner
└── reporting/             # لایهٔ خروجی و رندر گزارش
    ├── builders.py        #   Report / Compact / Professional builders
    ├── differential.py    #   گزارش تفاضلی
    ├── gitlab.py          #   انتشار روی GitLab
    ├── llm.py             #   LLMClient
    └── helpers.py         #   helperهای رندر مشترک

tests/                     # مجموعه تست‌های offline
```

## تست

مجموعه تست‌ها به‌صورت کاملاً offline اجرا می‌شوند (بدون نیاز به اتصال شبکه یا SSH):

```bash
pytest
```

## امنیت

- اطلاعات حساس (رمزها، توکن GitLab، کلیدهای LLM) تنها از `.env` خوانده می‌شوند و نباید commit شوند.
- این ابزار **فقط خواندنی** است و هیچ تغییری روی نودهای مقصد اعمال نمی‌کند.
- اتصالات SSH همیشه پس از پایان اجرا (حتی در صورت خطا) بسته می‌شوند.
