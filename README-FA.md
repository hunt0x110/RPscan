# RPscan

**Know Your Attack Surface. Validate Your Findings.**  
**سطح حمله را بشناس. یافته‌هایت را اعتبارسنجی کن.**

RPscan یک **اسکنر امنیت وردپرس و ابزار ارزیابی آسیب‌پذیری** متن‌باز و شواهدمحور برای **تست نفوذ مجاز، ارزیابی امنیتی و Bug Bounty** است. این ابزار در یک CLI نوشته‌شده با Go، شناسایی غیرفعال وردپرس، فهرست مؤلفه‌ها، تطبیق نسخه با advisory، تحلیل ایستای محلی PHP و بررسی کنترل‌شده‌ی یکپارچگی فایل را ترکیب می‌کند.

> RPscan بهره‌برداری انجام نمی‌دهد. حالت پیش‌فرض غیرفعال، فقط‌خواندنی، محدود به Scope و غیرمخرب است. پیدا نشدن یافته به معنی امن بودن سایت نیست.

- نسخه: **0.1.0**
- نام اجرایی: `rpscan`
- نسخه‌ی schema گزارش: `1.0.0`
- مجوز: MIT
- مخزن: <https://github.com/hunt0x110/RPscan>

## قابلیت‌های واقعی

- اسکن ریموت passive فقط با `GET` و `HEAD`.
- Scope Guard با بررسی انقضا، host، path، port، redirect، DNS، IP خصوصی، تعداد درخواست، حجم پاسخ، timeout و concurrency.
- تشخیص WordPress و inventory بر اساس مشاهدات واقعی.
- استخراج slug افزونه/قالب فقط از asset pathهایی که واقعاً دیده شده‌اند؛ بدون brute-force.
- اتصال به WPVulnerability با نرمال‌سازی مبتنی بر OpenAPI، بازه‌ی نسخه، منشأ داده و cache تازه ۲۴ ساعته / stale تا ۷ روز.
- WordPress.org Plugin Information API فقط برای metadata؛ هرگز به‌عنوان منبع آسیب‌پذیری.
- ممیزی محلی: نسخه‌ی core/plugin/theme، تحلیل اختیاری Semgrep برای چهار خانواده‌ی PHP و بررسی اختیاری checksum فایل‌های core.
- گزارش JSON نسخه‌دار با اعتبارسنجی schema.
- ذخیره‌سازی اتمیک SQLite و بازیابی گزارش تاریخی.
- مستندات فارسی، انگلیسی و روسی.
- مسیر پایه بدون API key پولی.

## چیزهایی که ادعا نمی‌شوند

- نسخه‌ی آسیب‌پذیر به‌تنهایی اثبات قابل‌بهره‌برداری بودن نیست.
- هشدار Semgrep فقط «نامزد نیازمند بررسی دستی» است.
- HTML/SARIF، اسکن authenticated و safe-active در MVP نسخه 0.1 نیستند.
- metadata دایرکتوری WordPress.org نسخه‌ی نصب‌شده روی سایت هدف را اثبات نمی‌کند.
- اختلاف checksum می‌تواند patch سفارشی یا update ناقص باشد؛ اثبات بدافزار نیست.

## پیش‌نیازها

- Go **1.26.8** یا نسخه‌ی سازگار جدیدتر
- Semgrep اختیاری است و RPscan هیچ‌وقت آن را مخفیانه نصب نمی‌کند
- Docker، database server، Git runtime و سرویس پولی برای اجرا لازم نیستند

## Build

```bash
go build -trimpath -o rpscan ./cmd/rpscan
./rpscan version
```

### نصب از Release

باینری یا archive لینوکس amd64 و فایل checksum را از [Release v0.1.0](https://github.com/hunt0x110/RPscan/releases/tag/v0.1.0) بگیر، checksum را بررسی کن، extract کن و `rpscan` را در `PATH` بگذار. SHA-256 باینری منتشرشده `ff2be9d4ef36edcb1c96d8063b7f3d0e5d35eea3b675b7df6805fa77965805e1` است. باینری دانلودشده را قبل از اجرا اعتبارسنجی کن؛ باینری تأییدنشده‌ی شخص ثالث را رسمی فرض نکن.

## شروع سریع

### ۱. ساخت و بررسی Scope

```bash
./rpscan scope --example > scope.yaml
```

فایل `scope.yaml` را با authorization reference واقعی، تاریخ انقضای واقعی و فقط هدف‌هایی که مجوز صریح داری ویرایش کن. خروجی `--example` مجوز آزمون ایجاد نمی‌کند.

```bash
./rpscan scope validate --scope scope.yaml
```

### ۲. اسکن ریموت غیرفعال

```bash
./rpscan scan \
  --url https://staging.example.test/ \
  --scope scope.yaml \
  --out rpscan-report.json
```

گزینه‌های مهم:

```text
--offline                  عدم تماس با provider
--max-requests N           کاهش سقف درخواست نسبت به Scope
--max-response-bytes N     کاهش سقف بایت پاسخ
--timeout 10s              timeout هر درخواست
--total-timeout 120s       timeout کل اسکن
--concurrency 4            هم‌زمانی هدف (1..8)
--db PATH                  مسیر تاریخچه SQLite؛ "none" برای غیرفعال کردن
--allow-private-targets    فقط برای lab و با هر دو opt-in داخل Scope
```

هدف private فقط وقتی پذیرفته می‌شود که هر سه شرط برقرار باشند:

1. `engagement.lab_mode: true`
2. `policy.allow_private_targets: true`
3. گزینه‌ی `--allow-private-targets`

### ۳. ممیزی محلی

```bash
./rpscan audit-local --path /path/to/wordpress --out rpscan-local-report.json
```

تحلیل محلی از symlink به بیرون root پیروی نمی‌کند. بررسی checksum شبکه‌ای است و باید صریحاً فعال شود:

```bash
./rpscan audit-local --path /path/to/wordpress --allow-provider-network
```

غیرفعال کردن Semgrep:

```bash
./rpscan audit-local --path /path/to/wordpress --no-semgrep --db none
```

### ۴. اعتبارسنجی گزارش

```bash
./rpscan validate-report --input rpscan-report.json
```

### ۵. تاریخچه

```bash
./rpscan history
./rpscan history --id <scan-id>
```

مسیر پیش‌فرض دیتابیس: `~/.local/share/rpscan/rpscan.db` یا `$XDG_DATA_HOME/rpscan/rpscan.db`. با `RPSCAN_DB` یا `--db` قابل تغییر است.

## منو

در ترمینال تعاملی، `rpscan` را اجرا کن یا `rpscan menu` بزن. همه‌ی گزینه‌های منو همان مسیرهای واقعی CLI را اجرا می‌کنند و action جعلی وجود ندارد. زبان‌ها: `en`, `fa`, `ru` با `--lang` یا `RPSCAN_LANG`.

رابط جدید با هویت **Cyber Operations Terminal** طراحی شده است: لوگوتایپ واکنش‌گرا، وضعیت واقعی OS/schema/Scope/منابع، عملیات گروه‌بندی‌شده با تگ، هشدار مرز ایمنی و Summary Card واقعی با درخواست‌ها، مدت، مؤلفه‌ها، یافته‌ها، evidence و محدودیت‌ها. در عرض کم، بنر فشرده نمایش داده می‌شود و در `--json` هیچ بنر تعاملی چاپ نمی‌شود.

![کنسول عملیات RPscan](docs/images/fa/menu.png)

## Exit codeها

| Code | معنا |
|---:|---|
| `0` | اجرای کامل موتورهای لازم |
| `1` | خطای اجرا یا لغو |
| `2` | config/scope/ورودی نامعتبر |
| `3` | نقض Scope/Policy |
| `4` | گزارش نامعتبر/نوشتنی‌نبودن یا شکست persistence |
| `5` | اجرای partial؛ مثلاً Semgrep در دسترس نیست یا provider خطا داد |

## وضعیت یافته‌ها

- `affected_version_match`: نسخه داخل بازه‌ی advisory است؛ exploitability اثبات نشده.
- `potentially_vulnerable`: نامزد تحلیل ایستا یا نشانگر کم‌اعتماد.
- `inconclusive`: شواهد یا semantics بازه ناکافی/نامشخص.
- `blocked_by_control`: WAF/ACL پوشش را محدود کرده.
- `not_detected`: آزمون اجرا شده و نشانه‌ای پیدا نشده؛ تضمین امنیت نیست.
- `confirmed_behavior`: فقط برای رفتار مستقلاً تأییدشده؛ در 0.1 از داده‌ی passive/static ادعا نمی‌شود.

هر یافته باید evidence داشته باشد. Cookie، Authorization، token، nonce، API key و ایمیل قبل از ذخیره پاک‌سازی می‌شوند. گزارش‌ها به‌طور پیش‌فرض با mode `0600` نوشته می‌شوند.

## منابع داده

| منبع | نقش | کلید لازم |
|---|---|---|
| WPVulnerability | منبع اصلی advisory | ندارد |
| WordPress.org Plugin Information API | فقط metadata افزونه | ندارد |
| Semgrep CLI | تحلیل ایستای محلی اختیاری | ندارد |
| WPScan / Patchstack / NVD | در 0.1 فعال نیستند | — |

خطای 403/503، JSON نامعتبر، schema drift و timeout به‌معنی «بدون آسیب‌پذیری» نیست.

## آزمون

```bash
gofmt -l .
go test ./...
go vet ./...
go build ./...
go test -race ./...
```

تست قواعد Semgrep:

```bash
bash scripts/test_semgrep_rules.sh
```

اسکریپت، harness تست Semgrep را روی هر fixture جداگانه اجرا می‌کند. Semgrep 1.184.0/Python 3.14 در ترکیب config فایل با target دایرکتوری crash داخلی دارد؛ اجرای per-file بدون تغییر rules از آن مسیر دور می‌زند. harness مستقیم JSON در `internal/analysis/semgrep/runner_test.go` نیز هر چهار fixture مثبت/منفی را واقعاً اجرا می‌کند.

## مستندات

- [راهنمای کامل فارسی](docs/fa/README.md)
- [English guide](docs/en/README.md)
- [Руководство на русском](docs/ru/README.md)
- [گالری کامل تصاویر فارسی](docs/fa/screenshots.md)
- [English screenshot gallery](docs/en/screenshots.md)
- [Галерея скриншотов](docs/ru/screenshots.md)
- [تصاویر فارسی](docs/images/fa/)
- [معماری](ARCHITECTURE-FA.md)
- [مشخصات MVP](MVP-SPEC-FA.md)
- [ماتریس تست](TEST-MATRIX-FA.md)

## استفاده مسئولانه و امنیت

RPscan را فقط روی سیستم‌هایی اجرا کن که مالک آن هستی یا مجوز صریح آزمون داری. فایل Scope جایگزین مجوز کتبی نیست. افشای آسیب‌پذیری خود ابزار را از طریق GitHub Security Advisories گزارش کن؛ داده‌ی واقعی هدف یا secret را در issue عمومی قرار نده. جزئیات: [`SECURITY.md`](SECURITY.md).

## مجوز

MIT — [`LICENSE`](LICENSE). Copyright Rez Hunting (`hunt0x110`).

- GitHub: <https://github.com/hunt0x110>
- LinkedIn: <https://www.linkedin.com/in/rezhunting>
- X: <https://x.com/rezhunting>
