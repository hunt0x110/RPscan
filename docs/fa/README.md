# RPscan — راهنمای فارسی

**Know Your Attack Surface. Validate Your Findings.**  
**سطح حمله را بشناس. یافته‌هایت را اعتبارسنجی کن.**

RPscan یک **اسکنر امنیت و ابزار ارزیابی آسیب‌پذیری وردپرس**، شواهدمحور، غیرفعال و محدود به Scope برای تست نفوذ مجاز و Bug Bounty است. این ابزار با Go نوشته شده و گزارش JSON شواهدمحور تولید می‌کند. RPscan هدف را بهره‌برداری نمی‌کند.

> تصاویر این راهنما رندر واقعی خروجی ترمینال RPscan هستند، نه اسکرین‌شات ساختگی دسکتاپ.

## فهرست

1. [ایمنی و مجوز](#۱-ایمنی-و-مجوز)
2. [پیش‌نیازها](#۲-پیشنیازها)
3. [نصب و Build](#۳-نصب-و-build)
4. [شروع سریع](#۴-شروع-سریع)
5. [اسکن ریموت غیرفعال](#۵-اسکن-ریموت-غیرفعال)
6. [ممیزی محلی](#۶-ممیزی-محلی)
7. [منو](#۷-منو)
8. [مرجع Scope](#۸-مرجع-scope)
9. [منابع داده](#۹-منابع-داده)
10. [گزارش و شواهد](#۱۰-گزارش-و-شواهد)
11. [تفسیر یافته‌ها](#۱۱-تفسیر-یافتهها)
12. [رفع خطا](#۱۲-رفع-خطا)
13. [محدودیت‌ها](#۱۳-محدودیتها)
14. [پرسش‌های متداول](#۱۴-پرسشهای-متداول)
15. [تست و اعتبارسنجی](#۱۵-تست-و-اعتبارسنجی)
16. [مشارکت](#۱۶-مشارکت)
17. [استفاده مسئولانه و افشا](#۱۷-استفاده-مسئولانه-و-افشا)
18. [راهنمای WordPress Connector](connector.md)

## ۱. ایمنی و مجوز

RPscan فقط برای سیستم‌هایی است که مالک آن‌ها هستی یا مجوز صریح آزمون داری. فایل `scope.yaml` یک ارجاع داخلی به مجوز است، اما جای مجوز کتبی را نمی‌گیرد. پیش از اسکن:

- هدف، بازه‌ی زمانی، آزمون‌های مجاز و الزامات گزارش را تأیید کن.
- Scope را تا حد ممکن محدود نگه دار.
- دامنه‌های شخص ثالث، زیرساخت مشترک یا سرویس‌های metadata داخلی را اسکن نکن.
- از RPscan برای exploit، brute force، DoS، حمله به credential یا تغییر داده استفاده نکن.
- اگر هدف، redirect یا پاسخ DNS از Scope مجاز خارج شد، متوقف شو.

حالت پیش‌فرض فقط `GET` و `HEAD` می‌فرستد و درخواست تغییردهنده نمی‌فرستد.

## ۲. پیش‌نیازها

- Go **1.26.8** یا نسخه‌ی سازگار جدیدتر
- سیستم‌عامل پشتیبانی‌شده (هدف انتشار Linux amd64 است)
- Semgrep اختیاری برای تحلیل ایستای محلی
- بدون نیاز به Docker، PostgreSQL، Git runtime یا API key پولی در مسیر پایه

RPscan هیچ‌وقت Semgrep را نصب نمی‌کند و rule را در زمان اجرا دانلود نمی‌کند.

## ۳. نصب و Build

```bash
git clone https://github.com/hunt0x110/RPscan.git
cd RPscan
go build -trimpath -o rpscan ./cmd/rpscan
./rpscan version
```

اگر Git نداری، source archive را دانلود و همان فرمان build را اجرا کن. برای metadata انتشار:

```bash
go build -trimpath \
  -ldflags "-s -w -X github.com/hunt0x110/rpscan/internal/buildinfo.Commit=<commit>" \
  -o rpscan ./cmd/rpscan
```

### نصب از GitHub Release

وقتی Release دارای Tag منتشر شود، archive لینوکس amd64 و فایل `.sha256` را از [صفحه Releases](https://github.com/hunt0x110/RPscan/releases/tag/v0.2.0) دریافت کن، checksum را بررسی کن، فایل را extract کن و `rpscan` را در `PATH` قرار بده. چک‌سام دانلود را قبل از اجرا بررسی کن؛ باینری شخص ثالث تأییدنشده را رسمی فرض نکن.

## ۴. شروع سریع

### ۴.۱ ساخت Scope نمونه

```bash
./rpscan scope --example > scope.yaml
```

فایل را ویرایش کن. هرگز با میزبان نمونه‌ی `staging.example.test` اسکن نکن.

```yaml
version: 1
engagement:
  name: "authorized-staging-audit"
  authorization_reference: "ticket-SEC-1042"
  expires_at: "2027-01-31T23:59:59Z"
  lab_mode: false
targets:
  - base_url: "https://staging.example.test/"
    allowed_hosts:
      - "staging.example.test"
    allowed_path_prefixes:
      - "/"
    max_requests: 24
    max_response_bytes: 2097152
    allow_passive_scan: true
    allow_local_audit: false
policy:
  allow_redirects_same_host: true
  max_redirects: 3
  allow_external_asset_fetch: false
  allow_state_changing_methods: false
  allow_private_targets: false
```

پیش از هر درخواست، Scope را validate کن:

```bash
./rpscan scope validate --scope scope.yaml
```

![اعتبارسنجی Scope](../images/fa/scope.png)

### ۴.۲ اجرای اسکن

```bash
./rpscan scan \
  --url https://staging.example.test/ \
  --scope scope.yaml \
  --out rpscan-report.json
```

### ۴.۳ اعتبارسنجی گزارش

```bash
./rpscan validate-report --input rpscan-report.json
```

## ۵. اسکن ریموت غیرفعال

![اسکن سریع غیرفعال](../images/fa/quick-scan.png)

اسکن یک درخواست ریشه‌ی محدود، درخواست اختیاری REST index در same-origin، پارس غیرفعال، inventory، مشاهده‌ی header/TLS و lookup advisory برای مؤلفه‌های قابل مشاهده انجام می‌دهد.

تنها متدهای مجاز:

```text
GET, HEAD
```

هر درخواست باید این شرایط را داشته باشد:

- scheme فقط `http` یا `https`
- host در `allowed_hosts`
- path زیر prefix مجاز
- port مطابق base URL مجاز
- بدون userinfo، control character، encoded separator یا dot-segment escape
- همه‌ی IPهای resolveشده public باشند، مگر lab mode و هر دو opt-in private
- محدودیت request/byte/time/redirect/concurrency رعایت شود

گزینه‌های مهم:

| گزینه | پیش‌فرض | توضیح |
|---|---:|---|
| `--mode` | `passive` | هر مقدار دیگر رد می‌شود |
| `--max-requests` | مقدار Scope | فقط می‌تواند سقف Scope را کم کند |
| `--max-response-bytes` | مقدار Scope | فقط می‌تواند سقف Scope را کم کند |
| `--timeout` | `10s` | حداکثر 30s |
| `--total-timeout` | `120s` | حداکثر 10m |
| `--concurrency` | `4` | بین 1 تا 8 |
| `--offline` | false | عدم تماس با provider |
| `--allow-private-targets` | false | نیازمند lab mode و policy opt-in |
| `--db` | مسیر user data | `none` تاریخچه را غیرفعال می‌کند |

![شناسایی مؤلفه‌ها](../images/fa/inventory.png)

## ۶. ممیزی محلی

![تحلیل ایستای محلی](../images/fa/local-analysis.png)

```bash
./rpscan audit-local --path /path/to/wordpress --out rpscan-local-report.json
```

ممیزی محلی:

- نسخه‌ی core را از `wp-includes/version.php` می‌خواند
- نام و نسخه‌ی افزونه را از header فایل اصلی PHP می‌خواند
- نام و نسخه‌ی قالب را از `style.css` می‌خواند
- از symlink به بیرون root پیروی نمی‌کند
- در صورت نصب Semgrep، rule bundle داخلی را اجرا می‌کند
- نبود Semgrep را `not_available` ثبت می‌کند، نه executed

قواعد Semgrep چهار خانواده‌ی نامزد را پوشش می‌دهند:

- ورودی tainted به output (نامزد XSS)
- ورودی tainted به sink SQL (نامزد SQLi)
- ورودی tainted به اجرای فرمان
- ورودی tainted به `unserialize()`

همه‌ی نتایج static در سطح `potentially_vulnerable` می‌مانند.

گزینه‌ها:

```text
--no-semgrep               عدم اجرای تحلیل ایستا
--rules FILE               استفاده از فایل rule مشخص
--allow-provider-network   فعال‌سازی مقایسه‌ی checksum core
--db none                  غیرفعال کردن تاریخچه
```

اختلاف checksum یک مشاهده‌ی مشکوک است، نه اثبات بدافزار. symlink والد خارج از root رد می‌شود.

## ۷. منو

![منوی اصلی](../images/fa/menu.png)

```bash
./rpscan menu
# یا اجرای rpscan در TTY تعاملی
```

کنسول با هویت قاب‌دار Cyber Operations Terminal، وضعیت واقعی OS/schema/Scope/منابع، عملیات گروه‌بندی‌شده با تگ، وضعیت‌های متنی (نه فقط رنگ)، مرز ایمنی و Summary Card واقعی نمایش می‌شود. در عرض کم بنر فشرده می‌شود و `--json` یا خروجی ماشین‌خوان هیچ بنری دریافت نمی‌کند. action جعلی وجود ندارد.

برای تغییر زبان از `--lang en|fa|ru` یا `RPSCAN_LANG` استفاده کن. `RPSCAN_NO_MENU=1` از باز شدن خودکار منو جلوگیری می‌کند.

[گالری کامل ۲۲ تصویر فارسی از اجرای واقعی](screenshots.md).

## ۸. مرجع Scope

| فیلد | معنا |
|---|---|
| `engagement.name` | نام قابل‌خواندن تعامل |
| `engagement.authorization_reference` | ارجاع ticket/contract؛ خود مجوز نیست |
| `engagement.expires_at` | انقضای RFC3339؛ اجباری و enforce می‌شود |
| `engagement.lab_mode` | پردازش هدف private مخصوص lab |
| `targets[].base_url` | URL ریشه‌ی مجاز |
| `targets[].allowed_hosts` | allowlist دقیق host |
| `targets[].allowed_path_prefixes` | prefix مسیر با مرز path |
| `targets[].max_requests` | ۱ تا ۱۰۰ |
| `targets[].max_response_bytes` | ۱KiB تا ۸MiB |
| `targets[].allow_passive_scan` | لازم برای اسکن ریموت |
| `targets[].allow_local_audit` | برای policy محلی رزرو شده |
| `policy.allow_redirects_same_host` | فقط redirect بررسی‌شده‌ی same-host |
| `policy.max_redirects` | ۰ تا ۵؛ هر hop از بودجه‌ی request کم می‌کند |
| `policy.allow_state_changing_methods` | باید false باشد |
| `policy.allow_private_targets` | نیازمند `lab_mode: true` |

هدف private فقط با هر سه شرط پذیرفته می‌شود:

1. `engagement.lab_mode: true`
2. `policy.allow_private_targets: true`
3. گزینه‌ی `--allow-private-targets`

## ۹. منابع داده

| منبع | کاربرد | کلید |
|---|---|---|
| WPVulnerability | منبع اصلی advisory | ندارد |
| WordPress.org Plugin Information API | فقط metadata افزونه | ندارد |
| Semgrep CLI | قواعد محلی اختیاری | ندارد |
| WPScan/Patchstack/NVD | در 0.1 فعال نیستند | — |

نقشه‌ی endpointهای WPVulnerability با snapshot OpenAPI در `docs/vendor/` تأیید شده است. خطای provider، schema drift، 403/503 و timeout خطا هستند و به‌معنی «بدون آسیب‌پذیری» نیستند. Cache تا ۲۴ ساعت تازه است و stale تا ۷ روز با limitation قابل مشاهده استفاده می‌شود.

![تطبیق advisory در lab fixture](../images/fa/advisories.png)

تصویر advisory از lab محلی ساخته شده و به‌معنی در دسترس بودن provider عمومی در زمان تولید مستندات نیست.

## ۱۰. گزارش و شواهد

![اعتبارسنجی گزارش](../images/fa/report.png)

گزارش‌ها schema version `1.0.0` دارند، پیش از نوشتن validate می‌شوند و به‌صورت atomic با mode `0600` نوشته می‌شوند.

فیلدهای اصلی:

- `scan`: شناسه، زمان، mode، وضعیت، ارجاع مجوز و برچسب هدف
- `tool`: نام `rpscan`، نسخه و commit اختیاری
- `coverage`: وضعیت هر engine
- `components`: مؤلفه‌های مشاهده‌شده و confidence
- `evidence`: مشاهده‌ی پاک‌سازی‌شده با منبع، زمان، روش و limitation
- `findings`: وضعیت، شدت، اطمینان، evidence، remediation و limitation
- `errors`: خطاهای recoverable/nonrecoverable

وضعیت coverage: `executed`, `skipped`, `not_available`, `failed`, `inconclusive`. وضعیت `partial` یعنی یک موتور اختیاری/لازم کامل نشده و نتیجه‌ی تمیز نیست.

### شواهد و redaction

Evidence ممکن است excerpt کوتاه پاک‌سازی‌شده یا hash داشته باشد و full body را ذخیره نمی‌کند. Authorization، Cookie، API key، token، nonce، password و email حذف/پاک‌سازی می‌شوند. secret خام را به metadata، rule سفارشی یا issue اضافه نکن.

## ۱۱. تفسیر یافته‌ها

![وضعیت و محدودیت یافته](../images/fa/finding.png)

| وضعیت | معنا |
|---|---|
| `affected_version_match` | نسخه داخل بازه‌ی provider است؛ exploitability اثبات نشده |
| `potentially_vulnerable` | نشانگر static/ضعیف نیازمند بررسی |
| `likely_vulnerable` | شواهد قوی‌تر، اما هنوز اثبات رفتار مستقل نیست |
| `inconclusive` | شواهد گم‌شده، متناقض یا semantics نامشخص |
| `blocked_by_control` | WAF/ACL/خطا مانع نتیجه‌گیری شده |
| `not_detected` | آزمون اجرا شده و نشانه‌ای پیدا نشده؛ تضمین امنیت نیست |
| `not_tested` | آزمون اجرا نشده |
| `not_applicable` | پیش‌شرط برقرار نیست |
| `confirmed_behavior` | برای رفتار مستقلاً تأییدشده؛ در 0.1 از passive/static ادعا نمی‌شود |

severity، confidence، exploitability و site risk را در یک عدد ادغام نکن. گزارش آن‌ها را جدا و همراه limitation نگه می‌دارد.

## ۱۲. رفع خطا

### «scope violation» یا exit 3

هدف/redirect مجاز نیست. host، path، port، base URL، انقضا و opt-in هدف private را بررسی کن. allowlist را فقط برای عبور اسکن شل نکن.

### Provider failed و exit 5

ممکن است اسکن هدف معتبر باشد اما provider خطا داده باشد. شبکه و `sources status --check` را بررسی کن. خطای provider به‌معنی «بدون آسیب‌پذیری» نیست.

### Semgrep `not_available`

Semgrep را خودت نصب کن یا `--no-semgrep` بزن. RPscan آن را نصب نمی‌کند و نبود engine هرگز PASS نمی‌شود.

### خطای TLS

گواهی هدف نامعتبر یا نامعتبرشده است. RPscan گزینه‌ی insecure ندارد. گواهی را اصلاح کن یا از lab مجاز با گواهی معتبر استفاده کن.

### Permission denied در تاریخچه

با `--db` یا `RPSCAN_DB` یک مسیر خصوصی انتخاب کن. پیش‌فرض زیر `$XDG_DATA_HOME` یا `~/.local/share/rpscan` است.

### گزارش نوشته نمی‌شود

مسیر خروجی باید قابل نوشتن باشد. RPscan گزارش با schema نامعتبر را نمی‌نویسد؛ exit code برابر 4 است.

## ۱۳. محدودیت‌ها

- تحلیل passive/static نمی‌تواند همه‌ی آسیب‌پذیری‌ها را اثبات کند.
- `?ver=` در asset ممکن است cache-buster باشد؛ confidence نسخه پایین است.
- metadata وردپرس و generator tag قابل جعل یا حذف است.
- CDN/WAF ممکن است شواهد را پنهان یا تغییر دهد.
- پوشش advisory به provider و کیفیت identity/version وابسته است.
- Backport و patch سفارشی می‌تواند تطبیق بازه را غیردقیق کند.
- Semgrep فقط چهار خانواده‌ی rule داخلی را پوشش می‌دهد.
- در 0.1 اسکن authenticated یا state-changing وجود ندارد.
- HTML/SARIF و telemetry وجود ندارند.
- دسترسی به provider عمومی یک وابستگی خارجی است.

## ۱۴. پرسش‌های متداول

**آیا RPscan همه‌ی آسیب‌پذیری‌ها را پیدا می‌کند؟** نه. پوشش و کیفیت شواهد را در سطح محدود افزایش می‌دهد و ابزار exploit یا تضمین کامل نیست.

**آیا «بدون یافته» یعنی امن؟** نه. `not_detected` اثبات امنیت نیست.

**آیا می‌توان lab خصوصی را اسکن کرد؟** بله، با lab mode، policy private و CLI opt-in. از این مسیر برای دسترسی به سرویس داخلی دلخواه استفاده نکن.

**آیا API key لازم است؟** برای WPVulnerability/WordPress.org و Semgrep نه. WPScan/Patchstack در 0.1 فعال نیستند.

**آیا POST می‌فرستد؟** نه. متد هدف فقط GET/HEAD است و policy تغییردهنده باید false بماند.

**آیا گزارش برای انتشار امن است؟** پاک‌سازی می‌شود، اما URL هدف، inventory و وضعیت امنیتی حساس‌اند. قبل از انتشار بررسی کن.

## ۱۵. تست و اعتبارسنجی

![مجموعه تست](../images/fa/tests.png)

```bash
gofmt -l .
go test ./...
go vet ./...
go build ./...
go test -race ./...
```

هر چهار rule Semgrep fixture مثبت و منفی دارند. `bash scripts/test_semgrep_rules.sh` را اجرا کن؛ اسکریپت harness تست Semgrep را روی هر fixture جداگانه اجرا می‌کند، چون Semgrep 1.184.0/Python 3.14 در ترکیب config فایل با target دایرکتوری crash داخلی دارد. Harness مستقیم JSON در Go نیز هر چهار fixture را واقعاً اجرا می‌کند. نتایج واقعی، فرمان‌ها و exit codeها در `docs/test-results.md` ثبت شده‌اند.

رابط نهایی و ۲۲ نمای ثبت‌شده در [گالری تصاویر فارسی](screenshots.md) فهرست شده‌اند. همه‌ی تصاویر با اجرای باینری نهایی زیر pseudo-TTY روی lab محلی تولید شده‌اند؛ هیچ متن خروجی دستی روی تصویر ساخته نشده است.

## ۱۶. مشارکت

`CONTRIBUTING.md` را بخوان. برای تغییر رفتار ابتدا تست شکست‌خورده بنویس. تست‌های unit باید offline و non-destructive باشند. Scope، redaction و evidence را تضعیف نکن.

## ۱۷. استفاده مسئولانه و افشا

RPscan را فقط با مجوز اجرا کن. قواعد برنامه، rate limit، حریم خصوصی و timeline افشا را رعایت کن. آسیب‌پذیری خود RPscan را از طریق GitHub Security Advisories گزارش کن؛ `SECURITY.md` را ببین.

## ۱۸. نسخهٔ 0.2.0 — هوش مصنوعی، افزونهٔ اتصال و وظایف محدود

رفتار اسکن منفعل، ممیزی محلی، Semgrep و تطبیق advisory که در بخش‌های بالا توضیح داده شد تغییر نکرده است. نسخهٔ 0.2.0 سه ماژول **اختیاری** اضافه می‌کند. هر سه به‌صورت پیش‌فرض خاموش‌اند و هیچ‌کدام برای اسکن معمولی لازم نیستند.

### ۱۸.۱ کمک هوش مصنوعی (پیش‌فرض خاموش)

```bash
./rpscan ai status
./rpscan ai configure --mode assisted --provider ollama-local --model qwen2.5:7b
./rpscan ai status --check
./rpscan ai triage --input report.json --out report.ai.json
```

- متن دستیار در بلوک `ai_assistance` گزارش ذخیره می‌شود. مقدار `status`، `severity` و `confidence` هر یافته از اسکنر کپی می‌شود و مدل نمی‌تواند آن را تغییر دهد.
- Prompt فقط شامل metadata اسکن، فیلدهای یافته و قطعه‌شواهد redact‌شده است. قطعه‌کد تحلیل ایستا بدون `--allow-source-code` ارسال نمی‌شود.
- مقدار `max_requests`، `max_input_bytes`، `timeout_seconds` و `max_output_tokens` هنگام بارگذاری config با سقف‌های سخت بررسی می‌شود.
- مدل محلی Ollama ترافیک بیرونی تولید نمی‌کند. RPscan هیچ مدلی دانلود نمی‌کند؛ اگر مدل نصب نباشد پیام روشن می‌دهد و مسیر دستی دست‌نخورده می‌ماند.
- Endpointهای راه دور باید HTTPS باشند، مگر آدرس loopback. کلید API از فایلی خوانده می‌شود که خودت مشخص می‌کنی، نه از config و نه از آرگومان خط فرمان.

### ۱۸.۲ افزونهٔ اتصال وردپرس (اختیاری، فقط‌خواندنی)

افزونهٔ `wordpress-plugin/rpscan-connector` سه مسیر `ping`، `inventory` و `checks` را با احراز هویت و فقط `GET` ارائه می‌دهد.

```bash
bash scripts/build_wordpress_plugin.sh          # dist/rpscan-connector-0.2.0.zip
./rpscan connector pair --site https://your-authorized-site.example
./rpscan connector inventory --site https://your-authorized-site.example
./rpscan connector forget --site https://your-authorized-site.example
```

توکن جفت‌سازی یک‌بار چاپ می‌شود، محلی با مجوز `0600` و در وردپرس فقط به‌صورت HMAC کلیددار ذخیره می‌شود. درخواست‌ها HTTPS می‌خواهند، حداکثر ۶۰ درخواست در دقیقه برای هر کلاینت دارند و Audit می‌شوند. افزونه مسیر نوشتن، shell یا دسترسی به فایل ندارد.

inventory افزونه شاهدِ خودِ سایت است، جایگزین تحلیل سورس نیست: برای تحلیل ایستا باید `rpscan audit-local --path` را روی نسخه‌ای از کد اجرا کنی.

### ۱۸.۳ وظایف خودکار محدود (اختیاری)

```bash
cp jobs.example.yaml jobs.yaml && $EDITOR jobs.yaml
./rpscan jobs run --spec jobs.yaml
```

Spec یک هدف، یک فایل scope، بازه، `max_runs` و `max_duration_seconds` را اعلام می‌کند. RPscan در هر اجرا scope را دوباره اعتبارسنجی می‌کند، با رسیدن به هر سقف متوقف می‌شود، پس از دو خطای پیاپی می‌ایستد و هر اقدام را در Audit Log با فرمت JSONL ثبت می‌کند (`RPSCAN_AUDIT_LOG`، پیش‌فرض `~/.local/state/rpscan/audit.jsonl`). Job نمی‌تواند هدف اضافه کند یا scope را گسترش دهد؛ حالت خودکار به‌معنی اختیار نامحدود نیست.

### ۱۸.۴ پوشش OWASP Top 10:2025

```bash
./rpscan owasp coverage
./rpscan owasp coverage --category A05 --json
```

ماتریس هر بررسی را با یکی از وضعیت‌های `implemented`، `partial`، `human_review_required` یا `not_implemented` همراه حالت اجرا، rule IDها و آنچه نمی‌بیند فهرست می‌کند. هیچ دسته‌ای کاملاً پوشش‌داده‌شده اعلام نمی‌شود.

### ۱۸.۵ وضعیت تأیید این نسخه

تأیید محلی در [`../test-results.md`](../test-results.md) ثبت شده است. دو مورد صریحاً `NOT_RUN` است: افزونهٔ اتصال در یک وردپرس زنده نصب نشده و هیچ provider زندهٔ AI فراخوانی نشده است (هر دو با fixture محلی یا بررسی ایستا آزموده شده‌اند). GitHub Actions برای این مخزن فعال نیست چون توکن انتشار مجوز *Workflows* ندارد.

## ۱۹. آزمایشگاه امنیتی (0.2.1)

یک آزمایشگاه واقعی WordPress 7.1.5 روی loopback (PHP 8.5 + SQLite drop-in) در
[`tests/security-lab/`](../../tests/security-lab/README.md) قرار دارد، همراه با افزونهٔ آسیب‌پذیر،
نسخهٔ سالم متناظر و نتایج اندازه‌گیری‌شده. شواهد کامل:
[`artifacts/security-lab/final-security-validation.md`](../../artifacts/security-lab/final-security-validation.md).

نتیجهٔ اندازه‌گیری در این آزمایشگاه:

- اسکن مستقیم نسخهٔ وردپرس، REST عمومی و نبود headerها را دید، اما **هیچ‌کدام** از شش نقص تزریق‌شده را تشخیص نداد؛
- افزونهٔ اتصال inventory کامل افزونه/قالب و چهار بررسی تنظیمات را برگرداند؛ Pairing، لغو توکن، Rate Limit و Audit کار کردند؛
- تحلیل ایستای 0.2.2 هر ۶ نقص را با دستهٔ درست (شامل path traversal و نبود بررسی Capability) علامت می‌زند و روی نسخهٔ سالم **صفر** یافته می‌دهد؛
- مدل‌کردن sanitizerهای وردپرس، نامزدهای یک درخت تمیز وردپرس را از ۲۰۰ به ۳۶ کاهش داد و هر دو مثبت کاذب روی افزونهٔ سالم را حذف کرد.

آزمایشگاه سه نقص واقعی هم پیدا کرد که در 0.2.1 اصلاح شدند: نبود مدل sanitizer در قواعد، واگرایی بستهٔ قواعد embed‌شده، و بررسی افزونه که با HTTP به خود سایت وصل می‌شد و همیشه `unknown` می‌داد.

## ۲۰. نسخهٔ 0.3.0 — بررسی‌های مواجهه از بیرون و ممیزی ZIP

- اسکن منفعل ریموت حالا فقط روی هدفی که نشانهٔ وردپرس دارد، این مسیرها را هم بررسی می‌کند: `/wp-json/wp/v2/users`، `/readme.html`، `/xmlrpc.php` و `/wp-content/debug.log`. هر کدام یک درخواست محدود در همان scope است و بدنهٔ پاسخ ذخیره نمی‌شود.
- `rpscan audit-local --zip bundle.zip` یک افزونه/قالب/سایت فشرده را بدون نصب ممیزی می‌کند. استخراج، مسیر مطلق، `..`، symlink و آرشیو بزرگ را رد می‌کند و باندل خالص افزونه/قالب را از header آن گزارش می‌دهد.
- قواعد ایستا sanitizerهای بیشتری از وردپرس را مدل می‌کنند؛ نامزدهای درخت تمیز از ۴۴ به ۳۶ کاهش یافت و fixtureهای lab همچنان ۶ از ۶ با صفر مثبت کاذب.
