# سند معماری و مشخصات اجرایی RPscan

> **یادداشت نسخه 2.0:** این فایل چشم‌انداز کلان و نقشه راه گسترده است. برای محدوده نسخه اول، ترتیب اولویت اسناد به این صورت است: `MVP-SPEC-FA.md`، سپس `INTERFACES-AND-DATA-FA.md`، `TEST-MATRIX-FA.md` و `IMPLEMENTATION-PLAN-FA.md`. قابلیت‌هایی که فقط در این سند کلان مطرح شده‌اند، خودبه‌خود جزو MVP نیستند.

**نسخه سند:** 1.0  
**تاریخ بررسی منابع:** 2026-12-02  
**وضعیت:** مشخصات طراحی برای شروع پیاده‌سازی؛ APIها و شرایط استفاده باید در زمان اتصال واقعی دوباره بررسی شوند.  
**مخاطب:** ایجنت کدنویسی (OpenCode یا ابزار مشابه)، توسعه‌دهنده امنیت و نگه‌دارنده پروژه.  
**نام کاری پروژه:** `RPscan` (نام موقت؛ پیش از انتشار تجاری بررسی نام و مجوز انجام شود.)

---

## 0. دستورالعمل مهم برای ایجنت کدنویسی

این سند مرجع اصلی طراحی است. پیش از تغییر کد:

1. سند را کامل بخوان و یک `docs/implementation-plan.md` شامل مرحله‌ها، فایل‌های موردنیاز، وابستگی‌ها، ریسک‌ها و معیار پذیرش بساز.
2. اگر مخزن `php2SFScan` در محیط یا در دسترس بودن GitHub قرار دارد، فقط برای شناخت قراردادهای مفید (مدل شواهد، کنترل scope، گزارش و تست‌ها) آن را بررسی کن؛ این پروژه جدید را با کپی‌کردن کورکورانه کدهای فعلی یا درهم‌آمیختن معماری دو ابزار شروع نکن.
3. فازها را به‌ترتیب اجرا کن. پیش از عبور از هر فاز، تست‌ها را اجرا کرده و نتیجه واقعی، فرمان‌ها و محدودیت‌ها را گزارش بده.
4. **حالت پیش‌فرض اسکن باید فقط خواندنی و غیرفعال (passive) باشد.** هیچ درخواست تغییر‌دهنده داده، exploit، brute force، بارگذاری فایل، DoS، یا آزمون مخرب در حالت پیش‌فرض اجرا نشود.
5. اسکن شبکه فقط برای مقصدی مجاز است که کاربر مالک آن است یا اجازه روشن برای آزمون آن دارد. از هدف‌گذاری تصادفی، کشف انبوه اینترنت یا دور زدن کنترل‌های حفاظتی برای بهره‌برداری خودداری کن.
6. کلید API، رمز عبور، Cookie، توکن نشست و اطلاعات خصوصی را وارد سورس، گزارش یا لاگ نکن. از environment variables یا فایل تنظیمات با مجوز محدود استفاده کن.
7. برای فاز اول، به سرویس‌های خارجی پولی، Docker دائمی یا نصب تعداد زیادی ابزار وابسته نشو. اتصال به سرویس‌های پولی باید opt-in و مستقل باشد. نصب Git برای اجرای محصول نباید پیش‌نیاز runtime باشد.
8. از موفقیت تست، build یا تحلیل ایستا فقط وقتی گزارش بده که واقعاً اجرا شده باشد. نتیجه اجرا نشده باید `NOT_TESTED` باقی بماند.
9. هر تغییر معماری با ADR کوتاه (Architecture Decision Record) ثبت شود. وابستگی جدید باید دلیل، مجوز، اثر روی دیسک/حافظه و روش جایگزین داشته باشد.
10. هر ماژول فقط **شواهد/نامزد یافته** تولید می‌کند. اعلام وضعیت قطعی فقط از مسیر `EvidenceValidationEngine` انجام شود.

## 1. خلاصه اجرایی

هدف، ساخت یک ابزار تخصصی برای ارزیابی امنیت WordPress است که اسکن از راه دور و تحلیل محلی کد را در یک چارچوب مشترک جمع کند. محصول قرار نیست ادعا کند «تمام آسیب‌پذیری‌ها را پیدا می‌کند»؛ هدف قابل‌اندازه‌گیری آن افزایش پوشش، کاهش هشدار اشتباه، گزارش شواهد قابل بازبینی و نمایش روشن محدودیت آزمون است.

### 1.1 حالت‌های عملیاتی

| حالت | ورودی | ماهیت | رفتار پیش‌فرض |
|---|---|---|---|
| `passive` | URL مجاز | fingerprint، موجودی مؤلفه، TLS/HTTP و داده‌های عمومی | فقط GET/HEAD و با سقف درخواست |
| `safe-active` | URL مجاز + scope تأییدشده | آزمون‌های کنترل‌شده و غیرمخرب | باید صریحاً درخواست شود؛ payload بی‌خطر و سقف درخواست |
| `authenticated` | URL مجاز + اعتبارنامه آزمایشی | بررسی کنترل دسترسی و endpointها با حساب‌های آزمون | تنها با credential ارائه‌شده صریح توسط مالک |
| `local-audit` | مسیر فایل محلی مجاز | AST، جریان داده، checksum، بررسی پیکربندی | بدون شبکه، مگر منابع داده فعال شده باشند |
| `offline` | پایگاه داده محلی | تطبیق نسخه با snapshot اطلاعات آسیب‌پذیری | بدون تماس شبکه |

### 1.2 هدف محصول

- شناسایی هسته WordPress، افزونه‌ها، قالب‌ها و مؤلفه‌های مرتبط با سطح اطمینان مستقل.
- تطبیق با چند منبع اطلاعات آسیب‌پذیری و ثبت منشأ هر داده.
- بررسی XSS، SQL Injection، کنترل دسترسی/IDOR، REST API، AJAX، CSRF، آپلود فایل، Path Traversal، Deserialization، اجرای فرمان و افشای اطلاعات.
- تحلیل استاتیک کد PHP و JavaScript، با تمرکز بر الگوهای واقعی WordPress.
- ممیزی محلی فایل‌ها و مقایسه checksum در صورت دسترسی مناسب.
- گزارش JSON/HTML و در مراحل بعد SARIF.
- تفکیک شدت، اعتماد به تشخیص، وضعیت اعتبارسنجی و ریسک سایت.

### 1.3 خارج از محدوده نسخه اول

- بهره‌برداری خودکار از آسیب‌پذیری برای اثبات RCE یا دسترسی به داده واقعی.
- brute force، credential stuffing، DoS، تخریب یا نوشتن فایل روی سایت زنده.
- ادعای کشف کامل آسیب‌پذیری‌های منطقی از راه دور.
- الزام به یک API پولی خاص.
- نصب خودکار وصله یا تغییر تنظیمات production.
- پشتیبانی اولیه از چند CMS غیروردپرسی؛ معماری باید قابل توسعه باشد، اما پیاده‌سازی اولیه WordPress-first است.

## 2. اصول طراحی غیرقابل مذاکره

1. **Evidence-first:** هر یافته باید منبع، زمان، روش کشف، داده مشاهده‌شده و محدودیت داشته باشد.
2. **Fail closed برای scope:** اگر مقصد از محدوده مجاز خارج شد، درخواست متوقف شود.
3. **No mutation by default:** رفتار تغییر‌دهنده همیشه off است.
4. **Version ≠ Vulnerability proof:** تشخیص نسخه آسیب‌پذیر با اثبات آسیب‌پذیری قابل بهره‌برداری یکسان نیست.
5. **No signal ≠ secure:** `NOT_DETECTED` به‌معنی نبود قطعی آسیب‌پذیری نیست.
6. **Provider provenance:** رکوردهای منابع مختلف به‌صورت خام/اصلی و نرمال‌شده جداگانه نگه داشته شوند؛ اختلاف منابع حذف نشود.
7. **No secrets in evidence:** شواهد پیش از ذخیره و نمایش redaction شوند.
8. **Reproducible tests:** هر قانون امنیتی مثبت، منفی و مورد مرزی دارد.
9. **Bounded resource use:** تعداد هم‌زمانی، timeout، حجم پاسخ، عمق crawl و تعداد درخواست سقف دارند.
10. **Modular monolith first:** از ابتدا microservices یا UI بزرگ لازم نیست؛ CLI و هسته ماژولار بساز.
11. **No unsafe auto-fix:** ابزار فقط راهکار می‌دهد؛ تغییر خودکار فایل‌ها در نسخه اول وجود ندارد.
12. **No hard-coded vendor dependency:** منابع داده به‌صورت adapter با فعال‌سازی مستقل تعریف شوند.

## 3. معماری سطح بالا

```text
CLI / Config
    |
    v
Scope & Authorization Guard
    |
    v
Scan Orchestrator ---- Run Store / Audit Log
    |
    +---- HTTP/TLS Collector
    +---- WordPress Fingerprinting
    +---- Component Inventory
    +---- Vulnerability Intelligence Adapters
    +---- Passive Configuration Checks
    +---- Safe Active Checks (opt-in)
    +---- Local PHP/JS Static Analysis
    +---- File Integrity / Malware Heuristics
    |
    v
Finding Candidate Bus
    |
    v
Evidence Validation Engine
    |
    v
Risk & Confidence Engine
    |
    v
Report Generator (JSON / HTML / SARIF later)
```

### 3.1 تصمیم‌های فنی نسخه اول

- زبان موتور اصلی: **Go**، نسخه پایدار جدیدی که در زمان شروع پیاده‌سازی نصب/قابل‌استفاده است؛ نسخه دقیق در `go.mod` و README ثبت شود.
- پایگاه داده محلی: **SQLite** از طریق یک driver کوچک و نگه‌داری‌شده؛ برای MVP می‌توان فایل JSONL نیز برای خروجی ساده استفاده کرد. معماری باید repository interface داشته باشد تا PostgreSQL بعداً اضافه شود.
- تحلیل PHP: ابتدا adapter برای **Semgrep CLI** با قوانین اختصاصی و پشتیبانی اختیاری از **nikic/PHP-Parser** یا analyzer جداگانه. در هر run، ابزارهای نصب‌نشده به‌صورت `NOT_AVAILABLE` گزارش شوند؛ نصب مخفیانه انجام نشود.
- تحلیل JavaScript: قوانین Semgrep موجود و AST-based analysis؛ browser/Playwright به فاز بعد موکول شود.
- خروجی اصلی: JSON schema نسخه‌دار؛ HTML از همان مدل report تولید شود.
- اجرای آنلاین با `net/http` و client محدودشده؛ TLS verification همیشه روشن، جز در تست داخلی کنترل‌شده. هیچ گزینه عمومی برای غیرفعال کردن TLS verification عرضه نشود.
- لایه CLI: فرمان‌های واضح و `--help`; برای MVP از framework سنگین اجتناب شود مگر توجیه فنی روشن وجود داشته باشد.

### 3.2 نمودار وابستگی ماژول‌ها

- `scope` پایین‌ترین لایه امنیتی است و همه HTTP requests باید از کنترل آن عبور کنند.
- `httpclient` نباید خودش درباره آسیب‌پذیری تصمیم بگیرد.
- `fingerprint` فقط `Observation` می‌سازد.
- `inventory` مشاهده‌ها را به `Component` احتمالی تبدیل می‌کند.
- `intelligence` داده advisories را می‌گیرد و به schema داخلی نرمال می‌کند.
- `engines/*` فقط `FindingCandidate` تولید می‌کنند.
- `evidence` داده خام را با redaction، hash و provenance ثبت می‌کند.
- `validation` وضعیت نهایی آزمون را محاسبه می‌کند.
- `risk_engine` شدت فنی و ریسک سایت را جدا می‌کند.
- `reporting` فقط داده نهایی را مصرف می‌کند؛ منطق اسکن در گزارش‌ساز قرار نگیرد.

## 4. محدوده و کنترل هدف (Scope Guard)

### 4.1 ورودی‌های هدف

- یک URL ریشه: `https://site.example/`
- فایل scope با hostهای مجاز، path prefixهای مجاز، mode، محدودیت نرخ و اجازه آزمون فعال.
- هدف محلی یا IP خصوصی فقط در صورتی قابل قبول است که گزینه صریح `--allow-private-targets` یا تنظیم معادل در scope فعال باشد؛ این گزینه فقط برای آزمایشگاه یا هدف داخلی مجاز است.

### 4.2 قواعد URL و SSRF

- فقط `http` و `https` در نسخه اول.
- مقصد نهایی و همه redirectها باید دوباره با allowlist تطبیق داده شوند.
- پیش‌فرض: جلوگیری از اتصال به loopback، link-local، metadata endpoints، multicast و private ranges در حالت remote؛ استثنا با opt-in صریح برای lab.
- هر hostname پس از DNS resolution بررسی شود؛ برای جلوگیری از DNS rebinding، IPهای resolved و redirect chain ثبت و هنگام اتصال دوباره اعتبارسنجی شوند.
- redirect خارج از scope ممنوع؛ حداکثر 5 redirect در scope مجاز.
- اگر دامنه به IP خصوصی resolve شود، اسکن متوقف شود مگر اجازه آزمایش داخلی روشن باشد.
- هیچ crawling به دامنه‌های شخص ثالث یا assetهای خارجی خارج از scope انجام نشود؛ asset فقط به‌عنوان string مشاهده‌شده ثبت شود مگر host مجاز باشد.
- URLهای دارای userinfo (`https://user:pass@host`) رد شوند.
- IP literalها، IPv6 و پورت‌ها به‌درستی normalize شوند.
- هیچ DNS brute-force، port scanning عمومی یا subdomain enumeration در MVP نیست.

### 4.3 فایل نمونه scope

```yaml
version: 1
engagement:
  name: "authorized-wordpress-assessment"
  authorization_reference: "ticket-or-written-permission-id"
  expires_at: "2027-01-31T23:59:59Z"
targets:
  - base_url: "https://staging.example.test/"
    allowed_hosts:
      - "staging.example.test"
    allowed_path_prefixes:
      - "/"
    allowed_modes:
      - "passive"
      - "safe-active"
    allow_private_networks: false
    max_requests: 500
    requests_per_second: 1
    max_concurrency: 2
scan:
  mode: "passive"
  max_depth: 2
  max_body_bytes: 2097152
  connect_timeout_seconds: 5
  request_timeout_seconds: 15
  total_timeout_seconds: 300
  follow_redirects: true
  max_redirects: 5
  respect_tls_validation: true
  user_agent: "WP-Sentinel/0.1 (+security-contact@example.invalid)"
```

نمونه بالا صرفاً الگو است؛ قبل از اجرای واقعی، مقصد و مجوز باید واقعی و متعلق به کاربر باشند.

## 5. سیاست ایمنی آزمون‌های فعال

### 5.1 تست‌های مجاز در `safe-active`

- درخواست‌های GET/HEAD محدود برای بررسی endpointهای عمومی.
- payloadهای بی‌خطر و نشانه‌گذاری‌شده برای بررسی انعکاس ورودی، بدون JavaScript اجرایی یا اجرای کد.
- درخواست به endpointهایی که فقط خواندن داده عمومی را انجام می‌دهند.
- آزمون کنترل دسترسی با حساب‌های آزمایشی خود مالک، بدون خواندن یا نوشتن داده اشخاص ثالث.
- بررسی روش HTTP و کدهای پاسخ برای مسیرهای معلوم و مستند.

### 5.2 آزمون‌هایی که در MVP ممنوع‌اند

- exploit اجرای فرمان، RCE، web shell یا نوشتن فایل اجرایی.
- آپلود payload PHP یا تلاش برای فعال کردن فایل آپلودشده.
- حذف/ویرایش نوشته، سفارش، کاربر، تنظیمات یا فایل واقعی.
- ایجاد کاربران/سفارش‌های جعلی روی سایت production.
- brute force، password spraying، DoS، stress testing، race-condition exploit destructive.
- دور زدن WAF برای بهره‌برداری یا پنهان‌سازی اسکن.
- ذخیره پاسخ‌های حاوی داده شخصی غیرضروری.

### 5.3 توقف اضطراری

- `Ctrl+C` باید cancellation را به تمام engineها منتقل کند.
- در نرخ 429 یا 503 متوالی، backoff و سپس توقف طبق policy اجرا شود.
- در افزایش latency یا خطاهای 5xx، کاهش سرعت و توقف خودکار فعال شود.
- اگر host، path یا redirect از scope خارج شد، run همان زنجیره درخواست فوراً متوقف شود.
- هر engine باید context cancellation را رعایت کند.

## 6. موتورهای اصلی اسکن

### 6.1 `wordpress_fingerprint`

**وظایف:**
- تشخیص نشانه‌های WordPress از HTML، asset paths، `wp-content`, `wp-includes`, login paths و REST index در صورت دسترسی.
- برآورد نسخه فقط از منبع معتبر و مستقل؛ از `generator` یا asset version به‌تنهایی قطعیت نتیجه نشود.
- تشخیص CDN/WAF/Reverse Proxy به‌عنوان context، نه اثبات امنیت یا آسیب‌پذیری.
- ثبت `source`, `confidence`, `observed_at` برای هر فرضیه.

**محدودیت:** یک response سفارشی یا مسیر تغییر یافته ممکن است fingerprint را مخدوش کند. «وردپرس تشخیص داده نشد» نباید معادل «وردپرس نیست» باشد.

### 6.2 `component_inventory`

**مؤلفه‌ها:** Core، Plugin، Theme، Must-use plugin، Drop-in، PHP runtime، web server و dependencyهای Composer در حالت local.

**منابع شناسایی از راه دور:**
- asset paths و commentها؛
- مسیرهای عمومی معمول؛
- metadata عمومی، در صورت دسترسی؛
- WordPress.org Plugin Information API برای slugهای عمومی؛
- REST API فقط زمانی که از نظر scope و privacy مجاز باشد.

**منابع شناسایی محلی:**
- plugin headers، `readme.txt`, theme `style.css`;
- `wp-cli` در صورت نصب؛
- فایل‌های `composer.lock`، `composer.json` و vendor metadata؛
- فهرست افزونه‌ها/قالب‌ها با دسترسی معتبر.

هر Component دارای `identity_confidence` و `version_confidence` جداگانه باشد. نسخه از header، مسیر asset یا ادعای REST باید با `version_source` مشخص شود.

### 6.3 `vulnerability_intelligence`

**وظایف:**
- adapter مستقل برای هر source؛
- درخواست‌ها از طریق cache محلی و زمان آخرین sync؛
- normalize version ranges به مدل داخلی؛
- حفظ پاسخ خام، hash و timestamp؛
- deduplication با cross-reference، نه حذف منشأ اصلی؛
- تضاد نسخه‌های affected/fixed یا severity میان منابع در `source_conflicts` ثبت شود؛
- API پولی فقط اگر کاربر کلید/مجوز دارد فعال شود.

### 6.4 `xss`

- Reflected، Stored و DOM-based جداگانه مدل شوند.
- در local analysis مسیر data source تا sink بررسی شود.
- در remote test فقط marker بی‌خطر و encoding-aware استفاده شود.
- بررسی خروجی باید context-aware باشد: HTML text، attribute، URL، JavaScript string و DOM sink.
- وجود `esc_html()` یا `sanitize_text_field()` بدون بررسی context به‌تنهایی نتیجه مثبت/منفی ندهد.

### 6.5 `access_control` و `idor`

- شناسایی عملیات حساس (read/update/delete/create، تنظیمات، user/order/post/file access).
- تحلیل callbackها، controllerها، `current_user_can`, ownership checks، role/capability checks و مسیر invocation.
- در REST API بررسی `permission_callback` و محتوای آن؛ صرف وجود callback یا `__return_true` به‌تنهایی یافته نیست، چون endpoint عمومی ممکن است طراحی‌شده باشد.
- در AJAX بررسی `wp_ajax_*` و `wp_ajax_nopriv_*` و منطق واقعی handler.
- آزمون پویا فقط با حساب‌های آزمایشگاهی متعلق به مالک و داده test fixture.

### 6.6 `rest_api`

- بررسی `/wp-json/` و index در صورت عمومی بودن؛ امکان تغییر prefix را بپذیرد.
- استخراج route، methods و namespaceهای قابل مشاهده.
- برای local scan جست‌وجوی `register_rest_route()`، `callback`, `permission_callback`, arguments و sanitize/validate callbacks.
- ارزیابی تفاوت read vs write، داده عمومی vs خصوصی و سطح دسترسی موردنیاز.
- missing `permission_callback` یک warning candidate است؛ از WordPress 5.5 به بعد خود API نیز برای آن notice دارد، اما وجود callback به معنی امن بودن منطق نیست.

### 6.7 `ajax`

- local AST/regex prefilter برای `wp_ajax_` و `wp_ajax_nopriv_` و تحلیل handler.
- checkهای Nonce، authorization capability، sanitization و حساسیت عملیات جداگانه ثبت شوند.
- Nonce به‌تنهایی authorization نیست. مستندات WordPress تصریح می‌کند nonceها برای authentication/authorization/access control نیستند و برای جلوگیری از CSRF هم محدودیت‌هایی دارند.

### 6.8 `sqli`

- منابع: `$_GET`, `$_POST`, `$_REQUEST`, REST args، AJAX inputs، داده دیتابیس غیرقابل اعتماد و callback args.
- sinks: `$wpdb->query`, `$wpdb->get_results`, `$wpdb->get_var`, `$wpdb->get_row`, raw SQL libraries و query builders.
- sanitizer/validator/parameterization باید به‌صورت context-sensitive بررسی شود.
- `wpdb->prepare()` به‌تنهایی همه بخش‌های query (مانند table/column identifier پویای کنترل‌نشده) را ایمن نمی‌کند.
- dynamic testing فقط از روش کم‌خطر و در lab؛ بدون time-based heavy payload یا استخراج داده.

### 6.9 `file_security`

- بررسی `move_uploaded_file`, upload APIs، MIME/type checks، extension allowlist، storage location، public exposure، canonicalization و path traversal.
- بررسی file reads/writes و include/require pathها در local code.
- هر مسیر حساس باید از کنترل ورودی تا عملیات فایل trace شود.
- اثبات پویا با upload فایل اجرایی ممنوع؛ از fixtureهای محلی و فایل‌های بی‌خطر استفاده شود.

### 6.10 `auth_session`

- جریان reset password، account activation، registration، email change، session invalidation، password change و token lifecycle.
- تنظیمات Cookie فقط به‌عنوان remote observation گزارش شود؛ از یک header به‌تنهایی ضعف authentication نتیجه‌گیری نشود.
- brute-force یا آزمون credential واقعی ممنوع.

### 6.11 `csrf`

- ابتدا عملیات state-changing تشخیص داده شود.
- کنترل nonce/CSRF token و authorization جداگانه ارزیابی شوند.
- GET که تغییر حالت ایجاد می‌کند، candidate با context و evidence است.
- فقدان nonce به‌تنهایی اثبات CSRF نیست؛ بررسی سایر کنترل‌ها و ماهیت عملیات لازم است.

### 6.12 `deserialization_rce`

- بررسی `unserialize()` روی داده غیرقابل‌اعتماد، `eval`, `exec`, `shell_exec`, `system`, `passthru`, `proc_open`, backticks، dynamic include و الگوهای ساخت PHP.
- presence-only rule باید سطح confidence پایین‌تری داشته باشد.
- جریان داده، امکان کنترل توسط کاربر، شرایط اجرا و chainهای مرتبط باید تحلیل شوند.
- هیچ exploit code یا اجرای فرمان برای اثبات RCE در اسکن remote تولید/اجرا نشود.

### 6.13 `file_integrity_malware`

- در local scan، فایل‌های Core و افزونه‌های مخزن رسمی با checksum/نسخه اصلی مقایسه شوند.
- checksum mismatch به معنی بدافزار قطعی نیست؛ ممکن است تغییر سفارشی/patch باشد.
- heuristics برای obfuscation، توابع حساس، فایل PHP در uploads، cron persistence و تغییر ناگهانی فایل‌ها فقط candidate بسازند.
- از امضاهای threat intelligence با منبع/نسخه و زمان به‌روزرسانی استفاده شود.
- Wordfence CLI برای وابستگی اجباری انتخاب نشود: مخزن رسمی آن اعلام کرده است نسخه رایگان در 14 اکتبر 2026 به پایان عمر می‌رسد و صدور لایسنس جدید متوقف است. امکان استفاده از کد آن باید از نظر دسترسی، پشتیبانی و مجوز بررسی شود.

### 6.14 `server_config`

- TLS version/cert chain، redirect HTTPS، headerهای قابل مشاهده، directory listing، فایل‌های عمومی حساس، روش‌های HTTP و خطاهای افشاگر.
- نسخه PHP/web server فقط وقتی evidence قابل اعتماد وجود دارد گزارش شود؛ headerهای حذف‌شده یا fake می‌توانند نتیجه را محدود کنند.
- file permissions، `wp-config.php`، cron، DB users و تنظیمات داخلی فقط local/credentialed قابل تأیید هستند.
- نبود security header معمولاً hardening finding است؛ به‌صورت خودکار معادل exploitable vulnerability یا critical تلقی نشود.

## 7. قرارداد ماژول‌ها (Go interfaces)

### 7.1 Engine interface

```go
package engine

import (
    "context"
    "time"
)

type Descriptor struct {
    ID             string   `json:"id"`
    Version        string   `json:"version"`
    Modes          []string `json:"modes"`
    Categories     []string `json:"categories"`
    RequiresLocal  bool     `json:"requires_local"`
    RequiresAuth   bool     `json:"requires_auth"`
    ActiveRequests bool     `json:"active_requests"`
}

type Engine interface {
    Descriptor() Descriptor
    Run(ctx context.Context, in Input, emit func(Candidate) error) error
}

type Input struct {
    RunID       string
    Target      TargetContext
    Scope       ScopePolicy
    Inventory   []Component
    Observations []Observation
    LocalRoot   string // empty if remote-only
    Capabilities Capabilities
}

type Candidate struct {
    RuleID       string
    Title        string
    Category     string
    CWE          []string
    ComponentID  string
    Confidence   string // low|medium|high
    SuggestedSeverity string
    EvidenceRefs []string
    Limitations  []string
    Remediation  []string
    ValidationPlan string
}
```

این interface الگوی آغازین است؛ ایجنت می‌تواند مدل‌ها را به فایل‌های مجزا منتقل کند، اما معنای قرارداد و جدایی Candidate از Finding نهایی را حفظ کند.

### 7.2 قواعد قرارداد

- Engine باید `context.Context` را رعایت کند.
- Engine به storage یا گزارشگر concrete وابسته نباشد؛ فقط candidate/evidence تحویل دهد.
- هر engine descriptor نسخه‌دار داشته باشد.
- engine با dependency مفقود crash سراسری ایجاد نکند؛ خطای capability به‌صورت وضعیت روشن گزارش شود.
- یک engine حق ندارد بدون evidence، `CONFIRMED_VULNERABLE` صادر کند.
- engineهای `safe-active` فقط از `ScopedHTTPClient` استفاده کنند.
- هیچ engine مجاز نیست scope را bypass کند یا client HTTP جدا بسازد.

### 7.3 Scoped HTTP client contract

```go
type ScopedHTTPClient interface {
    Do(ctx context.Context, req RequestSpec) (ResponseEvidence, error)
}
```

`RequestSpec` باید `Method`, `URL`, `Headers` (با حذف credential از logging)، `Body` با سقف مشخص، `Purpose`, `ActiveTestID` و `ExpectedHost` داشته باشد. کلاینت باید قبل از ارسال و پس از redirect، scope را بررسی کند. اندازه response و timeout باید حداکثر باشند.

### 7.4 Evidence model

```go
type Evidence struct {
    ID             string    `json:"id"`
    RunID          string    `json:"run_id"`
    EngineID       string    `json:"engine_id"`
    EvidenceType   string    `json:"evidence_type"`
    SourceURL      string    `json:"source_url,omitempty"`
    ObservedAt     time.Time `json:"observed_at"`
    HTTPStatus     int       `json:"http_status,omitempty"`
    RedactedExcerpt string   `json:"redacted_excerpt,omitempty"`
    SHA256         string    `json:"sha256,omitempty"`
    Confidence     string    `json:"confidence"`
    IsSensitive    bool      `json:"is_sensitive"`
    Limitations    []string  `json:"limitations,omitempty"`
}
```

ذخیرهٔ body کامل پاسخ به‌صورت پیش‌فرض ممنوع است. فقط excerpt حداقلی و redacted یا hash بماند؛ اگر capture کامل در lab لازم است، باید opt-in، محدود، رمزگذاری‌شده و با retention صریح باشد.

## 8. مدل وضعیت یافته‌ها و اعتبارسنجی

### 8.1 وضعیت‌های مجاز

- `CONFIRMED_VULNERABLE`: شواهد کافی و متناسب با ادعای دقیق وجود دارد.
- `LIKELY_VULNERABLE`: شواهد قوی اما تأیید کامل نشده.
- `POTENTIALLY_VULNERABLE`: نشانه اولیه یا مسیر کد مشکوک.
- `NOT_DETECTED`: بررسی اجرا شد و معیار تشخیص مشاهده نشد؛ این وضعیت تضمین ایمنی نیست.
- `INCONCLUSIVE`: شواهد متناقض یا ناکافی.
- `MITIGATED_OR_BLOCKED`: کنترل یا محدودیت محیط مانع نتیجه‌گیری شده است.
- `NOT_APPLICABLE`: پیش‌شرط آزمون برقرار نیست.
- `NOT_TESTED`: آزمون اجرا نشد.

### 8.2 ابعاد جداگانه گزارش

- `severity`: شدت فنی (Critical/High/Medium/Low/Info).
- `confidence`: اعتماد به دقت تشخیص (low/medium/high).
- `validation_status`: یکی از وضعیت‌های بالا.
- `site_risk`: ریسک برای همین سایت، بعد از بررسی دسترسی‌پذیری و پیش‌شرط‌ها.
- `exploitability`: نیازهای حمله و میزان عملی بودن، تنها در حد شواهد موجود.

### 8.3 قواعد EvidenceValidationEngine

- خطای DNS، timeout، TLS یا HTTP 500 به‌تنهایی آسیب‌پذیری نیست.
- نسخه پنهان به معنی آسیب‌پذیری نیست.
- تشخیص version vulnerable، حداقل یافته‌ای درباره exposure است؛ exploitability باید جدا باشد.
- اطلاعات چند source باید با تاریخ انتشار، تاریخ به‌روزرسانی و provenance مقایسه شود.
- وصله backport شده یا نسخه fork شده ممکن است با مقایسه ساده نسخه اشتباه طبقه‌بندی شود؛ اگر build/vendor نامشخص است، uncertainty ثبت شود.
- false positive suppression باید علت، صاحب تغییر و مدت اعتبار داشته باشد؛ suppression نباید شواهد اصلی را حذف کند.
- هر finding باید ارتباط دقیق با component، rule version، evidence IDs، target path و زمان run داشته باشد.

## 9. موتور اطلاعات آسیب‌پذیری: منابع، API و سیاست اتصال

> سیاست مهم: endpoint و شرایط plan ممکن است تغییر کند. Adapter باید base URL، authentication، timeout، rate limit، schema version و وضعیت سلامت منبع را از config بخواند. قبل از انتشار هر نسخه، APIهای فعال دوباره با مستندات رسمی بررسی شوند. هیچ کلیدی در repository قرار نگیرد.

### 9.1 WPVulnerability — منبع شروع مناسب برای MVP

- وب‌سایت: https://www.wpvulnerability.com/
- مستندات API (OpenAPI 3.1): https://docs.wpvulnerability.com/
- Base URL فعلی: `https://www.wpvulnerability.net/`
- FAQ و شرایط: https://www.wpvulnerability.com/faq/
- Plugin information: https://www.wpvulnerability.com/plugin/
- مدل احراز هویت: endpointهای عادی core/plugin/theme/infrastructure عمومی‌اند؛ endpointهای bulk update `/all/...` کلید می‌خواهند.
- نمونه مسیرها:
  - `GET https://www.wpvulnerability.net/`
  - `GET https://www.wpvulnerability.net/plugin/{slug}/`
  - مسیرهای core/theme و زیرساخت را از OpenAPI جاری بگیر؛ آن‌ها را در کد حدس نزن.
  - مثال مستندشده برای plugin: `https://www.wpvulnerability.net/plugin/akismet/`
- پاسخ JSON دارای wrapper مشترک `error`, `message`, `data`, `updated` است؛ schema دقیق هر `data` از OpenAPI استخراج شود.
- API در FAQ بدون ثبت‌نام و بدون کلید برای استفاده عادی معرفی شده و پروژه توصیه می‌کند پاسخ‌ها cache شوند؛ عدد call/day یا سیاست استفاده هنگام راه‌اندازی دوباره بررسی شود.
- روش adapter: فقط single-product lookups در MVP؛ bulk synchronization یک قابلیت جدا و اختیاری است.
- به‌روزرسانی داده: از timestamp `updated` و hash پاسخ استفاده شود. اگر provider در دسترس نبود از cache معتبر قبلی استفاده شود و وضعیت stale درج شود.

### 9.2 WPScan Vulnerability Database API

- مستندات: https://wpscan.com/docs/api/v3/
- Base URL API: `https://wpscan.com/api/v3`
- نیاز به ثبت‌نام و API token؛ header مستندشده:

```http
Authorization: Token token=YOUR_API_TOKEN
```

- endpointهای مستندشده:
  - `GET /wordpresses/{version}` — آسیب‌پذیری‌های هسته برای نسخه
  - `GET /plugins/{slug}` — advisoryهای افزونه
  - `GET /plugins/{slug}/{version}` — نسخه فیلترشده؛ دسترسی ممکن است به plan وابسته باشد
  - `GET /themes/{slug}`
  - `GET /themes/{slug}/{version}`
  - `GET /status` — وضعیت plan/token
  - `POST /batch` — lookup چندگانه طبق schema/plan
  - endpointهای `/latest` در مستندات enterprise هستند؛ در MVP فرض نکن در همه planها موجودند.
- adapter باید در startup یا هنگام health check، وضعیت API و plan را بررسی کند؛ 401/403 باید به‌معنی نبود دسترسی گزارش شود، نه نتیجه بدون آسیب‌پذیری.
- هر request باید cache شود؛ key از `source + product type + slug + version` ساخته شود.

### 9.3 Patchstack Threat Intelligence API

- مستندات کلی: https://docs.patchstack.com/api-solutions/
- Overview: https://docs.patchstack.com/api-solutions/threat-intelligence-api/overview/
- Extended API guide: https://docs.patchstack.com/api-solutions/threat-intelligence-api/extended/
- API reference: https://docs.patchstack.com/api-reference/threat-intelligence-extended/
- Base URL مستندشده: `https://patchstack.com/database/api/v2/`
- دسترسی: قیمت‌گذاری سفارشی و فعال‌سازی با درخواست؛ نباید نیاز MVP باشد.
- header: `PSKey: <your-api-key>`
- endpointهای ثبت‌شده:
  - `GET /product/{type}/{name}/{version}` — advisoryهای محصول/نسخه
  - `GET /product/{type}/{name}/{version}/exists` — وجود advisory
  - `GET /latest` — 20 آسیب‌پذیری آخر
  - `POST /batch` — تا 50 محصول در یک درخواست
  - `GET /vulnerability/{id}` — جزئیات advisory
- فیلدهای مفید در tier مستندشده: `cvss_score`, `cve`, `is_exploited`, `patch_priority`, `affected_in`, `patched_in_ranges`, `mitigation_available`؛ availability را به plan واقعی وصل کن.
- محدودیت: 401/403/429 باید با backoff، پیام کاربردی و حفظ cache مدیریت شوند.

### 9.4 WordPress.org Plugin Information API

- Developer reference: https://developer.wordpress.org/reference/functions/plugins_api/
- endpoint: `https://api.wordpress.org/plugins/info/1.2/`
- این API اطلاعات دایرکتوری افزونه‌ها، metadata و نسخه جاری را می‌دهد؛ **پایگاه اطلاعات آسیب‌پذیری نیست**.
- الگوی query:

```text
https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=akismet
```

- در client واقعی query parameterها را با URL encoder بساز؛ رشته بالا فقط نمونه خوانا است.
- کاربرد: تشخیص metadata مرجع، نام/slug، نسخه جاری، مخزن، و اطلاعات plugin directory.
- برای افزونه premium/خصوصی که در WordPress.org نیست، `NOT_FOUND` به معنی نبود افزونه یا نبود آسیب‌پذیری نیست.
- از دریافت bulk بزرگ بدون دلیل اجتناب و response را cache کن.

### 9.5 WordPress Core/Plugin Checksum و WP-CLI

- `wp core verify-checksums`: https://developer.wordpress.org/cli/commands/core/verify-checksums/
- `wp plugin verify-checksums`: https://developer.wordpress.org/cli/commands/plugin/verify-checksums/
- این‌ها ابزار محلی‌اند؛ برای اسکن remote جایگزین نیستند.
- `wp core verify-checksums` فایل‌های core را در برابر checksum مرجع نسخه/locale بررسی می‌کند.
- `wp plugin verify-checksums --all` افزونه‌های دارای checksum مرجع WordPress.org را بررسی می‌کند؛ افزونه‌های تجاری/خصوصی ممکن است checksum مرجع نداشته باشند.
- `--insecure` در مستندات به‌عنوان گزینه‌ای با ریسک MITM آمده و در مسیر عادی ابزار ما نباید استفاده شود.
- فراخوانی از طریق `exec.CommandContext`، آرگومان‌های آرایه‌ای (نه shell concatenation)، path مجاز، timeout و capture کنترل‌شده خروجی باشد.

### 9.6 NVD API 2.0 — enrichment عمومی CVE/CPE

- مستندات: https://nvd.nist.gov/developers/vulnerabilities
- شروع کار و کلید: https://nvd.nist.gov/developers/start-here
- CVE endpoint: `https://services.nvd.nist.gov/rest/json/cves/2.0`
- CPE endpoint: `https://services.nvd.nist.gov/rest/json/cpes/2.0`
- برای lookup می‌توان از پارامترهای رسمی مثل `cveId`, `cpeName`, `keywordSearch`, `lastModStartDate`, `lastModEndDate`, `startIndex`, `resultsPerPage` استفاده کرد؛ schema و محدودیت جاری را از مستندات زمان اجرا بررسی کن.
- API key در header با نام `apiKey`، در صورت استفاده، از secret store/environment خوانده شود.
- محدودیت درخواست و زمان‌های 429/5xx باید config-driven باشد؛ نرخ ثابت را برای همیشه hardcode نکن.
- NVD برای CVE/CPE و enrichment مفید است اما نباید منبع اصلی تشخیص slug افزونه WordPress باشد؛ بسیاری از advisories وردپرس ممکن است بدون CPE یا CVE باشند.

### 9.7 GitHub Global Security Advisories API

- مستندات: https://docs.github.com/en/rest/security-advisories/global-advisories
- endpoint عمومی: `GET https://api.github.com/advisories`
- advisory مشخص: `GET https://api.github.com/advisories/{GHSA_ID}`
- درخواست عمومی می‌تواند بدون authentication انجام شود؛ برای rate limits/headers مستندات GitHub رعایت شود.
- فیلترهایی مانند `cve_id`, `ecosystem`, `severity`, `cwes`, `published`, `updated`, `modified`, `affects`, `per_page` در مستندات موجودند.
- کاربرد پیشنهادی: dependencyهای Composer که identity قابل نگاشت دارند و enrich کردن CVE/GHSA؛ **نام افزونه WordPress را خودکار معادل package Composer نگیر**.
- malware advisories در endpoint پیش‌فرض کنار گذاشته می‌شوند مگر `type=malware` درخواست شود؛ برای vulnerability matching معمولی همان رفتار پیش‌فرض مناسب است.

### 9.8 CVE Record Format

- schema: https://github.com/CVEProject/cve-schema
- releaseها: https://github.com/CVEProject/cve-schema/releases
- این schema برای parsing/validation رکوردهای CVE مفید است؛ adapter باید نسخه schema را ثبت کند.
- format جدیدتر ممکن است منتشر شود؛ نسخه schema به‌صورت dependency/data asset pin شود و ارتقا با تست انجام شود.

### 9.9 CISA Known Exploited Vulnerabilities (KEV) — enrichment اختیاری

- catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- feed URL شناخته‌شده: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- چون URL و schema feed ممکن است تغییر کند، در implementation با مستندات catalog دوباره تأیید شود.
- فقط به advisoryهایی که CVE معتبر دارند map شود. وجود CVE در KEV اولویت remediate را افزایش می‌دهد، اما خودبه‌خود ثابت نمی‌کند site target همان CVE را دارد یا مسیر exploit قابل دسترسی است.

### 9.10 EPSS — enrichment اختیاری

- مستندات: https://www.first.org/epss/api
- API base: `https://api.first.org/data/v1/epss`
- فقط وقتی CVE شناسه معتبر دارد query شود. EPSS یک برآورد احتمال exploitation در سطح CVE است، نه احتمال آسیب‌پذیری یک سایت خاص.
- امتیاز، percentile، timestamp و source جداگانه ذخیره شوند و به‌صورت تنها عامل risk استفاده نشوند.

### 9.11 Wordfence Intelligence / Wordfence CLI — وضعیت و سیاست

- Threat intelligence: https://www.wordfence.com/threat-intel/vulnerabilities/
- Wordfence CLI repository: https://github.com/wordfence/wordfence-cli/
- README جاری مخزن CLI اعلام کرده که محصول برای لایسنس‌های رایگان/پریمیوم جدید دیگر در دسترس نیست؛ نسخه Free در 2026-10-14 به پایان عمر می‌رسد و لایسنس‌های موجود Premium فقط تا پایان مدت فعال‌شان پشتیبانی می‌شوند.
- نتیجه طراحی: نه CLI و نه API تجاری Wordfence را dependency لازم قرار نده. اگر بعدها دسترسی رسمی و شرایط استفاده مناسب شد، adapter اختیاری و جداگانه تعریف شود. پیش از تجاری‌سازی، terms/licensing مجدداً بررسی شود.

### 9.12 سیاست اولویت منابع

1. برای MVP: WPVulnerability API + WordPress.org plugin metadata.
2. WPScan adapter: opt-in، در صورت داشتن token.
3. Patchstack adapter: opt-in، فقط با دسترسی/plan فعال.
4. NVD/GitHub/KEV/EPSS: enrichment مکمل، با mapping دقیق و بدون جایگزین کردن WordPress-specific source.
5. local checksum verification: در صورت وجود filesystem و ابزار مناسب.

هیچ منبعی به‌تنهایی «حقیقت مطلق» فرض نشود. UI/report نشان دهد کدام منبع کدام ادعا را پشتیبانی می‌کند.

## 10. مدل داده و پایگاه داده

### 10.1 اصول ذخیره‌سازی

- SQLite برای MVP؛ migrationهای شماره‌دار.
- زمان‌ها در UTC با ISO-8601.
- شناسه‌های داخلی UUID یا ID پایدار؛ CVE/GHSA/PSID به‌عنوان external identifiers جدا نگه داشته شوند.
- پاسخ خام provider را فقط در صورت نیاز و با retention مشخص ذخیره کن؛ در صورت ذخیره، token/secret از آن حذف و payload sensitive redacted شود.
- گزارش نهایی باید حتی پس از قطع اینترنت قابل ساخت باشد.

### 10.2 جداول اصلی

`scan_runs`
- `id`, `started_at`, `finished_at`, `status`, `mode`, `tool_version`, `scope_hash`, `config_hash`, `target_count`, `request_count`, `error_count`, `data_snapshot_id`.

`targets`
- `id`, `run_id`, `base_url`, `normalized_host`, `port`, `scheme`, `scope_status`, `authorization_reference` (بدون مدارک محرمانه خام).

`observations`
- `id`, `run_id`, `target_id`, `engine_id`, `kind`, `value_json`, `confidence`, `observed_at`, `source_url`, `evidence_id`.

`components`
- `id`, `ecosystem`, `component_type`, `slug`, `name`, `vendor`, `homepage`, `is_private`, `canonical_key`.

`component_observations`
- `id`, `run_id`, `component_id`, `target_id`, `version`, `version_source`, `version_confidence`, `installed_state`, `active_state`, `evidence_ids_json`.

`advisories`
- `id`, `canonical_key`, `title`, `description`, `category`, `cwes_json`, `cvss_v3`, `cvss_v4`, `cvss_vector`, `published_at`, `updated_at`, `withdrawn_at`, `references_json`, `exploitation_signals_json`.

`advisory_identifiers`
- `advisory_id`, `scheme` (`CVE`, `GHSA`, `WPVULN`, `WPSCAN`, `PATCHSTACK`, `OTHER`), `value`, unique pair.

`advisory_affected_ranges`
- `id`, `advisory_id`, `component_type`, `component_slug`, `ecosystem`, `introduced`, `affected_range_raw`, `fixed_version`, `last_affected`, `range_scheme`, `range_confidence`.

`advisory_sources`
- `id`, `advisory_id`, `provider`, `provider_record_id`, `source_url`, `source_updated_at`, `retrieved_at`, `raw_hash`, `raw_record_json_redacted`, `license_notes`.

`findings`
- `id`, `run_id`, `target_id`, `component_id`, `advisory_id` nullable, `rule_id`, `rule_version`, `title`, `category`, `severity`, `confidence`, `validation_status`, `exploitability`, `site_risk`, `summary`, `remediation`, `first_seen_at`, `last_seen_at`, `fingerprint`, `suppressed`, `suppression_reason`.

`evidence`
- `id`, `run_id`, `finding_id` nullable, `engine_id`, `evidence_type`, `observed_at`, `source`, `source_url`, `http_status`, `redacted_excerpt`, `sha256`, `sensitive`, `limitations_json`.

`engine_runs`
- `id`, `run_id`, `engine_id`, `engine_version`, `status`, `started_at`, `finished_at`, `requests_count`, `errors_json`, `capability_status`.

`source_sync_state`
- `provider`, `last_success_at`, `last_attempt_at`, `last_seen_modified`, `cache_age_seconds`, `status`, `error_code`, `schema_version`.

`file_integrity_observations`
- `id`, `run_id`, `path_hash`, `relative_path_redacted`, `expected_hash`, `observed_hash`, `baseline_source`, `result`, `checked_at`.

### 10.3 Deduplication

- `canonical_key` برای advisories فقط با شواهد قوی ساخته شود؛ شناسه CVE/GHSA ترجیح دارد.
- advisory بدون CVE نباید حذف شود؛ slug + provider ID + normalized title hash می‌تواند fallback باشد.
- عنوان یکسان به‌تنهایی برای merge کافی نیست.
- هر provider record مستقل باقی بماند؛ merge فقط لایه canonical را می‌سازد.
- version ranges را با string compare ساده مقایسه نکن. از parser مناسب SemVer/Composer/WP/PHP یا logic اختصاصی test‌شده استفاده کن؛ شرط vendor-specific را `unknown_range` نگه دار.

## 11. قرارداد قواعد امنیتی (Rule Format)

قواعد نباید صرفاً مجموعه‌ای از regex بی‌توضیح باشند. هر rule باید ID پایدار، نسخه، CWE، منابع/مقصدهای داده، منطق تشخیص، سطح confidence پیش‌فرض، تست‌های مثبت/منفی و متن remediation داشته باشد.

### 11.1 نمونه rule YAML

```yaml
id: WP-REST-001
version: 1
name: "REST route permission logic review"
category: broken_access_control
cwe: ["CWE-862", "CWE-863"]
engines: ["local-php"]
severity_default: medium
confidence_default: low
requires:
  - php_ast
match:
  sink: "register_rest_route"
  inspect_arguments:
    - "permission_callback"
    - "callback"
analysis:
  mode: "dataflow-and-control-flow"
  candidate_conditions:
    - "route performs sensitive read/write"
    - "permission logic is absent, always permissive, or not tied to needed capability/ownership"
  suppress_if:
    - "route is documented intentionally public and only returns public data"
    - "authorization is proven in an upstream wrapper or callback"
validation:
  default_status: POTENTIALLY_VULNERABLE
  active_test: false
references:
  - "https://developer.wordpress.org/rest-api/extending-the-rest-api/adding-custom-endpoints/"
remediation: "Enforce authorization and resource ownership in the permission callback and/or operation handler."
tests:
  positive:
    - "fixtures/php/rest/private-route-missing-capability.php"
  negative:
    - "fixtures/php/rest/public-route-public-data.php"
```

این نمونه فقط الگوی طراحی است؛ rule واقعی باید با تست و review امنیتی ساخته شود.

### 11.2 شناسه دسته‌ها

از taxonomy داخلی ثابت استفاده کن و mapping به CWE را جدا نگه دار:
- `known_vulnerable_component`
- `xss_reflected`, `xss_stored`, `xss_dom`
- `sqli`
- `broken_access_control`, `idor`, `privilege_escalation`
- `csrf`
- `authentication`, `session_management`
- `file_upload`, `path_traversal`, `file_inclusion`
- `unsafe_deserialization`, `command_injection`, `code_execution`
- `information_disclosure`
- `malware_suspicion`, `file_integrity`
- `server_misconfiguration`, `security_headers`
- `supply_chain_compromise`

## 12. مدل گزارش نهایی

### 12.1 حداقل فیلدهای Finding

- `schema_version`
- `finding_id`, `fingerprint`, `target_id`, `run_id`
- `title`, `description`, `category`, `cwe`, `cve`/external IDs
- `component` و version evidence
- `severity`, `confidence`, `validation_status`, `site_risk`
- `evidence[]` با source/time/method
- `limitations[]`
- `references[]`
- `remediation[]`
- `first_seen`, `last_seen`
- `engine_id`, `rule_id`, `rule_version`

### 12.2 خروجی JSON نمونه

```json
{
  "schema_version": "1.0",
  "run": {
    "id": "run-example",
    "started_at": "2026-12-02T10:00:00Z",
    "mode": "passive",
    "tool_version": "0.1.0"
  },
  "target": {
    "base_url": "https://staging.example.test/",
    "scope_status": "authorized-by-config"
  },
  "summary": {
    "critical": 0,
    "high": 0,
    "medium": 0,
    "low": 0,
    "info": 1,
    "not_tested": 3
  },
  "findings": [],
  "coverage": {
    "engines_run": ["fingerprint", "inventory", "vuln-intel"],
    "engines_not_run": ["local-php", "authenticated-access-control"],
    "limitations": ["No local filesystem access was provided"]
  }
}
```

نمونه خروجی خالی/آزمایشی است و نباید به‌عنوان نتیجه یک اسکن واقعی تلقی شود.

## 13. CLI contract پیشنهادی

نام باینری: `rpscan` (نام موقت).

```text
rpscan version
rpscan doctor
rpscan scan --target https://site.example/ --mode passive --output report.json
rpscan scan --scope scope.yaml --mode passive --output report.json
rpscan audit-local --path /path/to/wordpress --output local-report.json
rpscan inventory --target https://site.example/ --mode passive --output inventory.json
rpscan intel sync --provider wpvulnerability
rpscan intel status
rpscan rules list
rpscan report render --input report.json --format html --output report.html
```

### CLI safeguards

- `scan --mode safe-active` باید scope فایل معتبر و اجازه `safe-active` داشته باشد.
- `--allow-private-targets` باید صریح و فقط برای lab/intranet باشد.
- credential هرگز در CLI argument (که در process list دیده شود) توصیه نشود؛ از env var یا prompt امن استفاده شود.
- `doctor` فقط dependency/قابلیت‌ها را گزارش کند و هیچ اسکن هدفی انجام ندهد.
- `intel sync` از cache و rate limiting استفاده کند و امکان `--offline` داشته باشد.
- `--json`/`--format` schema version را مشخص کند.
- exit codes: `0` موفق بدون یافته بحرانی؛ `1` یافته طبق policy؛ `2` خطای config/usage؛ `3` خطای اجرا ناقص؛ `4` scope violation یا policy deny. کد نهایی دقیق در docs ثبت شود.

## 14. تنظیمات نمونه

```yaml
version: 1
runtime:
  data_dir: "~/.local/share/rpscan"
  cache_dir: "~/.cache/rpscan"
  database: "sqlite"
  log_level: "info"
  redact_secrets: true
  max_parallel_engines: 3
network:
  default_mode: "passive"
  requests_per_second: 1
  max_concurrency_per_host: 2
  max_requests_per_run: 500
  max_body_bytes: 2097152
  connect_timeout_seconds: 5
  response_timeout_seconds: 15
  total_timeout_seconds: 300
  max_redirects: 5
  allow_private_targets: false
  tls_verify: true
intelligence:
  cache_ttl_hours: 24
  stale_if_error_hours: 168
  providers:
    wpvulnerability:
      enabled: true
      base_url: "https://www.wpvulnerability.net/"
    wpscan:
      enabled: false
      base_url: "https://wpscan.com/api/v3"
      token_env: "WPSCAN_API_TOKEN"
    patchstack:
      enabled: false
      base_url: "https://patchstack.com/database/api/v2/"
      token_env: "PATCHSTACK_API_KEY"
    nvd:
      enabled: false
      base_url: "https://services.nvd.nist.gov/rest/json"
      token_env: "NVD_API_KEY"
engines:
  active_checks: false
  local_php_analysis: true
  javascript_analysis: true
  malware_heuristics: true
reports:
  default_format: "json"
  include_raw_response_body: false
  retention_days: 30
```

توجه: امکان `tls_verify: false` در محصول نهایی نباید یک گزینه عادی باشد. اگر برای تست TLS نیاز به حالت خاص است، آن را در binary/test build جدا یا فقط در fixture داخلی محدود کن. این فیلد در نمونه تنظیمات صرفاً برای تأکید است که مقدار production باید همیشه `true` باشد؛ implementation اجازه خاموش کردن آن را ندهد.

## 15. ساختار فایل‌های پروژه

```text
rpscan/
├── AGENTS.md
├── README.md
├── Makefile
├── go.mod
├── cmd/rpscan/main.go
├── internal/
│   ├── app/
│   ├── cli/
│   ├── config/
│   ├── scope/
│   ├── httpx/
│   ├── fingerprint/
│   ├── inventory/
│   ├── engine/
│   ├── evidence/
│   ├── validation/
│   ├── risk/
│   ├── storage/
│   ├── reporting/
│   └── intel/
├── engines/
│   ├── headers/
│   ├── wordpress_core/
│   ├── plugins/
│   ├── themes/
│   ├── rest_api/
│   ├── ajax/
│   ├── xss/
│   ├── sqli/
│   ├── access_control/
│   ├── csrf/
│   ├── files/
│   ├── auth/
│   ├── deserialization/
│   ├── malware/
│   └── server_config/
├── adapters/
│   ├── wpvulnerability/
│   ├── wpscan/
│   ├── patchstack/
│   ├── wordpress_org/
│   ├── nvd/
│   ├── github_advisories/
│   ├── cisa_kev/
│   └── epss/
├── static-analysis/
│   ├── semgrep/
│   ├── php/
│   └── javascript/
├── rules/
│   ├── wordpress/
│   ├── php/
│   └── javascript/
├── schemas/
│   ├── report.schema.json
│   ├── finding.schema.json
│   └── source.schema.json
├── migrations/
├── docs/
│   ├── architecture.md
│   ├── threat-model.md
│   ├── data-sources.md
│   ├── rule-authoring.md
│   ├── testing.md
│   ├── cli.md
│   └── ADR/
└── tests/
    ├── unit/
    ├── integration/
    ├── fixtures/
    │   ├── clean/
    │   ├── vulnerable-lab-only/
    │   ├── patched/
    │   └── ambiguous/
    ├── corpus/
    └── regression/
```

## 16. استراتژی تست

### 16.1 تست واحد

- version range parsing (inclusive/exclusive، prerelease، vendor notation، version مجهول).
- URL normalize و scope matching.
- redirect خارج scope و DNS/IP safeguards.
- redaction برای Cookie، Authorization، password، API keys و PII.
- deduplication با شناسه‌های مختلف.
- mapping provider errors به statusهای درست.
- risk calculation و confidence boundaries.
- schema validation برای هر report.

### 16.2 تست adapterها

- پاسخ نمونه ذخیره‌شده برای هر provider، versioned و redacted.
- 200 با پاسخ معتبر، response ناقص، malformed JSON، 401، 403، 404، 429، 5xx، timeout و عدم دسترسی شبکه.
- اگر provider پاسخ تازه ندارد، cache کهنه با برچسب `stale` استفاده شود.
- test با clock و network mock؛ unit test نباید به اینترنت واقعی وابسته باشد.

### 16.3 تست security engineها

برای هر rule دست‌کم:
- یک fixture آسیب‌پذیر کنترل‌شده؛
- یک fixture وصله‌شده؛
- یک fixture سالم مشابه (negative control)؛
- یک fixture مبهم که باید `INCONCLUSIVE` یا `POTENTIALLY_VULNERABLE` باشد.

هیچ fixture آسیب‌پذیر نباید روی اینترنت عمومی اجرا شود. برای نمونه‌های WordPress واقعی، از محیط آزمایشگاهی مجزا/غیرقابل دسترس عمومی استفاده کن. ذخیره exploit واقعی در repository فقط در صورت نیاز پژوهشی، مجوز روشن و review امنیتی؛ در MVP از fixtureهای minimal و غیرقابل‌سوءاستفاده استفاده شود.

### 16.4 Integration و E2E

- از mock HTTP server برای تست remote scanner.
- برای local WordPress integration، نصب جدا و قابل حذف؛ Docker فقط optional، نه الزام اجباری. اگر Docker از قبل موجود نیست، بدون درخواست صریح کاربر آن را نصب نکن.
- تست اینکه scan passive هیچ HTTP method تغییردهنده‌ای ارسال نکند.
- تست scope violation، cancellation، rate limits، response size cap و cache.
- test report round-trip: JSON تولید شود، validate شود، HTML از همان داده ساخته شود.

### 16.5 سنجش کیفیت

- دقت هر rule با corpus برچسب‌خورده مستقل گزارش شود؛ معیار کلی یک عدد مبهم نباشد.
- برای version matching، تست مرجع با affected/fixed ranges و edge cases لازم است.
- هیچ High/Critical بر اساس fingerprint تنها به `CONFIRMED_VULNERABLE` ارتقا داده نشود.
- معیار release: تمام ruleهای منتشرشده دارای تست مثبت/منفی و توضیح محدودیت باشند؛ صفر secret leak در گزارش/لاگ؛ صفر درخواست خارج از scope در تست‌ها؛ صفر write request در حالت passive.

## 17. Threat model پروژه

### دارایی‌های مهم
- API tokens/credentials؛
- URLها و نام مشتریان؛
- گزارش‌ها و شواهد پاسخ HTTP؛
- snapshotهای فایل محلی؛
- دیتابیس/cache آسیب‌پذیری؛
- اجرای اسکن و scope authorization.

### تهدیدها
- target دستکاری‌شده و SSRF؛
- redirect/DNS rebinding برای خروج از scope؛
- پاسخ HTTP بسیار بزرگ یا فشرده‌شده (resource exhaustion)؛
- response containing secrets/PII؛
- provider poisoning یا advisories متناقض؛
- اجرای فرمان ناامن به‌واسطه path/filename crafted؛
- ruleهای مخرب یا regexهای catastrophic؛
- supply-chain compromise در dependencyها؛
- خروجی HTML دارای محتوای target و stored XSS در report.

### کنترل‌ها
- scope guard در تمام مسیرهای شبکه؛
- response byte cap و decompression cap؛
- timeout و concurrency limits؛
- escaping محتوا در HTML report؛
- redaction پیش از persistence؛
- dependency pinning و بررسی مجوز؛
- اجرای subprocess با argv array نه shell string؛
- rule execution بدون code eval؛
- گزارش‌ها در مسیر user data با permission محدود؛
- امضای/hash snapshotهای intel در صورت امکان؛
- عدم auto-update rule code بدون review؛
- لاگ audit شامل نام engine و count درخواست، نه secrets/body کامل.

## 18. مدیریت log، privacy و retention

- پیش‌فرض `retention_days: 30` برای گزارش‌ها در صورت فعال بودن DB؛ قابل تنظیم باشد.
- raw response body ذخیره نشود مگر در lab و با opt-in.
- query stringهای دارای token، email یا اطلاعات شخصی در log redacted شوند.
- `Authorization`, `Cookie`, `Set-Cookie`, `password`, `token`, `secret`, `nonce`, `api_key` کلیدهای حساس محسوب شوند.
- اطلاعات شناسایی کاربر سایت در گزارش عمومی خلاصه/مخفی شود، مگر برای تست access control لازم باشد و کاربر مجوز داده باشد.
- کلیدهای API در `~/.config/rpscan/credentials.env` یا secret manager نگه‌داری شوند؛ این فایل در ignore list باشد و permission حداقل `0600`.
- telemetry از ابتدا خاموش باشد. هر telemetry احتمالی بعدی باید opt-in، مستند و قابل خاموش‌کردن باشد.

## 19. منابع مستنداتی برای پیاده‌سازی موتورهای WordPress

### WordPress security
- Security APIs overview: https://developer.wordpress.org/apis/security/
- Nonces: https://developer.wordpress.org/apis/security/nonces/
- Plugin Developer Handbook: https://developer.wordpress.org/plugins/
- REST API routes/endpoints: https://developer.wordpress.org/rest-api/extending-the-rest-api/routes-and-endpoints/
- Custom REST endpoints/permissions callback: https://developer.wordpress.org/rest-api/extending-the-rest-api/adding-custom-endpoints/
- `register_rest_route`: https://developer.wordpress.org/reference/functions/register_rest_route/
- Plugin Info API: https://developer.wordpress.org/reference/functions/plugins_api/
- Core checksum: https://developer.wordpress.org/cli/commands/core/verify-checksums/
- Plugin checksum: https://developer.wordpress.org/cli/commands/plugin/verify-checksums/
- Plugin Check: https://wordpress.org/plugins/plugin-check/
- Plugin Check introduction: https://make.wordpress.org/plugins/2024/09/17/introducing-plugin-check-pcp/

### Analysis tools
- Semgrep Community rules: https://github.com/semgrep/semgrep-rules
- Semgrep rule writing: https://semgrep.dev/docs/writing-rules/overview/
- PHP-Parser: https://github.com/nikic/PHP-Parser
- PHPStan: https://phpstan.org/
- Psalm: https://psalm.dev/
- CodeQL query suites: https://docs.github.com/en/code-security/code-scanning/managing-your-code-scanning-configuration/codeql-query-suites
- WordPress Coding Standards: https://github.com/WordPress/WordPress-Coding-Standards

### Methodology and taxonomy
- OWASP Web Security Testing Guide (stable): https://wstg.owasp.org/
- WSTG repository: https://github.com/OWASP/wstg
- OWASP ASVS 5.0.0: https://asvs.owasp.org/
- CWE: https://cwe.mitre.org/
- CVSS: https://www.first.org/cvss/
- FIRST EPSS API: https://www.first.org/epss/api
- CVE schema: https://github.com/CVEProject/cve-schema
- GitHub global security advisories: https://docs.github.com/en/rest/security-advisories/global-advisories
- NVD API: https://nvd.nist.gov/developers/vulnerabilities
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog

## 20. برنامه توسعه مرحله‌ای و خروجی هر مرحله

### Phase 0 — Repository & engineering baseline
**خروجی:** `AGENTS.md`, `README.md`, `docs/architecture.md`, ADRs, CLI skeleton, config schema, test runner.  
**قبولی:** build و unit test در محیط تمیز؛ `doctor` بدون اسکن شبکه اجرا می‌شود؛ هیچ کلید یا dependency بی‌دلیل اضافه نشده است.

### Phase 1 — Scope + HTTP + evidence foundation
**خروجی:** scope parser، URL canonicalizer، SSRF guard، scoped HTTP client، request limiter، cancellation، evidence redaction.  
**قبولی:** تست‌های redirect/SSRF/private IP/size cap/TLS/cancel موفق؛ حالت passive هیچ POST/PUT/PATCH/DELETE نمی‌فرستد.

### Phase 2 — WordPress fingerprint + inventory
**خروجی:** core/plugin/theme detection، confidence metadata، WordPress.org metadata adapter، JSON inventory.  
**قبولی:** corpus mock با version known/unknown، CDN، stripped headers و false-positive controls؛ همه استنباط‌ها source دارند.

### Phase 3 — Vulnerability intelligence core
**خروجی:** provider interface، WPVulnerability adapter، local cache، normalized advisory model، range matching، `intel status`.  
**قبولی:** fixtureهای API و خطاها؛ mapping affected/fixed versions؛ stale cache و provider outage test؛ بدون وابستگی به API پولی.

### Phase 4 — Known-vulnerable component reporting
**خروجی:** advisory matching برای Core/plugin/theme؛ تفکیک vulnerable-version exposure از confirmed exploitability.  
**قبولی:** آسیب‌پذیری‌های تستی درست match شوند؛ version unknown به `INCONCLUSIVE` یا status مناسب برود؛ source provenance در گزارش ظاهر شود.

### Phase 5 — Safe passive checks
**خروجی:** HTTP/TLS headers، public exposure checks، REST index discovery، limited path checks با scope.  
**قبولی:** rate/size/timeout enforced؛ test fixtureهای 404/500/WAF باعث confirmed vulnerability نمی‌شوند.

### Phase 6 — Local static analysis MVP
**خروجی:** Semgrep adapter، rule schema، اولین قوانین کنترل دسترسی/REST/AJAX/escaping/SQL query؛ PHP-Parser adapter اگر توجیه دارد.  
**قبولی:** هر rule دارای positive/negative/ambiguous fixture، remediation و references است؛ dependency مفقود گزارش می‌شود و crash رخ نمی‌دهد.

### Phase 7 — Safe active checks
**خروجی:** opt-in profile، low-impact reflective tests، account-based checks فقط روی test credentials؛ scope gate قوی.  
**قبولی:** هیچ عملیات destructive در تست‌ها؛ scope violation fail-closed؛ تست لغو و limits.

### Phase 8 — File integrity + local system audit
**خروجی:** core/plugin checksum wrappers، modified-file candidates، uploads PHP heuristic، config checks.  
**قبولی:** checksum mismatch به‌تنهایی malware قطعی نمی‌شود؛ no auto-remediation؛ اجرای CLI امن و timeout-bounded.

### Phase 9 — Reports, SARIF and CI
**خروجی:** HTML report با escaping، JSON schema validation، diff گزارش‌ها و SARIF adapter.  
**قبولی:** round-trip JSON/HTML؛ خروجی safe از stored XSS؛ گزارش شامل coverage و limitation است.

### Phase 10 — Hardening & release
**خروجی:** Threat model نهایی، dependency/license report، docs فارسی/انگلیسی پایه، release checklist، SBOM در صورت امکان.  
**قبولی:** build/tests/lint کامل؛ هیچ secret leak؛ CLI help کامل؛ هیچ feature ادعایی بدون test/implementation؛ limitations شفاف.

## 21. معیارهای Definition of Done

هر فاز فقط زمانی کامل است که:

- کد build شود و تست‌های مرتبط واقعاً اجرا شده باشند؛
- مسیر error و timeout تست شده باشد؛
- behavior در scope و خارج scope تست شده باشد؛
- report schema معتبر باشد؛
- متن مستندات به implementation واقعی مطابقت داشته باشد؛
- log و report فاقد secrets باشند؛
- engine status و coverage دقیق باشند؛
- هیچ `TODO` بحرانی پنهان نمانده باشد؛
- benchmark یا محدودیت منابع ثبت شده باشد؛
- یک گزارش کوتاه شامل فایل‌های تغییرکرده، فرمان‌های اجراشده، نتیجه واقعی تست‌ها و ریسک‌های باز تولید شود.

## 22. دستورات/روال مورد انتظار برای ایجنت

در هر فاز:

1. فایل‌های موردنیاز را لیست کن؛
2. کوچک‌ترین پیاده‌سازی قابل آزمون را بساز؛
3. unit tests و سپس integration tests مرتبط را اجرا کن؛
4. `go test ./...`, `go vet ./...` و formatter را اجرا کن (اگر پروژه Go است)؛
5. dependencyها و licenseها را گزارش کن؛
6. مستندات/نمونه config را به‌روز کن؛
7. گزارش اجرا با `PASS/FAIL/NOT_RUN` واقعی بنویس؛
8. پیش از فاز بعد، هر خطای بحرانی را رفع کن.

اگر ابزار PHP/Semgrep/Playwright روی سیستم نصب نیست، ابتدا قابلیت را optional طراحی کن. نصب dependencyهای سنگین یا Docker بدون رضایت صریح انجام نشود؛ اول روش سبک‌تر، fixture-based و local را بررسی کن.

## 23. منطق risk score (نسخه اولیه)

از عدد واحد پیچیده و غیرشفاف خودداری کن. ابتدا طبقه‌بندی تصمیم‌محور بساز:

- شدت advisory از منبع معتبر یا assessment rule.
- اطمینان به component identity/version.
- evidence از precondition و endpoint visibility.
- auth requirement.
- active exploitation signal معتبر (KEV/provider) اگر موجود است.
- mitigation/patch status.
- asset importance که کاربر می‌تواند دستی مشخص کند.

`site_risk` می‌تواند Low/Moderate/High/Critical باشد، اما الگوریتم، وزن‌ها و ورودی‌ها باید مستند و تست شوند. EPSS یا CVSS به‌تنهایی site risk را تعیین نکند. اگر identity/version confidence پایین باشد، نتیجه خودکار از `LIKELY` به `CONFIRMED` نرود.

## 24. موارد باز برای ADR (ایجنت باید ثبت کند)

- انتخاب دقیق SQLite driver با بررسی مجوز، pure-Go بودن یا نیاز به CGO، و هزینه build؛
- استفاده از Semgrep نصب‌شده محلی در برابر bundled binary؛
- شکل نهایی CLI؛
- نگه‌داری JSON خام provider در برابر فقط normalized + hash؛
- روش امن نصب/به‌روزرسانی snapshot قواعد؛
- زمان TTL و policy stale cache؛
- آیا اولین release قابلیت authenticated scan دارد یا آن را به فاز جدا محدود می‌کند؛
- قالب نهایی report schema و سازگاری backward-compatible.

## 25. منابع و نکات جاری که باید هنگام شروع بازبینی شوند

این لینک‌ها منابع اصلی هستند. اطلاعات پلن، کلید، endpoint، schema یا شرایط استفاده ممکن است عوض شود؛ ایجنت نباید URL یا دسترسی را حدس بزند.

| موضوع | مرجع |
|---|---|
| WPVulnerability API reference | https://docs.wpvulnerability.com/ |
| WPVulnerability FAQ | https://www.wpvulnerability.com/faq/ |
| WPScan API v3 | https://wpscan.com/docs/api/v3/ |
| Patchstack API solutions | https://docs.patchstack.com/api-solutions/ |
| Patchstack Threat Intelligence API | https://docs.patchstack.com/api-solutions/threat-intelligence-api/overview/ |
| WordPress.org plugin info API | https://developer.wordpress.org/reference/functions/plugins_api/ |
| WordPress security API | https://developer.wordpress.org/apis/security/ |
| Nonce guidance | https://developer.wordpress.org/apis/security/nonces/ |
| REST endpoints / permissions | https://developer.wordpress.org/rest-api/extending-the-rest-api/routes-and-endpoints/ |
| WP-CLI core checksums | https://developer.wordpress.org/cli/commands/core/verify-checksums/ |
| WP-CLI plugin checksums | https://developer.wordpress.org/cli/commands/plugin/verify-checksums/ |
| NVD API | https://nvd.nist.gov/developers/vulnerabilities |
| GitHub Global Advisories API | https://docs.github.com/en/rest/security-advisories/global-advisories |
| CVE Schema | https://github.com/CVEProject/cve-schema |
| Semgrep rule repository | https://github.com/semgrep/semgrep-rules |
| PHP-Parser | https://github.com/nikic/PHP-Parser |
| OWASP WSTG stable | https://wstg.owasp.org/ |
| OWASP ASVS | https://asvs.owasp.org/ |
| CISA KEV catalog | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |
| FIRST EPSS API | https://www.first.org/epss/api |

## 26. مراجع رسمی که بر تصمیم‌های این سند اثر گذاشته‌اند

- WordPress توصیه می‌کند ورودی‌ها قابل اعتماد فرض نشوند، validation/sanitization در جای درست انجام شود و خروجی متناسب با context escape شود: https://developer.wordpress.org/apis/security/
- WordPress تصریح می‌کند nonce جای authentication/authorization/access control را نمی‌گیرد: https://developer.wordpress.org/apis/security/nonces/
- REST API custom routes باید logic مجوز مناسب داشته باشند؛ وجود `permission_callback` به‌خودی‌خود ایمنی callback را تضمین نمی‌کند: https://developer.wordpress.org/rest-api/extending-the-rest-api/adding-custom-endpoints/
- WPScan API نیازمند token در header است و endpointهای core/plugin/theme را تفکیک می‌کند: https://wpscan.com/docs/api/v3/
- Patchstack Threat Intelligence API نیاز به فعال‌سازی و `PSKey` دارد و lookup/batch/latest را مستند می‌کند: https://docs.patchstack.com/api-solutions/threat-intelligence-api/overview/
- WPVulnerability endpointهای عمومی برای lookup عادی دارد و برای bulk update کلید می‌خواهد: https://www.wpvulnerability.com/faq/
- WP-CLI checksum verification راهکار محلی برای مقایسه core/plugin با checksum مرجع است: https://developer.wordpress.org/cli/commands/core/verify-checksums/ و https://developer.wordpress.org/cli/commands/plugin/verify-checksums/
- OWASP WSTG و ASVS برای پوشش تست و الزامات امنیتی استفاده می‌شوند، نه به‌عنوان exploit payload catalog: https://wstg.owasp.org/ و https://asvs.owasp.org/

---

## پیوست A — Checklist پیش از انتشار نسخه اول

- [ ] Scope Guard در تمام مسیرهای network فعال است.
- [ ] Remote passive mode فقط GET/HEAD می‌فرستد.
- [ ] redirect و DNS rebinding بررسی می‌شود.
- [ ] پاسخ‌های بزرگ محدود می‌شوند.
- [ ] API keys خارج از سورس هستند.
- [ ] WPVulnerability adapter با cache و error fixtures تست شده است.
- [ ] WPScan/Patchstack در حالت پیش‌فرض خاموش‌اند.
- [ ] Version comparison با test corpus انجام شده است.
- [ ] هر rule positive/negative/ambiguous test دارد.
- [ ] Findings از EvidenceValidationEngine می‌گذرند.
- [ ] HTML report همه محتوای target را escape می‌کند.
- [ ] PII/secrets در لاگ و شواهد redacted می‌شوند.
- [ ] `NOT_TESTED` و `INCONCLUSIVE` درست استفاده می‌شوند.
- [ ] هیچ auto-fix یا exploit مخرب در release نیست.
- [ ] docs با رفتار پیاده‌سازی مطابقت دارد.
- [ ] وابستگی‌ها و مجوزهایشان ثبت شده‌اند.
- [ ] تست‌ها واقعاً اجرا شده‌اند و PASS/FAIL مستند است.

## پیوست B — یادداشت درباره ادعاهای محصول

در README و صفحه محصول از عبارت‌هایی مانند «تمام آسیب‌پذیری‌ها را پیدا می‌کند»، «100% accurate»، «بدون false positive» یا «جایگزین تست نفوذ دستی» استفاده نکن. بیان درست‌تر:

> RPscan با ترکیب fingerprinting، اطلاعات آسیب‌پذیری، بررسی‌های غیرمخرب، تحلیل استاتیک و اعتبارسنجی مبتنی بر شواهد، سطح پوشش و کیفیت گزارش امنیت وردپرس را افزایش می‌دهد. نتایج به دسترسی، کیفیت داده منابع، سطح مشاهده‌پذیری و پوشش تست وابسته‌اند؛ نبود یافته به معنی اثبات امنیت کامل نیست.
