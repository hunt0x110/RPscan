# مشخصات اجرایی MVP — RPscan

**نسخه سند:** 2.0  
**وضعیت:** مشخصات الزام‌آور برای MVP؛ در تعارض با چشم‌انداز گسترده‌تر `ARCHITECTURE-FA.md`، این سند برای محدوده نسخه اول اولویت دارد.  
**تاریخ بازبینی منابع:** 2026-12-02  
**مخاطب:** ایجنت پیاده‌سازی OpenCode و بازبین فنی.

## 1. هدف MVP

نسخه MVP باید با شواهد قابل بازبینی ثابت کند که:

1. می‌تواند در محدوده مجاز، اطلاعات پایه یک سایت WordPress و بخشی از افزونه‌ها/قالب‌های قابل مشاهده را جمع‌آوری کند و درجه اطمینان را از نسخه واقعی جدا نگه دارد.
2. می‌تواند مؤلفه‌های شناسایی‌شده را با حداقل یک منبع رسمی اطلاعات آسیب‌پذیری تطبیق دهد و منشأ/تاریخ داده را ثبت کند.
3. می‌تواند چند خانواده مشخص ضعف کد را با قوانین محلی قابل تکرار شناسایی کند؛ خروجی تحلیل ایستا «نامزد یافته» است و به‌صورت خودکار اثبات آسیب‌پذیری تلقی نمی‌شود.
4. آزمون‌های مثبت، منفی و مرزی داشته باشد تا Precision/Recall و نرخ هشدار کاذب روی مجموعه آزمون برچسب‌گذاری‌شده محاسبه‌پذیر باشند.
5. در حالت پیش‌فرض فقط درخواست‌های `GET` و `HEAD` ارسال کند، محدوده را رعایت کند و محدودیت‌های منابع را اعمال کند.

MVP قرار نیست تمام آسیب‌پذیری‌های WordPress را پیدا کند، جایگزین WAF/EDR شود یا ادعای برتری بر ابزارهای موجود داشته باشد.

## 2. تعریف دقیق محدوده نسخه 0.1

### 2.1 قابلیت‌های داخل محدوده

- CLI با دستورهای `version`, `scan`, `audit-local`, `sources status` و `validate-report`.
- اسکن Remote Passive برای یک URL ریشه در scope تأییدشده.
- HTTP collector محدودشده: timeout، سقف بایت پاسخ، سقف تعداد درخواست، redirect محدود و کنترل مقصد.
- مشاهده شواهد WordPress از HTML، مسیرهای asset و endpointهای عمومی غیرحساس در same-origin.
- شناسایی slug افزونه/قالب از مسیرهایی مانند `/wp-content/plugins/{slug}/...` و `/wp-content/themes/{slug}/...` فقط وقتی مسیر واقعاً دیده شده باشد؛ بدون brute-force مسیر.
- ثبت روش کشف و confidence برای هر نام/نسخه مؤلفه.
- تطبیق advisories از WPVulnerability به‌عنوان منبع اصلی MVP؛ adapter باید از OpenAPI رسمی و fixtureهای ضبط‌شده/نمونه استفاده کند.
- دریافت metadata افزونه از WordPress.org Plugin Information API فقط برای metadata؛ این API «پایگاه آسیب‌پذیری» نیست.
- تحلیل محلی PHP با Semgrep CLI اختیاری و قوانین داخلی نسخه‌دار برای چهار خانواده اولیه: tainted input to output (نامزد XSS)، tainted input to SQL sink (نامزد SQLi)، tainted input to command execution (نامزد command injection)، tainted input to `unserialize()` (نامزد unsafe deserialization).
- گزارش JSON نسخه‌دار؛ گزارش HTML به MVP وابسته نیست و می‌تواند بعد از پایدار شدن JSON اضافه شود.
- SQLite برای تاریخچه اسکن، مؤلفه‌ها، evidence، findings، coverage و cache محلی advisories استفاده شود؛ JSON report مستقل و قابل حمل باقی بماند.
- خلاصه پوشش هر موتور: `executed`, `skipped`, `not_available`, `failed`, `inconclusive`.
- تست‌های واحد/یکپارچه برای scope، URL، redirect، redaction، budget، provider fixtures، schema و Semgrep rules.

### 2.2 صریحاً خارج از محدوده MVP

- بهره‌برداری خودکار از آسیب‌پذیری، payload تخریبی، brute force، credential stuffing، DoS یا بارگذاری فایل اجرایی.
- ارسال `POST`, `PUT`, `PATCH`, `DELETE` به هدف در حالت عادی.
- اسکن انبوه اینترنت، کشف انبوه زیردامنه، port scanning یا crawl خارج از hostهای مجاز.
- گزارش IDOR/ارتقای دسترسی به‌عنوان قطعی فقط بر پایه الگوی کد.
- تحلیل کامل inter-procedural taint برای کل PHP/JavaScript؛ قوانین MVP فقط الگوها/جریان‌هایی را گزارش می‌کنند که واقعاً پوشش داده شده‌اند.
- تشخیص قطعی بدافزار صرفاً براساس نام تابع یا checksum متفاوت.
- API پولی WPScan/Patchstack به‌عنوان وابستگی الزامی.
- داشبورد وب، مدیریت چندمستاجری، زمان‌بندی و تغییر خودکار تنظیمات.
- نصب خودکار افزونه کمکی روی سایت هدف.

## 3. معیار طراحی موفقیت

مقدارهای زیر هدف پذیرش MVP هستند، نه ادعای دقت فعلی:

- 100٪ یافته‌های گزارش‌شده باید حداقل یک `evidence_id` و `rule_id` یا `provider_record_id` داشته باشند.
- 100٪ درخواست‌های هدف باید از Scope Guard عبور کنند.
- 0 درخواست تغییردهنده در تست حالت passive.
- 0 redirect خارج از allowlist پذیرفته شود.
- 0 secret/cookie/token در report/log خروجی تست‌ها دیده شود.
- تمام قوانین Static Analysis دارای تست مثبت و منفی باشند.
- برای هر rule روی fixtureهای برچسب‌گذاری‌شده Precision/Recall گزارش شود؛ تا قبل از داشتن داده کافی، این اعداد به‌صورت «برآورد مجموعه آزمون» برچسب بخورند.
- هدف اولیه برای subset با confidence بالا: Precision >= 0.90 روی مجموعه آزمون مستقل. این هدف برای کل ابزار یا برای همه خانواده‌های ضعف تضمین محسوب نمی‌شود.
- اگر ابزار/منبع داده در دسترس نیست، نتیجه `NOT_AVAILABLE` یا `INCONCLUSIVE` است، نه PASS.

## 3.1 پشته فنی الزام‌آور MVP

- زبان: Go؛ از standard library برای `net/http`, `context`, TLS, JSON و اجرای subprocess استفاده شود.
- CLI: parser سبک بر پایه `flag` و dispatch دستی فرمان‌ها؛ Cobra فقط با ADR اگر ساختار واقعی آن را ضروری کند.
- Scope YAML: `gopkg.in/yaml.v3` با نسخه دقیق pin‌شده در `go.mod`.
- SQLite driver: `modernc.org/sqlite` به‌عنوان SQLite خالص Go و بدون نیاز به CGO؛ نسخه سازگار با Go هدف در زمان پیاده‌سازی بررسی و pin شود.
- JSON Schema: `github.com/santhosh-tekuri/jsonschema/v6` یا نسخه‌ای که در زمان implementation با Draft 2020-12 سازگار بودنش مستند شده باشد؛ برای تغییر library باید ADR ثبت شود.
- Static analysis: Semgrep CLI اختیاری؛ نسخه دقیق زمان تست ثبت شود. هیچ `--config auto` یا دریافت قواعد خارجی در زمان اجرای پیش‌فرض اسکن مجاز نیست.
- JSON report و SQLite persistence در MVP الزامی‌اند؛ HTML/SARIF و PostgreSQL بعداً.
- نسخه‌های وابستگی در `go.mod` pin شوند. ایجنت نباید `latest` شناور در build/runtime استفاده کند.
- قبل از افزودن dependency، مجوز، زنجیره تأمین، اندازه تقریبی build و دلیل آن در ADR بررسی شود.

## 4. معماری اجرا

```text
CLI + Config
  -> ScopePolicy / Authorization Guard
  -> Scan Orchestrator + Request Budget
  -> TargetHTTP Collector
       -> WP Fingerprint
       -> Component Inventory
       -> Passive Header/TLS Checks
  -> Advisory Provider(s)
       -> WPVulnerability (MVP)
       -> WordPress.org metadata (MVP optional)
       -> WPScan/Patchstack (post-MVP optional)
  -> Local Static Analysis Adapter (Semgrep optional)
  -> Candidate Store
  -> Evidence Redactor + Validator
  -> Risk/Confidence Mapper
  -> Versioned JSON Report + SQLite history/cache
```

### 4.1 قواعد معماری

- Engineها تنها `Observation` یا `FindingCandidate` تولید می‌کنند؛ گزارش نهایی را مستقیم نمی‌نویسند.
- Provider فقط advisory و metadata را تحویل می‌دهد؛ خودش درباره آسیب‌پذیر بودن هدف تصمیم نمی‌گیرد.
- Validator اجازه ندارد داده گمشده را به «سالم» تبدیل کند.
- گزارش ساز از مدل versioned استفاده می‌کند و business logic اسکن در آن قرار نمی‌گیرد.
- واحدهای HTTP برای target و برای provider جدا باشند تا redirect/scope هدف با درخواست provider قاطی نشود.
- در unit tests هیچ تماس واقعی با اینترنت انجام نشود؛ تمام providerها با fixture/mock تست شوند.

## 5. CLI قرارداد MVP

### `rpscan version`

چاپ نسخه ابزار، نسخه schema report و وضعیت build. این دستور نباید شبکه را لمس کند.

### `rpscan scan --url https://staging.example.test --scope scope.yaml --mode passive --out report.json`

- `--url`: URL هدف باید با یکی از targetهای scope تطبیق داشته باشد.
- `--scope`: فایل scope؛ اجباری در MVP.
- `--mode`: فقط `passive` برای MVP. هر mode دیگر باید با خطای واضح رد شود، نه اینکه بی‌صدا به passive تبدیل شود.
- `--out`: مسیر گزارش JSON.
- `--max-requests`: حداکثر تعداد درخواست به هدف؛ پیش‌فرض 24، حداکثر سخت 100.
- `--max-response-bytes`: پیش‌فرض 2 MiB، حداکثر 8 MiB.
- `--timeout`: timeout هر درخواست؛ پیش‌فرض 10s.
- `--concurrency`: پیش‌فرض 4، حداکثر 8.
- `--allow-private-targets`: به‌تنهایی کافی نیست؛ باید در scope هم `lab_mode: true` فعال و در target یک host آزمایشگاهی تعیین شده باشد.

### `rpscan audit-local --path ./wordpress --out local-report.json`

- فقط فایل‌های زیر root تعیین‌شده را بررسی کند.
- symlinkهایی که به بیرون root اشاره می‌کنند رد/گزارش شوند.
- در MVP فقط Semgrep اختیاری و بررسی فایل‌های/ساختار پایه اجرا می‌شود؛ checksum مرجع در صورت داشتن version/locale و دسترسی شبکه مجاز انجام شود.
- بدون گزینه صریح `--allow-provider-network` درخواست خروجی به providerها اجرا نشود.

### `rpscan sources status`

وضعیت adapterها، آخرین sync، cache freshness و خطاهای آخر را نشان دهد؛ هیچ secret را چاپ نکند.

### `rpscan validate-report --input report.json`

JSON را با schema نسخه گزارش اعتبارسنجی کند و خطا را با exit code غیرصفر اعلام کند.

## 6. قرارداد Scan Scope

نمونه:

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

اعتبارسنجی scope باید پیش از اولین درخواست کامل شود. `authorization_reference` شناسه داخلی/تیکت است و جای مجوز واقعی را نمی‌گیرد؛ مجوز باید توسط کاربر/سازمان تأمین شده باشد.

### 6.1 قواعد URL/شبکه

- تنها `http` و `https` مجاز است.
- URL دارای userinfo، scheme ناشناخته، hostname خالی، port نامعتبر یا path خارج از scope رد شود.
- در remote mode، loopback/private/link-local/multicast/unspecified/reserved IPها به‌صورت پیش‌فرض رد شوند.
- همه آدرس‌های DNS پیش از اتصال بررسی شوند و `DialContext` آدرس نهایی را دوباره validate کند تا DNS rebinding به دور زدن policy منجر نشود.
- برای HTTPS، certificate verification روشن بماند؛ هیچ فلگ عمومی `--insecure` وجود نداشته باشد.
- redirect هر بار دوباره scope/host/IP را بررسی کند؛ حداکثر redirect طبق scope.
- target HTTP client فقط `GET` و `HEAD` را اجازه دهد. درخواست‌های دیگر حتی اگر engine آن‌ها را بخواهد، در transport/policy رد شوند.
- Provider HTTP client دارای allowlist دامنه providerها و budget مستقل باشد؛ پاسخ provider نباید URL مقصد اسکن را عوض کند.
- `robots.txt` مجوز امنیتی نیست؛ scope/authorization تعیین‌کننده است.

## 7. مدل تشخیص مؤلفه‌ها

برای هر Component این موارد ذخیره شوند:

- `type`: `wordpress_core | plugin | theme | php_runtime | web_server | unknown`.
- `slug`: برای plugin/theme فقط اگر شواهد مسیر معتبر باشد؛ در غیر این صورت null.
- `name`: رشته نمایشی اختیاری.
- `version`: version string یا null.
- `version_confidence`: `high | medium | low | unknown`.
- `version_evidence_kind`: `local_metadata | readme_metadata | generator_meta | asset_query | response_header | inferred | unknown`.
- `installed_state`: `confirmed_installed | observed_public_asset | inferred | unknown`.
- `active_state`: فقط در local/authenticated inventory معتبر؛ در remote passive معمولاً `unknown`.
- `evidence_ids`: ارجاع به شواهد.
- `source_timestamp` و `limitations`.

قواعد لازم:

- `?ver=1.2.3` در یک asset به‌تنهایی نسخه واقعی افزونه را اثبات نمی‌کند؛ confidence حداکثر low/medium طبق قواعد تست.
- slug استخراج‌شده از asset اثبات نمی‌کند افزونه فعال است.
- «نسخه آسیب‌پذیر محتمل» را از «رفتار آسیب‌پذیر تأییدشده» جدا کن.
- version comparison باید با test cases برای نسخه‌های پیش‌انتشار، suffix و نسخه‌های غیرمعمول انجام شود؛ اگر semantics provider با SemVer فرق دارد، comparator را بر اساس منبع استفاده کن.

## 8. Provider: منابع و قواعد تطبیق

### 8.1 WPVulnerability — منبع اصلی MVP

- Docs: https://docs.wpvulnerability.com/
- Base server مستندشده: https://www.wpvulnerability.net
- API عمومی شامل داده‌های core/plugin/theme و envelope با `error`, `message`, `data`, `updated` است؛ endpointهای bulk update به API key نیاز دارند.
- **در زمان implementation، OpenAPI فعلی از لینک رسمی docs دریافت شود و مسیر/مدل‌ها از آن تولید/تأیید شوند. مسیر endpoint از روی حدس نوشته نشود.** فایل schema مورد استفاده، تاریخ دریافت و hash آن در `docs/vendor/` ثبت شود.
- cache TTL اولیه 24 ساعت؛ stale-if-error تا 7 روز؛ داده stale در report مشخص شود.
- خطاهای 403/503، schema drift و timeout را به‌عنوان provider error ثبت کن؛ نتیجه را «بدون آسیب‌پذیری» تلقی نکن.
- تمام رکوردهای نرمال‌شده باید `provider`, `provider_record_id`, `source_url`, `retrieved_at`, `provider_updated_at` و `raw_hash` داشته باشند.

### 8.2 WordPress.org Plugin Information API — metadata فقط

- API endpoint: `https://api.wordpress.org/plugins/info/1.2/`
- query برای اطلاعات افزونه: `action=plugin_information` و `request[slug]=<slug>`؛ query باید با URL encoder ساخته شود.
- مرجع: https://developer.wordpress.org/reference/functions/plugins_api/
- برای نسخه فعلی، تاریخ به‌روزرسانی و metadata مناسب است؛ آن را منبع advisory/اثبات آسیب‌پذیری حساب نکن.
- این endpoint درباره تمام افزونه‌های Premium یا سفارشی اطلاعات ندارد.

### 8.3 WPScan — اختیاری پس از MVP

- Docs/OpenAPI: https://wpscan.com/docs/api/v3/
- Auth header مستندشده: `Authorization: Token token=<API_TOKEN>`.
- Endpointهای مستندشده شامل `GET /wordpresses/{version}`, `GET /plugins/{slug}`, `GET /themes/{slug}`, `GET /status` و موارد version/batch هستند؛ plan ممکن است دسترسی بعضی مسیرها را محدود کند.
- Token از env `WPSCAN_API_TOKEN` خوانده شود. در log، exception، test snapshot یا report هرگز چاپ نشود.

### 8.4 Patchstack — اختیاری و بعد از تأیید دسترسی

- Docs: https://docs.patchstack.com/api-solutions/threat-intelligence-api/overview/
- مستندات کنونی API key را در header `PSKey` و دسترسی Threat Intelligence را به‌صورت custom pricing/activation توضیح می‌دهند.
- OpenAPI فعلی: https://docs.patchstack.com/schemas/threat-intel-extended.yaml
- `base_url` و pathها از OpenAPI فعلی خوانده شوند؛ URLهای قدیمی hard-code نشوند.
- نبود کلید/مجوز نباید MVP را fail کند؛ provider در `not_available` نشان داده شود.

### 8.5 منابع enrich مرحله بعد

- NVD CVE API: https://nvd.nist.gov/developers/vulnerabilities — برای enrich عمومی CVE؛ نه منبع اصلی slug وردپرس.
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog — عضویت در KEV شواهد exploitation در محیط عمومی است، نه اثبات آسیب‌پذیری سایت مشخص.
- EPSS: https://www.first.org/epss/ — امتیاز پیش‌بینی سطح CVE، نه احتمال آسیب‌پذیر بودن هدف مشخص.
- GitHub Global Advisories: https://docs.github.com/en/rest/security-advisories/global-advisories — برای GHSA/CVE؛ mapping به slug افزونه WordPress بدون شواهد معتبر انجام نشود.

## 9. قراردادهای Engine و Evidence

امضای دقیق Go در `INTERFACES-AND-DATA-FA.md` است. در سطح مفهومی:

- `Engine.Run(ctx, Input) -> []FindingCandidate, error`
- `Provider.Lookup(ctx, ComponentRef) -> ProviderResult, error`
- `EvidenceStore.Record(ctx, Evidence) -> EvidenceID, error`
- `Validator.Validate(ctx, Candidate) -> FindingDecision, error`
- `Reporter.Write(ctx, Report, io.Writer) -> error`

هر engine باید `Name`, `Version`, `SupportedModes`, `RequiredCapabilities` و `Run` داشته باشد. Engine فقط در scope مجاز داده مصرف کند. خطای یک engine نباید کل run را مخفیانه به PASS تبدیل کند؛ در coverage ثبت شود.

## 10. وضعیت‌ها: از ادعای بیش از حد جلوگیری کن

`Finding.status` یکی از این مقادیر است:

- `confirmed_behavior`: رفتار آسیب‌پذیر با معیار قابل بازتولید تأیید شده است.
- `affected_version_match`: نسخه با محدوده نسخه آسیب‌پذیر یک advisory معتبر منطبق است؛ این وضعیت به‌معنی اثبات exploitability نیست.
- `likely_vulnerable`: چند شاهد قوی، اما هنوز ناکافی برای تأیید رفتار.
- `potentially_vulnerable`: هشدار static-analysis یا نشانگر ناکافی.
- `inconclusive`: شواهد متناقض یا آزمون ناموفق/مسدودشده.
- `not_detected`: آزمون اجرا شد و معیار پیدا نشد؛ تضمین سلامت نیست.
- `not_tested`: آزمون اصلاً اجرا نشد.
- `not_applicable`: پیش‌شرط آزمون برقرار نیست.
- `blocked_by_control`: WAF/ACL/خطای دسترسی اجازه بررسی نداد.

`severity`, `confidence`, `exploitability`, `site_risk` چهار مفهوم مستقل‌اند. `site_risk` در MVP فقط قواعد ساده و مستند داشته باشد؛ امتیاز واحدی که قطعیت کاذب ایجاد کند نساز.

## 11. سیاست Evidence

هر Evidence شامل:

- شناسه ثابت درون report.
- `kind`: `http_observation | component_observation | provider_advisory | static_analysis | local_file_hash | configuration_check`.
- `source`: URL یا مسیر نسبی scrubbed؛ برای فایل از مسیر absolute حساس بدون نیاز استفاده نکن.
- `observed_at`.
- `method`.
- `excerpt` کوتاه و scrubbed، یا `excerpt_sha256` اگر نمایش excerpt خطرناک است.
- `redaction_applied`.
- `integrity_hash` در صورت مفید بودن.
- `limitations` و `collection_errors`.

Cookie, Authorization, password, API key, nonce, personal data, response bodies بزرگ و secrets باید قبل از persistence و report scrub شوند. ذخیره تمام bodyها پیش‌فرض off باشد.

## 12. مدل داده و persistence

- مدل report در `schemas/report.v1.schema.json`.
- مدل finding در `schemas/finding.v1.schema.json`.
- schema SQL در `sql/001_init.sql`.
- SQLite migrationها immutable و شماره‌دار باشند.
- `scan_id`, `finding_id`, `evidence_id`, `component_id` UUID یا شناسه تصادفی با collision risk ناچیز باشند.
- provider cache key شامل provider، component type/slug/version و schema version باشد.
- cache فقط داده منبع را نگه دارد؛ secret و هدف‌های اسکن را با cache provider مخلوط نکن.

## 13. Static analysis MVP

- Adapter از `semgrep` executable استفاده کند؛ نصب پنهانی نکند.
- اجرای قوانین داخلی از `rules/semgrep/rpscan.yml` باشد؛ auto-config یا دانلود rule از اینترنت در هر اجرا فعال نشود.
- برای هر rule مثبت/منفی fixture داشته باشد و با نسخه Semgrep ثبت‌شده تست شود.
- rule match فقط `potentially_vulnerable` می‌دهد، مگر validator مستقل و evidence قوی‌تر وجود داشته باشد.
- خروجی Semgrep parse شود و به findingهای استاندارد نگاشت گردد؛ stderr ممکن است مسیر حساس داشته باشد و باید scrub شود.
- اگر Semgrep نصب نیست: engine coverage=`not_available`، exit code کلی اسکن می‌تواند به‌صورت partial-success باشد، ولی این قابلیت نباید به‌عنوان اجراشده گزارش شود.

## 14. Budget و حدود پیش‌فرض

| تنظیم | پیش‌فرض | سقف hard | توضیح |
|---|---:|---:|---|
| Request count per target | 24 | 100 | فقط درخواست به هدف؛ جدا از provider calls |
| Concurrency | 4 | 8 | برای جلوگیری از فشار ناخواسته |
| Per-request timeout | 10s | 30s | context cancellation الزامی |
| Total scan timeout | 120s | 600s | به‌جز local analysis طبق budget جدا |
| Max response | 2 MiB | 8 MiB | streaming read با سقف؛ نه بعد از read کامل |
| Redirects | 3 | 5 | هر مقصد دوباره validate شود |
| HTML/DOM parse size | 2 MiB | 8 MiB | با response limit هماهنگ |
| Provider request concurrency | 2 | 4 | provider budget مستقل |
| Stored response excerpt | 4 KiB | 16 KiB | scrubbed excerpt؛ ذخیره کامل body پیش‌فرض off |

## 15. Exit codeهای CLI

- `0`: تمام موتورهای لازم برای mode اجرا شدند؛ خطای policy یا finding سطح بالا الزاماً exit code را تغییر ندهد مگر `--fail-on` تعریف شده باشد.
- `1`: خطای عمومی اجرا/گزارش.
- `2`: پیکربندی یا scope نامعتبر.
- `3`: policy violation (مثلاً redirect یا مقصد خارج از scope).
- `4`: report نامعتبر یا persistence ناموفق.
- `5`: partial run؛ یکی از موتورهای اختیاری اجرا نشد/منبع در دسترس نبود. اگر این کد برای CI نامناسب است، به‌صورت configurable مستند شود.
- فاز بعد: `--fail-on critical,high` برای pipeline؛ در MVP ساده/مستند باشد.

## 16. Definition of Done نسخه 0.1

- CLI در Linux x86_64 با build استاندارد Go اجرا شود.
- `go test ./...` و `go vet ./...` موفق؛ `go test -race ./...` در محیط پشتیبانی‌شده اجرا و نتیجه گزارش شود.
- `rpscan scan --help`, `audit-local --help`, `sources status --help` و `validate-report --help` وجود داشته باشد.
- همه HTTP integration tests با `httptest` انجام شوند و اینترنت واقعی مصرف نکنند.
- redirect خارجی، IP خصوصی، DNS resolution خطاپذیر، URL userinfo، response oversized و context cancellation تست شده باشد.
- حالت passive فقط GET/HEAD را می‌فرستد؛ این مورد با test transport اثبات شود.
- provider tests با fixture بدون token واقعی و بدون اینترنت انجام شوند.
- fixtureهای static positive/negative برای چهار rule موجود باشد؛ نتایج `semgrep --test` یا harness equivalent ثبت شود.
- گزارش JSON با schema validate شود؛ secret scan روی report/log انجام شود.
- `docs/implementation-plan.md` وضعیت هر criterion را `PASS/FAIL/NOT_RUN/BLOCKED` گزارش کند.
- هیچ قابلیت stub/mock به‌عنوان feature complete گزارش نشود.

## 17. ترتیب اجرای ایجنت

1. بازبینی این سند و ثبت assumptions/risks.
2. ساخت `docs/implementation-plan.md` و ADR برای storage/provider/semgrep.
3. ساخت contracts و JSON schemas.
4. ساخت Scope Guard و HTTP policy با تست‌های امنیتی.
5. ساخت report writer و JSON schema validation.
6. ساخت fingerprint/inventory passive با fixtureهای HTTP.
7. ساخت WPVulnerability adapter پس از بازبینی OpenAPI فعلی و ثبت آن در `docs/vendor/`.
8. ساخت provider cache و تطبیق نسخه با confidence.
9. ساخت Semgrep adapter و چهار rule اولیه به همراه fixture.
10. اجرای test suite و تولید گزارش واقعیت‌محور؛ تا مرحله قبل pass نشده به featureهای پیشرفته نرو.

## 18. مراجع رسمی برای مهندسی

- WPVulnerability API/OpenAPI: https://docs.wpvulnerability.com/
- WPScan API v3: https://wpscan.com/docs/api/v3/
- Patchstack Threat Intelligence API: https://docs.patchstack.com/api-solutions/threat-intelligence-api/overview/
- WordPress Plugin Info API: https://developer.wordpress.org/reference/functions/plugins_api/
- WordPress REST custom endpoints: https://developer.wordpress.org/rest-api/extending-the-rest-api/adding-custom-endpoints/
- WordPress Nonces: https://developer.wordpress.org/apis/security/nonces/
- WP-CLI core checksums: https://developer.wordpress.org/cli/commands/core/verify-checksums/
- WP-CLI plugin checksums: https://developer.wordpress.org/cli/commands/plugin/verify-checksums/
- Semgrep rule syntax: https://semgrep.dev/docs/writing-rules/rule-syntax
- Semgrep taint analysis: https://semgrep.dev/docs/writing-rules/data-flow/taint-mode/overview
- OWASP ASVS 5.0.0: https://asvs.owasp.org/

هر تغییر در API، schema یا محدودیت plan باید در زمان implementation با منبع رسمی تأیید شود. تاریخ و نسخه schema مورد استفاده ثبت شوند.
