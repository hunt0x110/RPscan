# برنامه آزمون و معیارهای پذیرش — RPscan MVP

## 1. سیاست کلی آزمون

- آزمون‌ها باید محلی/قطعی باشند؛ واحدها نباید به provider واقعی یا سایت اینترنتی تماس بگیرند.
- هر rule تحلیل ایستا حداقل یک fixture مثبت و یک fixture منفی دارد.
- هر provider با fixture مورد انتظار، خطای HTTP، schema ناقص، پاسخ stale و timeout بررسی می‌شود.
- آسیب‌پذیری «وجود ندارد» از «با این روش کشف نشد» تفکیک می‌شود.
- نتایج اجرا باید در `docs/test-results.md` با تاریخ، نسخه ابزار و فرمان دقیق ثبت شوند.

## 2. جدول تست‌های اجباری

| ID | بخش | سناریو | انتظار | نوع |
|---|---|---|---|---|
| SCOPE-001 | Scope | URL با scheme=`file:` | رد پیش از شبکه | unit |
| SCOPE-002 | Scope | URL دارای userinfo | رد | unit |
| SCOPE-003 | Scope | host خارج از allowlist | رد | unit |
| SCOPE-004 | Scope | path خارج از prefix | رد | unit |
| SCOPE-005 | Scope | target resolve به 127.0.0.1 در remote mode | رد | unit |
| SCOPE-006 | Scope | private IP بدون lab-mode در scope | رد | unit |
| SCOPE-007 | Scope | private IP با lab-mode و CLI opt-in معتبر | مجاز فقط برای fixture lab | unit |
| NET-001 | HTTP | redirect same-host و مجاز | دنبال شود تا max | integration/httptest |
| NET-002 | HTTP | redirect به host خارج از scope | مسدود شود؛ درخواست دوم انجام نشود | integration/httptest |
| NET-003 | HTTP | زنجیره redirect حلقوی | با error قابل فهم متوقف شود | integration/httptest |
| NET-004 | HTTP | پاسخ بیش از سقف بایت | body stream در سقف قطع شود | integration/httptest |
| NET-005 | HTTP | timeout/cancel | goroutine/request خاتمه یابد | integration |
| NET-006 | HTTP | certificate نامعتبر | خطا؛ TLS verification خاموش نشود | integration fixture |
| NET-007 | HTTP | درخواست POST از engine | policy رد کند | unit |
| NET-008 | HTTP | header/cookie حساس | از log/report حذف شود | unit |
| FP-001 | Fingerprint | HTML دارای generator WordPress | observation با evidence ثبت شود | unit |
| FP-002 | Inventory | asset path شامل plugin slug | slug با وضعیت observed_public_asset ثبت شود | unit |
| FP-003 | Inventory | query `?ver=` روی asset | نسخه با اطمینان بالا ثبت نشود | unit |
| FP-004 | Inventory | theme assets مسیر درست | slug قالب ثبت شود | unit |
| FP-005 | Inventory | asset خارجی | fetch نشود مگر host در scope مجاز و setting صریح | integration |
| WPV-001 | Provider | fixture advisory موفق | normalized advisory درست | unit |
| WPV-002 | Provider | provider 503 | provider error/inconclusive، نه zero advisories | unit |
| WPV-003 | Provider | JSON schema changed/missing `data` | error + coverage failed | unit |
| WPV-004 | Provider | stale cache و network error | stale data و warning visible | unit |
| WPV-005 | Provider | cache fresh | بدون تماس HTTP دوم | unit |
| WPV-006 | Provider | core/plugin/theme slug | endpoint mapping از OpenAPI ثبت‌شده درست باشد | unit |
| WPMETA-001 | WP.org | slug query شامل special chars | URL encoded | unit |
| WPMETA-002 | WP.org | metadata version | فقط metadata؛ advisory تلقی نشود | unit |
| MATCH-001 | Matching | نسخه دقیق و advisory range منطبق | `affected_version_match`, نه confirmed_behavior | unit |
| MATCH-002 | Matching | version confidence=low | فقط potential/likely با limitation؛ نه قطعی | unit |
| MATCH-003 | Matching | نسخه اصلاح‌شده | advisory affected match نداشته باشد | unit |
| MATCH-004 | Matching | semantics range غیرقابل فهم | inconclusive | unit |
| SEM-001 | Semgrep XSS | user input مستقیم به echo | candidate ایجاد شود | rule test |
| SEM-002 | Semgrep XSS | خروجی ثابت بدون user input | candidate ایجاد نشود | rule test |
| SEM-003 | Semgrep SQLi | ورودی به `$wpdb->query` | candidate ایجاد شود | rule test |
| SEM-004 | Semgrep SQLi | query ثابت | candidate ایجاد نشود | rule test |
| SEM-005 | Semgrep command | ورودی به `system/exec/shell_exec` | candidate ایجاد شود | rule test |
| SEM-006 | Semgrep command | فرمان ثابت بدون ورودی | candidate ایجاد نشود | rule test |
| SEM-007 | Semgrep unserialize | ورودی به `unserialize` | candidate ایجاد شود | rule test |
| SEM-008 | Semgrep unserialize | داده ثابت/غیرقابل کنترل | candidate ایجاد نشود | rule test |
| LOCAL-001 | Local root | symlink بیرون از root | رد/ثبت limitation | unit |
| LOCAL-002 | Local root | مسیر دارای `../` | normalize و رد اگر بیرون root | unit |
| REPORT-001 | Report | JSON کامل | با schema پاس شود | integration |
| REPORT-002 | Report | enum ناشناخته/فیلد لازم غایب | validate-report غیرصفر | integration |
| REPORT-003 | Redaction | token/cookie/password در error | هیچ‌جا serialize نشود | unit |
| REPORT-004 | Coverage | Semgrep نصب نیست | `not_available`, نه executed | integration |
| REPORT-005 | Status | آزمون blocked by WAF | `blocked_by_control` یا inconclusive | unit |
| REPORT-006 | Status | هیچ شاخصی پیدا نشد | `not_detected`, نه “site secure” | unit |
| DB-001 | Store | migration جدید روی DB خالی | موفق | integration |
| DB-002 | Store | foreign key evidence/finding | constraint برقرار | integration |
| DB-003 | Store | خطای write | report persistence status را نشان دهد/exit code درست | integration |
| DB-004 | Store | cache persistence | reload normalized advisory | integration |

## 3. تست‌های property/fuzz برای URL و ورودی‌ها

حداقل fuzz targetها:

- `NormalizeURL`: scheme، port، IDN، IPv6، percent encoding، userinfo.
- `MatchScope`: trailing slash، encoded path separators، dot segments، query, fragment.
- `SanitizeEvidence`: headerهای متفاوت و رشته‌های شبیه token/password.
- `ParseProviderPayload`: JSON خالی، نوع فیلد اشتباه، payload بزرگ، nesting غیرعادی.
- `NormalizeComponentSlug`: slugهای مرزی و مسیرهای مشابه ولی غیرمعتبر.

هیچ ورودی fuzz نباید باعث درخواست شبکه شود. از corpus ثابت استفاده و regressionهای کشف‌شده را ذخیره کن.

## 4. محاسبه Precision/Recall

برای هر rule یا engine، fixtureها باید برچسب ground-truth داشته باشند.

- `TP`: نمونه آسیب‌پذیر که ابزار برای همان قاعده درست شناسایی کرده.
- `FP`: نمونه سالم/اصلاح‌شده که ابزار اشتباهاً همان قاعده را گزارش کرده.
- `FN`: نمونه آسیب‌پذیر برچسب‌خورده‌ای که ابزار کشف نکرده.
- `Precision = TP / (TP + FP)`؛ اگر denominator صفر است، `N/A`.
- `Recall = TP / (TP + FN)`؛ اگر denominator صفر است، `N/A`.
- نتایج را به تفکیک RuleID گزارش کن؛ یک رقم تجمیعی بدون breakdown کافی نیست.
- fixtureهای انتخاب‌شده توسط همان سازنده rule ممکن است bias داشته باشند؛ گزارش را «benchmark داخلی» بنام، نه ارزیابی مستقل بازار.

## 5. فرمان‌های پذیرش در CI/محلی

حداقل:

```bash
gofmt -w .
go test ./...
go vet ./...
go test -race ./...
```

اگر ابزار Semgrep در محیط وجود دارد:

```bash
semgrep --version
bash scripts/test_semgrep_rules.sh
```

Schema validation باید با test dependency ثبت‌شده انجام شود یا با validator داخلی قابل تکرار باشد. استفاده از سایت آنلاین برای validation ممنوع است.

## 6. قالب ثبت نتیجه واقعی

`docs/test-results.md` باید برای هر اجرا این ساختار را داشته باشد:

```text
Date/time (UTC):
Commit/version:
Environment:
Command:
Exit code:
PASS:
FAIL:
NOT_RUN:
BLOCKED:
Artifacts/log path:
Open risks:
```

ایجنت حق ندارد آزمون اجرا نشده را PASS بنویسد یا خروجی mock را «اسکن واقعی هدف» معرفی کند.
