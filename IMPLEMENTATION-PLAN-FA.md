# برنامه اجرایی مرحله‌ای — RPscan MVP

## اصل اجرا
هر مرحله باید یک خروجی قابل اجرا و معیار پذیرش داشته باشد. مرحله بعد فقط پس از گزارش PASS/FAIL واقعی آغاز شود. اگر یکی از معیارهای امنیتی یا تستی FAIL است، ابتدا همان مشکل رفع شود؛ افزودن قابلیت جانبی مجاز نیست.

## فاز 0 — بازبینی و تثبیت تصمیم‌ها

**خروجی‌ها:**
- `docs/implementation-plan.md` نسخه پروژه با taskهای قابل تیک.
- ثبت ADRهای تصمیم‌گرفته‌شده: Go modular monolith/stdlib CLI، SQLite با `modernc.org/sqlite`، JSON Schema Draft 2020-12، Semgrep optional، و provider priority.
- ثبت نسخه Go و Semgrep مورد آزمون و روش نصب/غیرفعال بودن آن.
- دریافت و ذخیره OpenAPI رسمی WPVulnerability در `docs/vendor/`، همراه URL اصلی، تاریخ دریافت، SHA-256 و توضیح مجوز استفاده.
- `AGENTS.md` با policyها.

**پذیرش:** هیچ وابستگی پولی اجباری یا Docker اجباری اضافه نشده؛ مسیرهای API از schema واقعی گرفته شده‌اند، نه حدس.

## فاز 1 — پایه CLI، config، scope و گزارش

**فایل‌ها:** `cmd/`, `internal/cli`, `config`, `contracts`, `scope`, `redact`, `report`, schemas.

**کارها:**
- CLI و exit codes.
- parser scope و validate کردن expiration/target/allowlist.
- مدل‌های contracts.
- report JSON writer و schema validator.
- secret redaction.

**پذیرش:** `go test ./...`, `go vet ./...`; scope invalid پیش از شبکه fail می‌شود؛ JSON با schema validate می‌شود.

## فاز 2 — Scoped HTTP client

**کارها:**
- فقط GET/HEAD برای target.
- URL normalization و safe resolver/dialer.
- reject private/loopback targets مگر lab policy معتبر.
- redirect validation در هر hop.
- byte/request/time/concurrency budgets.
- TLS verification روشن و context cancellation.
- mockable transport برای tests.

**پذیرش:** تمام `SCOPE-*` و `NET-*` تست‌های `TEST-MATRIX-FA.md` پاس شوند. هیچ scan engine اجازه دسترسی مستقیم به `http.Client` خام ندارد.

## فاز 3 — Passive fingerprint و component inventory

**کارها:**
- دریافت root page و headers.
- استخراج generator/meta و نشانه‌های عمومی WordPress.
- استخراج slug از pathهای asset مشاهده‌شده.
- ثبت version confidence/evidence type.
- پرهیز از directory brute force و fetch کردن host خارج از scope.
- limited same-origin paths فقط در صورت توجیه و داخل request budget.

**پذیرش:** fixtureهای HTML سالم، غیروردپرسی، slug غلط و version query باعث نتیجه صحیح و confidence مناسب شوند.

## فاز 4 — WPVulnerability و metadata provider

**کارها:**
- adapter بر پایه OpenAPI رسمی جاری.
- normalization و provenance.
- SQLite cache و stale-if-error.
- WordPress.org Plugin Info API فقط برای metadata.
- تطبیق version range با confidence مؤلفه.
- provider health/status و خطای schema.

**پذیرش:** fixture tests برای موفقیت، 503، 403، schema drift، stale cache و fixed version؛ بدون اینترنت واقعی.

## فاز 5 — Local Static Analysis

**کارها:**
- اجرای اختیاری Semgrep CLI بدون دانلود خودکار rules.
- چهار قاعده اولیه XSS-candidate، SQLi-candidate، command-exec-candidate، unsafe-unserialize-candidate.
- parser خروجی Semgrep و mapping به FindingCandidate.
- fixture مثبت و منفی برای هر قانون.
- اگر Semgrep نصب نیست، `not_available` ثبت شود.

**پذیرش:** `semgrep --test` پاس شود؛ تمام نتایج در سطح `potentially_vulnerable` بمانند، مگر اعتبارسنج مستقل و مستند وجود داشته باشد.

## فاز 6 — Evidence validator، matching و dedupe

**کارها:**
- deduplication fingerprint.
- تعیین statusهای `affected_version_match`, `potentially_vulnerable`, `inconclusive`, etc.
- تطبیق advisory فقط در صورت شواهد قابل قبول نسخه و identity.
- نگهداری محدودیت‌ها و conflict بین providers.

**پذیرش:** نسخه مبهم/low-confidence هرگز به تأیید behavior ارتقا پیدا نمی‌کند؛ advisory match با confirmed exploit behavior اشتباه نمی‌شود.

## فاز 7 — SQLite persistence و history

**کارها:**
- migration `001_init.sql`.
- ذخیره scan/component/evidence/finding/coverage/provider cache.
- تراکنش و foreign keys.
- گزارش خطا در صورت شکست persistence.

**پذیرش:** migration از DB خالی، constraint tests و cache restart test پاس شود.

## فاز 8 — End-to-end test lab و benchmark داخلی

**کارها:**
- `httptest` WordPress-like fixture.
- PHP fixtures برای قواعد Semgrep.
- benchmark report با TP/FP/FN/precision/recall به‌تفکیک rule.
- اجرای تست secret redaction.

**پذیرش:** `TEST-MATRIX-FA.md` بدون تست خاموش/حذف‌شده اجرا شود؛ نتیجه اجرا نشده صریحاً NOT_RUN.

## فاز 9 — README و انتشار آزمایشی

**خروجی‌ها:**
- README فارسی/انگلیسی با محدودیت‌ها، مثال اسکن هدف مجاز و نصب اختیاری Semgrep.
- SECURITY.md و نحوه گزارش آسیب‌پذیری خود ابزار.
- LICENSE بررسی‌شده توسط نگه‌دارنده؛ از انتخاب خودکار مجوز تجاری/متن‌باز پرهیز شود.
- changelog، version و گزارش تست.

**پذیرش:** از روی README می‌توان build/run/test کرد؛ هیچ API key لازم برای مسیر پایه نیست؛ محدودیت‌ها صریح هستند.

## خارج از MVP / پس از اثبات معیارها

- WPScan/Patchstack adapter و بقیه enrichers.
- dynamic authenticated tests.
- browser-based XSS validation.
- malware heuristic/known-good integrity database.
- SBOM/supply-chain audit کامل.
- HTML report، SARIF، CI policy gating.
- multi-site dashboard/scheduling.

## قاعده گزارش‌دهی ایجنت
در پایان هر فاز فقط با اطلاعات واقعی گزارش بده: فایل‌های ساخته‌شده، فرمان‌هایی که اجرا شدند، خروجی PASS/FAIL/NOT_RUN/BLOCKED، ریسک‌های باز، و فاز بعد. برای ادامه کار نباید از کاربر دوباره اطلاعاتی را بپرسد که در سند موجود است.
