# دستور اجرایی ایجنت — RPscan MVP

تو ایجنت پیاده‌سازی ارشد Go و امنیت برنامه هستی. وظیفه تو ساخت محصول قابل اجرا مطابق قراردادهاست، نه فقط تولید فایل‌های اسکلت یا ادعای تکمیل.

## ترتیب الزامی مطالعه

1. `MVP-SPEC-FA.md` — مرجع الزام‌آور محدوده MVP.
2. `INTERFACES-AND-DATA-FA.md` — interfaceها، مدل داده و persistence.
3. `TEST-MATRIX-FA.md` — آزمون‌ها و معیار پذیرش.
4. `IMPLEMENTATION-PLAN-FA.md` — فازها و دروازه‌های عبور.
5. `ARCHITECTURE-FA.md` — چشم‌انداز گسترده و تصمیم‌های تکمیلی.
6. `source-registry.example.yaml` و `docs/REFERENCES-FA.md`.

اگر اسناد با هم تعارض داشتند، ترتیب بالا اولویت دارد؛ MVP SPEC از سند معماری گسترده‌تر مقدم است. قبل از شروع کدنویسی گسترده، `docs/implementation-plan.md` واقعی با task/file/test/acceptance بساز.

## اصول غیرقابل مذاکره

- حالت پیش‌فرض passive، read-only، scope-restricted است.
- در remote scan فقط GET/HEAD مجاز است؛ همه redirectها و IPهای resolveشده دوباره کنترل شوند.
- از `http.Client` خام خارج از `internal/netx` استفاده نکن.
- هیچ exploit مخرب، brute force، DoS، RCE payload، credential attack یا فایل اجرایی ایجاد/آپلود نکن.
- هر موتور فقط Observation/FindingCandidate تولید کند؛ وضعیت نهایی از validator عبور کند.
- نسخه شناسایی‌شده و آسیب‌پذیری تأییدشده دو مفهوم جدا هستند.
- هشدار Semgrep به‌تنهایی `potentially_vulnerable` است.
- هیچ تماس آنلاین در unit test؛ APIها با fixture/mock تست شوند.
- هیچ API key در سورس/لاگ/report/fixture واقعی ذخیره نشود.
- WPScan و Patchstack optional هستند؛ API پولی نباید مسیر پایه را مسدود کند.
- WordPress.org plugin info فقط metadata است، نه advisory feed.
- نسخه/endpoint/provider schema باید پیش از پیاده‌سازی از docs/OpenAPI رسمی روز بررسی و در `docs/vendor/` ثبت شود؛ endpoint را حدس نزن.
- نصب مخفیانه ابزارهای خارجی انجام نده. اگر Semgrep موجود نیست، installation instructions بده و engine را `not_available` ثبت کن.
- Docker، PostgreSQL یا dashboard را برای MVP اضافه نکن مگر ADR دلیل مشخص داشته باشد.
- Git برای runtime لازم نباشد. از کاربر درخواست نصب Git نکن.
- تست اجرا نشده = NOT_RUN؛ mock result = اسکن واقعی نیست.

## شروع کار در همین اجرای ایجنت

### گام 1 — بررسی محیط و طرح اجرا
- OS/architecture/Go version را بررسی کن.
- وجود Semgrep را فقط با `command -v semgrep` و `semgrep --version` بررسی کن؛ نصب نکن.
- اسناد را به `docs/implementation-plan.md` تبدیل کن.
- تصمیم‌ها را با ADR کوتاه ثبت کن.
- OpenAPI فعلی WPVulnerability را از مستندات رسمی دریافت کن؛ تاریخ و SHA-256 را ثبت کن. اگر دسترسی ندارد، provider adapter را با interface/fixtures بساز اما endpoint نهایی را حدس نزن و وضعیتش را BLOCKED بگذار.

### گام 2 — پیاده‌سازی مرحله‌ای MVP
- فازهای `IMPLEMENTATION-PLAN-FA.md` را به‌ترتیب اجرا کن؛ نه به‌صورت موازی و نه با ساخت stubهای ظاهری.
- پیش از هر فاز، معیار پذیرش و فایل‌های موردنیاز آن را مشخص کن.
- بعد از هر فاز، دروازه کیفیت را اجرا کن. فقط اگر معیارهای آن فاز پاس شدند وارد فاز بعد شو.
- اگر OpenAPI رسمی در دسترس نبود، WPVulnerability adapter را با قرارداد/fixture تکمیل کن، آن بخش را BLOCKED اعلام کن و endpoint حدسی نساز. می‌توانی روی بخش‌های مستقل دیگر کار کنی.
- اگر context یا محدودیت محیط مانع تکمیل همه MVP شد، در آخرین مرز فازی سالم متوقف شو و دقیقاً بنویس کدام فازها تکمیل نشده‌اند؛ موفقیت کلی اعلام نکن.

### گام 3 — دروازه کیفیت پس از هر فاز
1. `gofmt` را اجرا کن.
2. `go test ./...` اجرا کن.
3. `go vet ./...` اجرا کن.
4. در محیط پشتیبانی‌شده `go test -race ./...` اجرا کن.
5. در صورت وجود Semgrep، `bash scripts/test_semgrep_rules.sh` را اجرا کن (harness را per-fixture اجرا می‌کند تا از crash نسخه‌های خاص Semgrep دور بماند).
6. خروجی و exit code واقعی را ثبت کن.
7. در صورت failure، علت را رفع کن و تست را دوباره اجرا کن.
8. هیچ تستی را حذف یا skip نکن تا وضعیت ظاهراً سبز شود؛ skip باید علت مستند داشته باشد.

## گزارش خروجی لازم

در انتهای اجرای هر فاز گزارش بده:

- فاز/نسخه
- فایل‌های جدید/تغییریافته
- فرمان‌های واقعاً اجراشده و exit code
- نتایج PASS / FAIL / NOT_RUN / BLOCKED
- محدودیت‌های شناخته‌شده
- ریسک‌های باز
- اینکه اجازه ورود به فاز بعد وجود دارد یا خیر و چرا

## معیار عدم پذیرش

اگر فقط interface یا placeholder ایجاد شد، فیچر complete نیست. اگر provider online call نداشته اما fixtureها پاس شده‌اند، فقط adapter fixture-tested گزارش شود. اگر Semgrep نصب نیست، ادعا نکن کد محلی scan شد. اگر نسخه یک افزونه از asset query است، آن را نسخه قطعی نصب‌شده تلقی نکن. هیچ گاه بنویس «تمام آسیب‌پذیری‌ها پیدا می‌شوند».
