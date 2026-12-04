# گزارش نهایی انتشار RPscan 0.2.0

**تاریخ:** ۲۰۲۶-۱۲-۰۴ (UTC)
**وضعیت:** `RELEASED_WITH_LIMITATIONS` — منتشر شد، با محدودیت‌های اعلام‌شده
**مخزن:** <https://github.com/hunt0x110/RPscan>
**Release:** <https://github.com/hunt0x110/RPscan/releases/tag/v0.2.0>
**کامیت Release (تگ `v0.2.0`):** `23a5a78c1860139693d51326aa5e640cb676a9b8af541401bb66ee512322f976`
**نسخهٔ پایدار قبلی:** `v0.1.0` — دست‌نخورده و همچنان قابل بررسی

## ۱. ممیزی 0.1.0 در برابر مخزن واقعی

جزئیات کامل: [`audit-0.1.0-remote.md`](audit-0.1.0-remote.md).

موارد تأییدشده در ۲۰۲۶-۱۲-۰۴:

| مورد | نتیجه |
|---|---|
| تگ `v0.1.0` | به کامیت `bc2898…` اشاره می‌کند |
| Release `v0.1.0` | موجود، منتشرشده، بدون draft، با ۴ asset |
| checksum فایل‌ها | فایل‌ها دوباره دانلود شد؛ باینری `ff2be9d4…` و آرشیو `ef9578b3…` با مقادیر منتشرشده برابرند |
| اجرای باینری دانلودشده | نسخهٔ 0.1.0 با کامیت `bc2898…` را گزارش می‌کند |
| تصاویر مستندات | ۱۹ PNG برای هر زبان روی Remote (مجموع ۵۷) |
| Description مخزن | موجود بود؛ یادداشت قبلی «بدون Description» قدیمی بود |
| Topics | فقط `wordpress` و `wordpress-security` — ناکافی |
| GitHub Actions | مسیر `.github/workflows` روی Remote مقدار 404 می‌دهد و تعداد workflow/run صفر است → `NOT_RUN`، همان‌طور که اعلام شده بود |

ایرادهای واقعی که در 0.2.0 اصلاح شد:

1. تاریخچهٔ SQLite نسخهٔ ابزار را به‌صورت ثابت `0.1.0` ذخیره می‌کرد؛ بعد از هر ارتقا اطلاعات تاریخچه نادرست می‌ماند. حالا از `buildinfo.Version` و `report.SchemaVersion` استفاده می‌شود.
2. Semgrep هنگام اسکن یک پوشه، هر دایرکتوری با نام `tests/` را بی‌صدا رد می‌کرد (به‌خاطر ignore پیش‌فرض خودش). حالا runner پوشه را به فهرست صریح فایل‌ها تبدیل می‌کند، در batch اجرا می‌کند و symlinkهای بیرون از ریشه را نادیده می‌گیرد. هر دو رفتار تست دارند.

## ۲. محتوای واقعی 0.2.0

### مسیر دستی (پیش‌فرض، بدون تغییر)

اسکن منفعل محدود به scope، ممیزی محلی وردپرس، نامزدهای اختیاری Semgrep، تطبیق WPVulnerability، گزارش JSON مبتنی بر شواهد و تاریخچهٔ SQLite. بدون کلید، بدون provider و بدون AI.

### ماژول‌های اختیاری جدید (همه پیش‌فرض خاموش)

| ماژول | محل | رفتار واقعی |
|---|---|---|
| Providerهای AI | `internal/ai` | API سازگار با OpenAI و Ollama محلی پشت یک رابط؛ سقف درخواست/بایت/زمان/توکن هنگام بارگذاری؛ الزام loopback برای `ollama-local`؛ HTTP ساده برای host غیر loopback رد می‌شود |
| تحلیل AI | `internal/ai`، `rpscan ai triage` | بلوک `ai_assistance` به گزارش اضافه می‌شود. فقط finding IDهای موجود پذیرفته می‌شوند. `status`، `severity` و `confidence` هرگز تغییر نمی‌کنند. قطعه‌کد فقط با opt-in ارسال می‌شود |
| کلاینت افزونه | `internal/connector`، `rpscan connector …` | ساخت توکن، انبار `0600`، درخواست Bearer، الزام HTTPS، نگاشت خطا، سقف پاسخ ۲MiB |
| افزونهٔ وردپرس | `wordpress-plugin/rpscan-connector` | سه مسیر `GET` احراز‌هویت‌شده، ذخیرهٔ HMAC توکن، محدودیت ۶۰ درخواست در دقیقه، Audit داخلی، Capability و Nonce در پنل مدیریت، بدون shell/eval/upload/نوشتن |
| وظایف محدود | `internal/jobs`، `rpscan jobs run` | spec اعلامی، اعتبارسنجی مجدد scope در هر اجرا، سقف اجرا و مدت، توقف پس از دو خطای پیاپی، Audit Log با JSONL |
| ماتریس OWASP | `internal/owasp`، `rpscan owasp coverage` | ۱۰ دسته، ۲۱ بررسی: ۹ پیاده‌شده، ۸ جزئی، ۳ نیازمند بازبینی انسانی، ۱ پیاده‌نشده؛ هر دسته شکاف‌هایش را فهرست می‌کند |

### رابط کاربری

کنسول با طراحی CYBER OPERATIONS TERMINAL حفظ شد و اکنون ۱۳ عملیات واقعی دارد (connector، AI triage، AI setup، jobs و OWASP اضافه شده‌اند). تصاویر: ۲۲ تصویر برای هر زبان، گرفته‌شده از باینری منتشرشده.

## ۳. تأیید واقعی (خروجی محلی)

| بررسی | نتیجه |
|---|---|
| `gofmt -l .` | خروجی خالی |
| `go vet ./...` | بدون خطا |
| `go test -count=1 ./...` | PASS — ۲۹ پکیج، ۱۳۲ تست سطح‌بالا، صفر خطا |
| `go test -count=1 -race ./...` | PASS |
| Build | `RPscan 0.2.0`، schema `1.0.0`، کامیت `23a5a78…` |
| قواعد Semgrep | ۴ از ۴ fixture موفق |
| اسکن الگوی secret | بدون مورد |
| اسکن مسیر محلی مطلق | بدون مورد |
| لینک‌های نسبی مستندات | ۱۲۶ بررسی، صفر لینک شکسته |
| تصاویر مستندات | ۶۶ PNG (۲۲ × ۳ زبان) |
| ZIP افزونه | `rpscan-connector-0.2.0.zip` با ۱۱ ورودی و ریشهٔ `rpscan-connector/` |
| باینری دانلودشده از Release | اسکن منفعل واقعی روی lab محلی و گزارش معتبر طبق schema |

جزئیات: [`../docs/test-results.md`](../docs/test-results.md).

## ۴. فایل‌های منتشرشده (تأیید پس از آپلود و پس از دانلود مجدد)

| فایل | حجم (بایت) | SHA-256 |
|---|---|---|
| `rpscan_0.2.0_linux_amd64` | 12,538,018 | `122baad509e58cedfc5769a0317dfe6c37fb4a8d007ff01155a7cbcae371de79` |
| `rpscan_0.2.0_linux_amd64.sha256` | 91 | `7460408f63e1853667b4beda5a9605876ab1b98742393c377bb27440cfc49e05` |
| `rpscan_0.2.0_linux_amd64.tar.gz` | 5,354,510 | `9f811e1183fac1aec142673284d1e4f0dabaa3ad9e741cb2daa0ab48bf8e3eca` |
| `rpscan_0.2.0_linux_amd64.tar.gz.sha256` | 98 | `7420fe5175edaff6d02ccbbca6ed3c7c1f2289bf4bcffe597520478a1533bbac` |
| `rpscan-connector-0.2.0.zip` | 12,660 | `6a403d85194a478f22a2963c6c6e5aa51d7a8ac8231cbf21bc955b1aab2c3c1b` |
| `rpscan-connector-0.2.0.zip.sha256` | 93 | `1fdc7b5bdd7f08a7fb2defe3d77861ab91192a98dbb8d70f7fff0319ad44c224` |
| `SHA256SUMS` | 282 | `72947f46fe82b3c4cf79f0cac18eb9c0250772fdb7a0251eb09a8cecc15f1234` |

پس از آپلود، همهٔ فایل‌ها دوباره از URL رسمی Release دانلود شدند و `sha256sum -c SHA256SUMS` برای باینری، آرشیو و ZIP افزونه `OK` داد. باینری دانلودشده نسخهٔ 0.2.0 و کامیت Release را گزارش می‌کند.

## ۵. تنظیمات صفحهٔ GitHub

- Description: توضیح شواهد‌محور قبلی باقی ماند (هنوز با محصول هم‌خوان است).
- Topics: فعلاً `wordpress` و `wordpress-security`. گسترش به ۱۸ topic دقیق آماده شد اما با **HTTP 403** رد شد؛ توکن انتشار مجوز نوشتن محتوا را دارد ولی دسترسی مدیریت مخزن ندارد. این یک شکاف واقعی و حل‌نشده است، نه ادعا.
- Homepage: `https://github.com/hunt0x110` (به همان دلیل تغییر نکرد).

## ۶. GitHub Actions

همچنان `NOT_RUN`. فایل‌های workflow محلی معتبرند اما اولین push رد شد:

```
refusing to allow a Personal Access Token to create or update workflow
`.github/workflows/ci.yml` without `workflow` scope
```

بنابراین فایل‌های workflow از کامیت انتشار حذف شدند (محلی نگه داشته و در `.git/info/exclude` ثبت شدند). تعداد workflow و run روی Remote صفر است و هیچ‌جا موفقیت CI ادعا نشده است.

## ۷. کارهایی که عمداً انجام نشده

| مورد | دلیل |
|---|---|
| نصب افزونه در وردپرس زنده | در این محیط PHP نصب نیست و Docker Hub پاسخ 403 داد، پس lab وردپرس راه‌اندازی نشد. فقط بررسی ایستا و قرارداد کلاینت Go تأیید شده است |
| فراخوانی provider زندهٔ AI | مدلی نصب نبود و credential میزبانی‌شده در دسترس نبود؛ هر دو شکل provider با fixture محلی آزموده شده‌اند |
| جست‌وجوی زندهٔ WPVulnerability | مثل 0.1.0 با fixture آفلاین |
| ادعای پوشش کامل OWASP | عمداً رد شد؛ ماتریس شکاف هر دسته را فهرست می‌کند |

## ۸. وضعیت نهایی

`RELEASED_WITH_LIMITATIONS` — نسخه منتشر شده، فایل‌های آن قابل تأیید است و ماژول‌های جدید تا همان حدی که گفته شد پیاده و تست شده‌اند. تست runtime وردپرس، فراخوانی زندهٔ AI و CI باز مانده‌اند و گسترش Topics با توکن فعلی ممکن نیست.

## ۹. بازبینی بستن شکاف‌ها (۲۰۲۶-۱۲-۰۵)

شواهد: [`gap-closure-0.2.0.md`](gap-closure-0.2.0.md). نسخه یا فایل جدیدی تولید نشد.

| شکاف | نتیجه | وابستگی باقی‌مانده |
|---|---|---|
| اتصال زندهٔ افزونهٔ وردپرس | `NOT_RUN` — نه PHP نصب است، نه وردپرس، و نه registry قابل دسترس (Docker Hub پاسخ 403) | runtime با PHP ≥ 7.4 و WordPress ≥ 5.8 |
| Provider زندهٔ AI | `NOT_RUN` — Ollama، مدل محلی و credential مجاز در دسترس نیست. اجرای end-to-end با باینری منتشرشده روی provider loopback نشان داد مسیر خاموش هیچ درخواستی نمی‌فرستد و وضعیت/شدت/اطمینان یافته‌ها تغییر نمی‌کند | مدل محلی یا credential مجاز API |
| WPVulnerability زنده | `NOT_RUN` — از طریق اسکنر `context deadline exceeded` و از طریق curl تایم‌اوت ۳۰ ثانیه؛ egress بسته است. دو تلاش و سپس توقف | مسیر شبکه به `www.wpvulnerability.net` |
| CI | هنوز وجود ندارد؛ `main` فقط یک کامیت مستنداتی جلوتر از `v0.2.0` است (۳ فایل، بدون تغییر کد). انتشار workflow نیاز به مجوز **Workflows: Read and write** دارد | مجوز `workflow`؛ `release.yml` هم باید ZIP افزونه و `SHA256SUMS` را اضافه کند |
| Description/Topics/Homepage | همچنان مربوط به 0.1.0 است؛ `PATCH /repos` و `PUT /topics` پاسخ 403 می‌دهند | مجوز **Administration: Read and write** روی توکن |

نکتهٔ جزئی و اصلاح‌نشده: `ai configure` یک endpoint مغایر سیاست را ذخیره می‌کند (HTTP سادهٔ راه دور یا `ollama-local` غیر loopback)، اما ساخت provider پیش از هر درخواست آن را رد می‌کند و `ai triage` با کد ۲ و بدون نوشتن خروجی متوقف می‌شود.
