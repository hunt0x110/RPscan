# RPscan

[![CI](https://github.com/hunt0x110/RPscan/actions/workflows/ci.yml/badge.svg)](https://github.com/hunt0x110/RPscan/actions/workflows/ci.yml)

**سطح حمله را بشناس. یافته‌ها را اثبات کن.**

RPscan یک اسکنر امنیتی وردپرس با رویکرد شواهد‌محور است؛ برای تست نفوذ **مجاز**، باگ‌بانتی و ممیزی محیط آزمایشگاهی. اسکن منفعل محدود، ممیزی نصب محلی، تطبیق نسخه‌ها با advisoryها و گزارش JSON که هر یافته در آن به شواهد و وضعیت واقعی‌اش گره خورده است.

RPscan به اهداف حمله نمی‌کند و تطبیق نسخه را اثبات آسیب‌پذیری معرفی نمی‌کند.

![کنسول عملیات RPscan](docs/images/fa/menu.png)

---

## نسخه‌گذاری و دریافت انتشارها

نسخهٔ CLI نوشته‌شده با Go و نسخهٔ افزونهٔ اتصال وردپرس مستقل از یکدیگر شماره‌گذاری می‌شوند. برچسبی مانند `v0.3.2` نسخهٔ انتشار CLI را مشخص می‌کند؛ نسخهٔ نصب‌پذیر افزونه در header فایل اصلی و `readme.txt` تعیین می‌شود. فایل ZIP افزونه در یک انتشار قدیمی، snapshot تاریخی همان انتشار است و لزوماً با سورس فعلی مخزن یکسان نیست. برای ساخت افزونه از این checkout، دستور `bash scripts/build_wordpress_plugin.sh` و سپس `bash scripts/verify_plugin_package.sh` را اجرا کنید.

## چه کاری انجام می‌دهد

| قابلیت | روش | پیش‌فرض |
|---|---|---|
| اسکن منفعل از راه دور | درخواست‌های محدود `GET`/`HEAD` داخل فایل scope | روشن |
| ممیزی محلی وردپرس | خواندن metadata هسته/افزونه/قالب و checksum هسته | روشن |
| تحلیل ایستای PHP | قواعد اختیاری Semgrep برای جریان دادهٔ آلوده (فقط نامزد) | اگر Semgrep نصب باشد |
| تطبیق advisory | بازهٔ نسخه از WPVulnerability با cache محلی | روشن (`--offline` خاموش می‌کند) |
| شواهد و گزارش JSON | schema نسخه‌دار با evidence ID، اطمینان و محدودیت | روشن |
| تاریخچهٔ SQLite | تاریخچهٔ اسکن و بازخوانی گزارش | روشن |
| افزونهٔ اتصال وردپرس | افزونهٔ اختیاری فقط‌خواندنی برای inventory و بررسی تنظیمات | خاموش |
| تحلیل با هوش مصنوعی | توضیح اختیاری یافته‌های موجود | **خاموش** |
| وظایف خودکار محدود | تکرار یک spec از پیش تأییدشده همراه Audit Log | **خاموش** |

## چه چیزی گزارش می‌شود و چه چیزی نه

وضعیت هر یافته یکی از این‌هاست: `confirmed_behavior`، `affected_version_match`، `likely_vulnerable`، `potentially_vulnerable`، `inconclusive`، `not_detected`، `not_tested`، `not_applicable`، `blocked_by_control`.

- **تطبیق نسخه** یعنی نسخهٔ مشاهده‌شده داخل بازهٔ advisory است؛ این شاهد مواجهه است، نه اثبات قابل‌بهره‌برداری.
- **نامزد Semgrep** یعنی ممکن است ورودی کاربر به یک sink برسد؛ تأیید انسانی لازم است.
- `NOT_DETECTED` یعنی چیزی دیده نشد، نه اینکه هدف امن است. پوشش و محدودیت‌ها همراه هر اجرا چاپ می‌شوند.

نسخهٔ 0.3.2 رمزها را حدس نمی‌زند، payload مخرب نمی‌فرستد، هدف را تغییر نمی‌دهد و یکپارچگی فایل افزونه/قالب را با مخزن رسمی بررسی نمی‌کند (فقط checksum هسته).

## شروع سریع

```bash
# ۱. ساخت (Go 1.26+)
git clone https://github.com/hunt0x110/RPscan.git && cd RPscan
go build -trimpath -o rpscan ./cmd/rpscan

# ۲. فایل scope با ارجاع مجوز
cp scope.example.yaml scope.yaml && $EDITOR scope.yaml

# ۳. اسکن منفعل
./rpscan scan --url https://your-authorized-site.example \
  --scope scope.yaml --out report.json

# ۴. یا ممیزی نصب محلی
./rpscan audit-local --path /var/www/html --out local-report.json

# ۵. اعتبارسنجی گزارش
./rpscan validate-report --input report.json
```

برای هیچ‌کدام از این مراحل کلید API لازم نیست. اجرای `./rpscan` در ترمینال تعاملی همان عملیات را با منو ارائه می‌دهد.

## اختیاری: کمک هوش مصنوعی

هوش مصنوعی **به‌صورت پیش‌فرض خاموش** است و برای اسکن دستی هیچ نقشی ندارد.

```bash
# مدل محلی با Ollama (بدون ترافیک بیرونی و بدون کلید)
ollama pull qwen2.5:7b
./rpscan ai configure --mode assisted --provider ollama-local --model qwen2.5:7b
./rpscan ai status --check

# API سازگار با OpenAI (کلید در فایل می‌ماند، نه در config)
./rpscan ai configure --mode assisted --provider openai-compatible \
  --base-url https://api.example.com/v1 --model your-model \
  --api-key-file ~/.config/rpscan/api.key

# توضیح یک گزارش موجود در فایل جدید
./rpscan ai triage --input report.json --out report.ai.json
```

قواعدی که کد اعمال می‌کند:

- **فقط افزودنی.** متن AI در `ai_assistance` ذخیره می‌شود؛ وضعیت، شدت و اطمینان یافته همان مقدار اسکنر می‌ماند و مدل نمی‌تواند نامزد را به آسیب‌پذیری تأییدشده تبدیل کند.
- **Context محدود.** فقط metadata اسکن، فیلدهای یافته و قطعه‌شواهد redact‌شده و محدود به طول ارسال می‌شود. قطعه‌کد تحلیل ایستا بدون `--allow-source-code` از دستگاه خارج نمی‌شود.
- **هزینهٔ محدود.** تعداد درخواست، اندازهٔ ورودی، timeout و توکن خروجی در کد سقف دارند و مقدار خارج از محدوده در زمان بارگذاری رد می‌شود.
- **خطای شفاف.** Provider خاموش، در دسترس نبودن مدل یا خطای پیکربندی پیام روشن می‌دهد و مسیر دستی را تغییر نمی‌دهد.

## اختیاری: افزونهٔ اتصال وردپرس

پوشهٔ `wordpress-plugin/rezhunting-security-evidence-connector` یک افزونهٔ واقعی و مستقل است: یک داشبورد امنیت/سلامت/عملکرد فقط‌خواندنی داخل wp-admin با ۱۰۵ بررسی ثبت‌شده (هر بررسی با Evidence، راهکار و روش Verification)، و همان شواهد از طریق چهار مسیر احراز‌هویت‌شده برای CLI: `ping`، `inventory`، `checks` و `scan`.

```bash
./rpscan connector pair --site https://your-authorized-site.example
# توکن چاپ‌شده را در Settings → RezHunting Security Evidence Connector وارد کنید، سپس
./rpscan connector inventory --site https://your-authorized-site.example
./rpscan connector scan --site https://your-authorized-site.example --fail-on warn
```

- توکن یک‌بار در CLI چاپ می‌شود، محلی با مجوز `0600` ذخیره می‌شود و در وردپرس فقط به‌صورت HMAC کلیددار نگه داشته می‌شود.
- سایت‌های راه دور باید HTTPS داشته باشند. HTTP ساده فقط برای hostهای loopback و با opt-in صریح مجاز است.
- هر درخواست احراز هویت، Rate Limit و Audit دارد. مسیرها فقط `GET` هستند و افزونه هیچ مسیر ویرایش فایل، اجرای shell، eval یا upload ندارد.
- افزونه همان metadata‌ای را می‌دهد که وردپرس از خودش می‌داند. تحلیل کد همچنان محلی و با `rpscan audit-local` انجام می‌شود.

راهنمای نصب و لغو دسترسی: [`wordpress-plugin/README.md`](wordpress-plugin/README.md).

## اختیاری: وظایف خودکار محدود

```bash
cp jobs.example.yaml jobs.yaml && $EDITOR jobs.yaml
./rpscan jobs run --spec jobs.yaml
```

هر job فقط همان چیزی را تکرار می‌کند که spec آن اعلام کرده است: یک هدف، یک فایل scope، بازهٔ زمانی، سقف اجرا و سقف مدت. Scope پیش از هر اجرا در کد دوباره اعتبارسنجی می‌شود، بنابراین تغییر بعدی `scope.yaml` نمی‌تواند محدودهٔ job در حال اجرا را پنهانی گسترش دهد. همهٔ اقدام‌ها در Audit Log با فرمت JSONL ثبت می‌شوند (پیش‌فرض `~/.local/state/rpscan/audit.jsonl`). دو خطای پیاپی job را متوقف می‌کند.

## OWASP Top 10:2025

دستور `./rpscan owasp coverage [--json]` ماتریس مستند را چاپ می‌کند: چه چیزی پیاده‌سازی شده، چه چیزی جزئی است، چه چیزی بازبینی انسانی می‌خواهد و چه چیزی پوشش ندارد.

```
$ ./rpscan owasp coverage --category A03
A03 Software Supply Chain Failures
  implemented   Core, plugin and theme inventory
  implemented   Advisory matching (WPVulnerability)
  partial       WordPress.org metadata freshness
  not covered   SBOM generation · build provenance · Composer/npm dependencies
```

هیچ دسته‌ای «کاملاً پوشش‌داده‌شده» اعلام نمی‌شود و هیچ بررسی‌ای مدعی «تشخیص تمام OWASP Top 10» نیست.

## مستندات

- فارسی: [`docs/fa/README.md`](docs/fa/README.md)
- English: [`docs/en/README.md`](docs/en/README.md)
- Русский: [`docs/ru/README.md`](docs/ru/README.md)
- گالری تصاویر CLI: [`docs/fa/screenshots.md`](docs/fa/screenshots.md)
- تصاویر افزونهٔ وردپرس: [`docs/plugin-screenshots.md`](docs/plugin-screenshots.md)
- خلاصهٔ تست‌های قابل بازتولید: [`docs/testing.md`](docs/testing.md)
- معماری: [`ARCHITECTURE-FA.md`](ARCHITECTURE-FA.md) · تصمیم‌ها: [`adr/`](adr/)

## انتشار

- نسخهٔ فعلی: [`v0.3.2`](https://github.com/hunt0x110/RPscan/releases/tag/v0.3.2)
- نسخهٔ تاریخی اولیه: [`v0.1.0`](https://github.com/hunt0x110/RPscan/releases/tag/v0.1.0)
- فایل‌های دانلود: باینری Linux amd64، آرشیو tar.gz، ZIP افزونهٔ وردپرس و `SHA256SUMS`

```bash
sha256sum -c SHA256SUMS
```

در حال حاضر Workflow عمومی GitHub Actions در مخزن منتشر نشده است. تست‌ها را محلی اجرا کن و خلاصهٔ نسخه و محدودیت‌ها را در [`docs/testing.md`](docs/testing.md) ببین؛ لاگ‌های نشست و گزارش‌های تولیدشده عمداً در مخزن قرار نمی‌گیرند.

## محدودیت‌ها

- اسکن منفعل فقط چیزی را می‌بیند که یک بازدیدکنندهٔ بدون احراز هویت می‌بیند.
- پوشش provider کامل نیست و بررسی زندهٔ advisory در محیط آفلاین اجرا نشده است.
- قواعد Semgrep شش الگوی جریان دادهٔ آلوده (SQL، خروجی/XSS، دستور، unserialize، مسیر فایل، درخواست HTTP بیرونی/SSRF) به‌همراه یک قاعدهٔ Capability را پوشش می‌دهند، نه تمام فضای injection را.
- افزونهٔ Connector در آزمایشگاه‌های واقعی وردپرس اجرا شده است: WordPress 7.1.5 / PHP 8.5.4 روی SQLite (۱۰۵ بررسی، UI واقعی ادمین) و روی **MariaDB 11.8.6** شامل تبدیل به **Multisite** (۱۰۵ بررسی، ۰ خطا، `rpscan-core-multisite` برابر PASS). بررسی‌های Headerهای HTTP در افزونه وقتی اجرا می‌شوند که سرور بتواند به خودش پاسخ دهد (`PHP_CLI_SERVER_WORKERS>=2`). HTTPS/TLS هنوز `NOT_RUN` است (آزمایشگاه loopback روی HTTP) و دربارهٔ مقاومت DDoS هیچ ادعایی نمی‌شود.
- خروجی AI متن ماشینی است و هرگز به‌عنوان یافته در نظر گرفته نمی‌شود.
- یک provider زندهٔ سازگار با OpenAI (DeepSeek) با کلید محلی ۰۶۰۰ آزمایش شده است: `ai status --check` دسترس‌پذیری endpoint را تأیید می‌کند و `ai triage` روی گزارش واقعی ۴۴ یافته فقط توضیح اضافه می‌کند و هیچ فیلد متعلق به اسکنر را تغییر نمی‌دهد. هزینه و دسترس‌پذیری provider بر عهدهٔ اپراتور است.

## استفادهٔ مسئولانه

RPscan را فقط روی سیستم‌هایی اجرا کنید که مالک آن هستید یا مجوز صریح تست دارید. فایل scope شامل ارجاع مجوز و تاریخ انقضاست و بدون آن‌ها اسکن شروع نمی‌شود.

## ارتباط

- GitHub: [@hunt0x110](https://github.com/hunt0x110)
- LinkedIn: [rezhunting](https://www.linkedin.com/in/rezhunting)
- X: [@rezhunting](https://x.com/rezhunting)
- گزارش امنیتی: [`SECURITY.md`](SECURITY.md)

مجوز CLI: MIT؛ مجوز افزونهٔ وردپرس: GPL-2.0-or-later (فایل LICENSE داخل پوشهٔ افزونه).
