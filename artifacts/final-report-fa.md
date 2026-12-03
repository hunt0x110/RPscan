# گزارش نهایی RPscan 0.1.0

**تاریخ:** 2026-12-03 UTC  
**وضعیت نهایی:** `READY_WITH_LIMITATIONS`  
**مخزن:** <https://github.com/hunt0x110/RPscan>  
**Commit انتشار (کد/مستندات/تصاویر):** `bc289820158fb06f3eab1dfb220f6713f88247b82cf826ce5887020b14891180`  
**Tag:** `v0.1.0`  
**Release:** <https://github.com/hunt0x110/RPscan/releases/tag/v0.1.0>

## ۱. خلاصه

RPscan به‌عنوان یک اسکنر امنیت و ارزیابی آسیب‌پذیری وردپرس با Go، رابط ترمینال **CYBER OPERATIONS TERMINAL**، مستندات سه‌زبانه، ۵۷ تصویر واقعی و باینری قابل دانلود منتشر شد.

Release واقعی ساخته شده، assetها از GitHub دانلود و checksum آن‌ها بررسی شده‌اند. یک محدودیت خارجی باقی مانده است: فایل‌های CI/Release workflow به دلیل نبود مجوز `Workflows` روی توکن GitHub در Remote منتشر نشدند؛ بنابراین GitHub Actions در این انتشار اجرا نشده است. بقیهٔ محصول و Release کامل هستند.

## ۲. تحویل‌های واقعی

- Repository: <https://github.com/hunt0x110/RPscan>
- Release: <https://github.com/hunt0x110/RPscan/releases/tag/v0.1.0>
- Binary: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64>
- Binary checksum: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64.sha256>
- Archive: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64.tar.gz>
- Archive checksum: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64.tar.gz.sha256>

Checksumها:

```text
binary  ff2be9d4ef36edcb1c96d8063b7f3d0e5d35eea3b675b7df6805fa77965805e1
archive ef9578b3de3253c370511aaa5f1b14dbb61580173dca6071311552a5aab696a3
```

باینری از Release دانلود شد، SHA-256 آن با فایل checksum برابر بود و اجرای آن نسخهٔ 0.1.0 و commit `bc2898…` را نشان داد.

## ۳. طراحی و رابط

- بنر قاب‌دار و واکنش‌گرا با لوگوتایپ RPscan و شعار محصول.
- وضعیت واقعی mode، OS/arch، report schema، Scope و منابع داده.
- منوی گروه‌بندی‌شده با عملیات واقعی و تگ‌های REMOTE/OFFLINE/LOCAL/INTEL/HISTORY/SYSTEM.
- نمایش انتخاب پیش از اجرا، ورودی نامعتبر قابل‌تلاش‌مجدد و خروج تمیز.
- Summary Card با duration، requests، components، findings، evidence linkage، coverage و limitations.
- رنگ‌های معنادار و متن مستقل از رنگ؛ بنر فشرده در عرض کم.
- عدم چاپ بنر/متن اضافی در `--json` و حفظ خروجی ماشین‌خوان.

## ۴. تست و کیفیت

زمان اجرا: `2026-12-03T01:07Z`  
محیط: Ubuntu Linux، Go `1.26.8`، Semgrep `1.184.0`.

| بررسی | نتیجه |
|---|---|
| `gofmt -l .` | PASS |
| `go test -count=1 ./...` | PASS، ۱۲۰ test event در ۲۵ package |
| `go test -count=1 -race ./...` | PASS |
| `go vet ./...` | PASS |
| `go build` | PASS |
| Semgrep fixtures | PASS، چهار fixture در سطح `1/1` |
| Remote fixture E2E | PASS |
| SQLite transaction/foreign key/cache | PASS |
| Redaction و secret scan | PASS |
| لینک‌های نسبی | PASS، ۱۲۴ لینک، ۰ شکسته |
| تصاویر | PASS، ۵۷ PNG، ۱۹ در هر زبان |

## ۵. انتشار

- source commit: `88937975db931ed4a7d3f94a95393ec703357e9d008efa8e3eb2398e16b008ce`
- docs commit: `7888a06e6573f53625b4d98163b8bd57a6491ddcd80e6daf7103aa1370fb1add`
- commit مستندات نهایی: `67e510108c9c7979ad9cec6a575ef812f083f0994d4ace52949406548b4d8e78`
- images/commit نهایی قبل از Tag: `bc289820158fb06f3eab1dfb220f6713f88247b82cf826ce5887020b14891180`
- Tag `v0.1.0` به commit `bc2898…` اشاره می‌کند.
- درخت Remote: ۱۸۷ فایل، شامل ۵۷ تصویر.
- README، کد، gالری‌ها و تصویر منو با نسخهٔ محلی مقایسه و برابر بودند.

## ۶. مستندات و تصاویر

- English: `README.md`، `docs/en/README.md`
- فارسی: `README-FA.md`، `docs/fa/README.md`
- Русский: `docs/ru/README.md`
- گالری‌ها: `docs/{en,fa,ru}/screenshots.md`
- تصاویر واقعی: `docs/images/{en,fa,ru}/`

## ۷. محدودیت‌های باقی‌مانده

- **CI/GitHub Actions:** فایل‌های workflow محلی آماده‌اند، اما GitHub برای commit آن‌ها مجوز `Workflows` جداگانه می‌خواهد و توکن فعلی این مجوز را اعمال نکرد؛ بنابراین workflowها در Remote نیستند و Actions در این انتشار `NOT_RUN` است. Release به‌صورت مستقیم با API ساخته شد.
- **Live provider:** اتصال زنده به WPVulnerability در این محیط `NOT_RUN` است؛ adapter با fixtureهای محلی تست شده است.
- **Real target:** اسکن یک سایت واقعی WordPress انجام نشده است؛ E2E روی loopback fixture lab اجرا شده است.
- نسخه/static match اثبات exploitability نیست.
- توکن‌های قدیمی که در چت قرار گرفتند باید revoke/rotate شوند.
- هیچ API key پولی در مسیر پایه لازم نیست.

## ۸. نتیجه

**`READY_WITH_LIMITATIONS`** — محصول منتشرشده، باینری قابل دانلود و checksum تأییدشده دارد؛ محدودیت CI workflow و تست‌های زنده مستند شده‌اند.
