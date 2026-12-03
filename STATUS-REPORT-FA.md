# گزارش تحویل نهایی RPscan 0.1.0

> **به‌روزرسانی:** این فایل وضعیت نسخهٔ 0.1.0 است و به‌عنوان سابقه حفظ شده است.
> وضعیت فعلی: `artifacts/final-report-0.2.0-fa.md`.


**تاریخ:** 2026-12-03 UTC  
**وضعیت نهایی:** `READY_WITH_LIMITATIONS`

## تحویل‌های واقعی

- مخزن: <https://github.com/hunt0x110/RPscan>
- Release: <https://github.com/hunt0x110/RPscan/releases/tag/v0.1.0>
- Commit انتشار: `bc289820158fb06f3eab1dfb220f6713f88247b82cf826ce5887020b14891180`
- Tag: `v0.1.0` روی همان commit
- باینری: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64>
- checksum: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64.sha256>
- Archive: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64.tar.gz>

```text
binary  ff2be9d4ef36edcb1c96d8063b7f3d0e5d35eea3b675b7df6805fa77965805e1
archive ef9578b3de3253c370511aaa5f1b14dbb61580173dca6071311552a5aab696a3
```

باینری از Release دانلود شد، checksum آن تطبیق داشت و اجرای آن نسخهٔ 0.1.0 / schema 1.0.0 / commit `bc2898…` را نشان داد.

## محصول تحویل‌شده

- رابط **CYBER OPERATIONS TERMINAL** با بنر قاب‌دار واکنش‌گرا.
- منوی گروه‌بندی‌شده با عملیات واقعی و وضعیت‌های متنی مستقل از رنگ.
- Summary Card واقعی با duration، requests، components، findings، evidence، coverage و limitations.
- اسکن ریموت passive فقط GET/HEAD، Scope Guard و کنترل redirect/DNS/private IP.
- fingerprint/inventory وردپرس، WPVulnerability، WordPress.org metadata، Semgrep و SQLite.
- ۵۷ تصویر واقعی در سه زبان و مستندات کامل en/fa/ru.

## تست

- ۱۲۰ test event در ۲۵ package
- `go test -race`، `go vet`، `go build` و Semgrep 4/4: PASS
- ۵۷ تصویر و ۱۲۴ لینک نسبی: PASS
- Remote tree: ۱۸۳ فایل؛ ۵۷ تصویر؛ README/کد/منو با نسخهٔ محلی برابر.

## محدودیت‌ها

- فایل‌های CI/Release workflow محلی آماده‌اند، اما GitHub برای commit آن‌ها مجوز `Workflows` جداگانه می‌خواهد؛ workflowها در Remote نیستند و GitHub Actions `NOT_RUN` است. Release به‌صورت مستقیم با API ساخته شد.
- اتصال زنده به WPVulnerability و اسکن یک سایت واقعی WordPress انجام نشده‌اند (`NOT_RUN`)؛ تست‌ها روی fixture lab محلی هستند.
- version/static match اثبات exploitability نیست.
- توکن‌های افشاشده در چت باید revoke/rotate شوند.

## جمع‌بندی

**`READY_WITH_LIMITATIONS`** — محصول، مستندات، تصاویر و Release قابل دانلود تحویل داده شده‌اند؛ محدودیت Workflows و تست‌های زنده شفاف مستند شده‌اند.
