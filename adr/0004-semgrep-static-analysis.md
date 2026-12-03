# ADR-0004: Semgrep اختیاری برای تحلیل ایستای MVP

- **وضعیت:** پذیرفته‌شده برای MVP
- **تصمیم:** MVP از Semgrep CLI نصب‌شده کاربر و قوانین محلی repository استفاده می‌کند. ابزار آن را مخفیانه نصب نمی‌کند و در هر اجرا rules را از اینترنت دریافت نمی‌کند.
- **قواعد اولیه:** tainted input to output (نامزد XSS)، tainted input to SQL sink (نامزد SQLi)، tainted input to command execution، tainted input to `unserialize()`.
- **گزینه‌های ردشده:** ادعای taint analysis کامل برای تمام PHP؛ استفاده از `--config auto` در مسیر اجرای پیش‌فرض؛ ارتقای finding به confirmed صرفاً از روی rule hit.
- **پیامد:** قابلیت در محیط بدون Semgrep `not_available` نشان داده می‌شود. Rule version/hash و Semgrep version باید در coverage ثبت شود.
- **اعتبارسنجی:** test مثبت/منفی هر rule و benchmark داخلی precision/recall. قواعد فعلی تا زمان اجرای `semgrep --test` تأییدشده محسوب نمی‌شوند.
