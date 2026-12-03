# منابع رسمی و نکات پیاده‌سازی

تاریخ بازبینی: **2026-12-02**. مستندات API تغییر می‌کنند؛ ایجنت باید پیش از ساخت adapter دوباره منبع رسمی را بررسی کند.

| موضوع | مرجع رسمی | نکته اجرایی |
|---|---|---|
| WPVulnerability API | https://docs.wpvulnerability.com/ | مستندات OpenAPI 3.1؛ endpointهای عمومی core/plugin/theme بدون auth، bulk endpoints با API key؛ response envelope و `updated` را parse کن. |
| WPScan API v3 | https://wpscan.com/docs/api/v3/ | header: `Authorization: Token token=...`; plan-specific endpoint access باید بررسی شود. |
| Patchstack Threat Intelligence | https://docs.patchstack.com/api-solutions/threat-intelligence-api/overview/ | header `PSKey`; دسترسی با activation/custom pricing؛ base URL/pathها از OpenAPI رسمی استخراج شوند. |
| WordPress.org Plugin Info API | https://developer.wordpress.org/reference/functions/plugins_api/ | metadata افزونه است؛ advisory database محسوب نمی‌شود. |
| WordPress REST custom endpoint | https://developer.wordpress.org/rest-api/extending-the-rest-api/adding-custom-endpoints/ | `permission_callback` و capability checks موضوع تحلیل کد هستند؛ صرف وجود callback کافی نیست. |
| WordPress Nonces | https://developer.wordpress.org/apis/security/nonces/ | Nonce برای authentication/authorization/access control کافی نیست. |
| WordPress security APIs | https://developer.wordpress.org/apis/security/ | مبنای قوانین sanitization/escaping؛ context output باید رعایت شود. |
| WP-CLI core checksums | https://developer.wordpress.org/cli/commands/core/verify-checksums/ | checksum با نسخه و locale مرجع هماهنگ شود؛ اختلاف فایل برابر با malware نیست. |
| WP-CLI plugin checksums | https://developer.wordpress.org/cli/commands/plugin/verify-checksums/ | برای افزونه‌های پشتیبانی‌شده مخزن WordPress.org؛ افزونه‌های تجاری/خصوصی پوشش تضمین‌شده ندارند. |
| Semgrep rule syntax | https://semgrep.dev/docs/writing-rules/rule-syntax | قوانین باید با نسخه مشخص Semgrep تست شوند. |
| Semgrep taint mode | https://semgrep.dev/docs/writing-rules/data-flow/taint-mode/overview | Source/sink finding فقط نامزد است؛ context و sanitizerهای وردپرس false positive/negative ایجاد می‌کنند. |
| OWASP ASVS 5.0.0 | https://asvs.owasp.org/ | معیار طراحی و پوشش تست؛ جایگزین تست خاص WordPress نیست. |
| NVD CVE API | https://nvd.nist.gov/developers/vulnerabilities | enrichment سطح CVE؛ slug plugin را به‌تنهایی شناسایی نمی‌کند. |
| CISA KEV | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | نشان‌دهنده ورود CVE به کاتالوگ بهره‌برداری شناخته‌شده؛ نه اثبات آسیب‌پذیری سایت خاص. |
| EPSS | https://www.first.org/epss/api | امتیاز سطح CVE؛ با احتمال آسیب‌پذیری خود هدف برابر نیست. |

## قواعد استفاده از منابع

- داده هر provider باید `source_url`, `retrieved_at`, `provider_updated_at`, `raw_hash` و شناسه رکورد داشته باشد.
- برای داده‌ای که بازنشر/بسته‌بندی می‌شود، license و شروط attribution آن منبع جداگانه بررسی شوند.
- کلید API از environment variable یا secret manager خوانده شود؛ در config plain-text نمونه، توکن واقعی قرار نده.
- پاسخ schema نامعتبر یا سرویس unavailable یعنی provider failed/inconclusive، نه «آسیب‌پذیری وجود ندارد».
- پاسخ‌های provider نباید target URL را کنترل کنند یا به‌صورت ناخواسته به درخواست‌های هدف تبدیل شوند.
- API response raw به‌طور پیش‌فرض ذخیره نشود؛ normalized records و hash کافی‌اند.
