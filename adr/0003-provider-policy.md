# ADR-0003: سیاست منابع اطلاعاتی

- **وضعیت:** پذیرفته‌شده برای MVP
- **تصمیم:** WPVulnerability منبع اصلی advisory در MVP است؛ WordPress.org Plugin Information API فقط metadata ارائه می‌کند. WPScan و Patchstack پس از MVP و فقط با فعال‌سازی/اعتبارنامه کاربر قابل افزودن‌اند. NVD/CISA KEV/EPSS/GHSA برای enrichment بعدی هستند.
- **دلیل:** مسیر MVP بدون API پولی هم کاربردی بماند؛ منشأ و timestamp هر ادعا قابل ردیابی باشد.
- **قید:** WPVulnerability endpoint shape باید از OpenAPI فعلی استخراج شود. API plan limits نباید حدس زده شود؛ data license/attribution پیش از انتشار تجاری بررسی شود.
- **اعتبارسنجی:** fixture tests، schema-drift tests، stale cache tests، و report provenance checks.
