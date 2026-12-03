# ADR-0002: SQLite محلی و report نسخه‌دار

- **وضعیت:** پذیرفته‌شده برای MVP
- **تصمیم:** `modernc.org/sqlite` به‌عنوان SQLite خالص Go برای تاریخچه اسکن و cache؛ JSON report با schema نسخه‌دار به‌عنوان خروجی قابل انتقال. `gopkg.in/yaml.v3` برای scope و یک validator سازگار با JSON Schema Draft 2020-12 برای `validate-report`.
- **گزینه‌های ردشده:** PostgreSQL در MVP؛ JSONL به‌عنوان جایگزین کامل DB؛ driver وابسته به CGO بدون نیاز محصول.
- **پیامد:** نصب سرویس DB لازم نیست، اما باید migration، foreign key، backup/restore test و نسخه schema مدیریت شوند.
- **ریسک:** حجم/زمان build `modernc.org/sqlite` و سازگاری کتابخانه‌ها با Go هدف در زمان implementation بررسی و نسخه دقیق pin شود.
- **اعتبارسنجی:** migration خالی، restart cache، transaction rollback، foreign key و schema report test.
