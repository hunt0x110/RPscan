# Architecture Decision Records

هر تغییر در تصمیم فنی مهم باید یک فایل `NNNN-short-title.md` داشته باشد و شامل Context، Decision، Alternatives، Consequences، Security Implications و Validation باشد.

ADRهای لازم برای شروع:
1. انتخاب SQLite driver و سیاست migration.
2. نحوه pin کردن OpenAPI و نسخه WPVulnerability.
3. اتصال optional به Semgrep CLI و رفتار در نبود آن.
4. مدل confidence/status و جداسازی affected-version از confirmed behavior.
