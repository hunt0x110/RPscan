# آزمایشگاه امنیتی RPscan

یک هدف وردپرس موقت و فقط روی loopback برای سنجش سه مسیر تشخیص RPscan روی کدی
که خودمان کنترل می‌کنیم. سایت واقعی نیست و دادهٔ واقعی ندارد.

## اجزا

| جزء | نسخه | روش |
|---|---|---|
| WordPress | 7.1.5 | `runtime/wordpress` |
| PHP | 8.5.4 CLI | `scripts/provision-php.sh` (بدون root) |
| پایگاه‌داده | SQLite با `sqlite-database-integration` 3.1.3 | بدون MySQL |
| Fixtureها | `plugins/rpscan-lab-{vuln,safe,nometa}` | کد آسیب‌پذیر + نسخهٔ سالم متناظر |

آزمایشگاه فقط روی `127.0.0.1:18090` گوش می‌دهد و هرگز روی اینترنت عمومی منتشر
نمی‌شود.

## مسیر آزمایش‌شده (بدون Docker)

چون Docker Hub کد 403 برمی‌گرداند، مسیر اجراشده از PHP بدون root و drop-in
SQLite استفاده می‌کند:

```bash
cd tests/security-lab
scripts/provision-php.sh        # دریافت PHP 8.5 و pdo_sqlite در .build/php
scripts/start-lab.sh            # شروع روی 127.0.0.1:18090
scripts/stop-lab.sh             # توقف
```

## مسیر Docker (اینجا واقعاً اجرا شد)

`docker-compose.yml` یک کانتینر واقعی و فقط-loopback می‌سازد، از **rootfs رسمی
Ubuntu 26.04** که به‌صورت محلی import شده (`rpscan/ubuntu-base:26.04`) و آرشیو
Ubuntu. هیچ Image از Docker Hub کشیده نمی‌شود (auth آن اینجا 403 می‌دهد).
PHP 8.5 و drop-in SQLite سایت WordPress 7.1.5 را روی `127.0.0.1:18090` سرویس
می‌دهند، همراه با healthcheck و محدودیت منابع.

```bash
# یک‌بار: import کردن rootfs رسمی (اگر موجود نیست)
curl -sSL -o /tmp/ubuntu-base-26.04.tar.gz \
  http://cdimage.ubuntu.com/ubuntu-base/releases/26.04/release/ubuntu-base-26.04-base-amd64.tar.gz
docker import /tmp/ubuntu-base-26.04.tar.gz rpscan/ubuntu-base:26.04

docker compose up -d --build    # ساخت rpscan/wordpress-lab:26.04 و اجرا
docker compose ps               # انتظار: Up (healthy)
docker compose down             # توقف؛ با -v حجم‌ها هم پاک می‌شوند
```

MariaDB/MySQL استفاده نشده: Imageهای آن‌ها قابل دریافت نیستند (رجیستری 403)،
پس WordPress از drop-in SQLite داخلی استفاده می‌کند. این یک جایگزینی مستند است،
نه تغییر پنهانی.

صفحه‌های نمونهٔ آسیب‌پذیر و سالم با WP-CLI ساخته می‌شوند (هر دو افزونهٔ آزمایشگاه
فعال‌اند؛ `[lab_greet]` ورودی را بازتاب می‌دهد و `[lab_safe_greet]` آن را پاک‌سازی
می‌کند).

## اجرای سه مسیر تشخیص

```bash
RPSCAN=/path/to/rpscan
SITE=http://127.0.0.1:18090

# A. اسکن مستقیم بدون افزونه
$RPSCAN scan --url "$SITE/" --scope scope.lab.yaml \
  --out results/direct-scan-live.json --offline --allow-private-targets --db none

# B. تحلیل ایستای محلی
$RPSCAN audit-local --path runtime/wordpress --out results/local-audit-live.json --db none

# C. Connector
$RPSCAN connector inventory --site "$SITE" --allow-loopback-http \
  --store runtime/connectors.json --out results/connector-inventory-live.json
```

## ایمنی

`scope.lab.yaml` فقط `127.0.0.1`، حداکثر ۴۰ درخواست، حالت passive و بدون متد
تغییردهنده را مجاز می‌کند. آن را برای هدفی که مجاز به تست آن نیستید گسترش ندهید.

## روند کاربر عادی برای Connector (آنچه واقعاً اجرا شد)

۱. `http://127.0.0.1:18090/wp-admin/` را باز کن و با حساب **فقط‌آزمایشگاهی**
   `labadmin` (رمز ساختگی `LabPass!2026`) وارد شو. این رمز یک‌بارمصرف است و
   هرگز روی سایت واقعی استفاده نشود.
۲. Settings → **RPscan Connector** وضعیت Pairing، Transport و Audit Log را نشان می‌دهد.
۳. توکن را یک‌بار بساز: `rpscan connector pair --site http://127.0.0.1:18090 --store store.json`.
۴. توکن را در صفحهٔ تنظیمات (فیلد رمز) وارد کن، گزینهٔ loopback را فعال کن و
   **Save token** بزن — فقط HMAC ذخیره می‌شود.
۵. اتصال را آزمایش کن: `rpscan connector inventory --site http://127.0.0.1:18090 --allow-loopback-http --store store.json`.
   لغو/تعویض توکن از همان صفحه ممکن است.

Connector فقط‌خواندنی است: Inventory (افزونه/پوسته/نسخه) و بررسی‌های پیکربندی.
تحلیل کد انجام نمی‌دهد؛ برای آن از `audit-local` استفاده کن.
