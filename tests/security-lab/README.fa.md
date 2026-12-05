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

## مسیر Docker (اینجا اجرا نشد)

`docker-compose.yml` همان آزمایشگاه را با `mariadb` + `wordpress` و
healthcheck و محدودیت منابع توصیف می‌کند؛ اما به‌دلیل خطای 403 رجیستری در این
محیط اجرا نشد.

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
