#!/usr/bin/env python3
"""Generate POT/PO files for the connector and a .mo compiler input.

Translations are kept in one table so every string has the same msgid in all
locales. Only UI strings are translated; check IDs, CWE/CVSS, findings IDs and
JSON keys are never translated.
"""
import json, pathlib, textwrap

OUT = pathlib.Path("wordpress-plugin/rezhunting-security-evidence-connector/languages")
OUT.mkdir(parents=True, exist_ok=True)

T = {
 # menu / pages
 "RPscan Connector": ("کانکتور RPscan", "Коннектор RPscan"),
 "RPscan Security": ("امنیت RPscan", "Безопасность RPscan"),
 "Dashboard": ("داشبورد", "Панель"),
 "Findings": ("یافته‌ها", "Находки"),
 "History": ("تاریخچه", "История"),
 "Settings": ("تنظیمات", "Настройки"),
 "AI": ("هوش مصنوعی", "ИИ"),
 "Diagnostics": ("عیب‌یابی", "Диагностика"),
 "Help": ("راهنما", "Справка"),
 # actions
 "Start Scan": ("شروع اسکن", "Запустить сканирование"),
 "Quick Scan": ("اسکن سریع", "Быстрое сканирование"),
 "Full Scan": ("اسکن کامل", "Полное сканирование"),
 "Re-scan Failed Checks": ("اسکن مجدد بررسی‌های ناموفق", "Повторить неудачные проверки"),
 "Cancel Scan": ("لغو اسکن", "Отменить сканирование"),
 "Export Report": ("خروجی گزارش", "Экспорт отчёта"),
 "Export JSON": ("خروجی JSON", "Экспорт JSON"),
 "How this works": ("این چگونه کار می‌کند", "Как это работает"),
 "Dark mode": ("حالت تاریک", "Тёмная тема"),
 "Light mode": ("حالت روشن", "Светлая тема"),
 "Save": ("ذخیره", "Сохранить"),
 "Revoke pairing": ("لغو اتصال", "Отозвать подключение"),
 # dashboard cards
 "Security status": ("وضعیت امنیت", "Статус безопасности"),
 "WordPress health": ("سلامت وردپرس", "Здоровье WordPress"),
 "Performance & caching": ("عملکرد و کش", "Производительность и кеш"),
 "Last scan": ("آخرین اسکن", "Последнее сканирование"),
 "Findings by severity": ("یافته‌ها بر اساس شدت", "Находки по важности"),
 "Check outcomes": ("نتیجهٔ بررسی‌ها", "Результаты проверок"),
 "Inventory": ("فهرست مؤلفه‌ها", "Инвентарь"),
 "Findings needing attention": ("یافته‌های نیازمند بررسی", "Находки, требующие внимания"),
 "Open all findings": ("مشاهدهٔ همهٔ یافته‌ها", "Открыть все находки"),
 "Changes since the previous scan": ("تغییرات نسبت به اسکن قبلی", "Изменения с прошлого сканирования"),
 "New": ("جدید", "Новые"),
 "Resolved": ("رفع‌شده", "Исправлены"),
 "Still open": ("باز", "Всё ещё открыты"),
 "Limitations": ("محدودیت‌ها", "Ограничения"),
 "Read-only": ("فقط‌خواندنی", "Только чтение"),
 "checks": ("بررسی", "проверок"),
 "check(s)": ("بررسی", "проверка(и)"),
 # statuses
 "PASS": ("موفق", "ПРОЙДЕНО"),
 "WARN": ("هشدار", "ВНИМАНИЕ"),
 "FAIL": ("ناموفق", "ОШИБКА"),
 "NOT RUN": ("اجرا نشد", "НЕ ЗАПУЩЕНО"),
 "N/A": ("نامرتبط", "Н/П"),
 "ERROR": ("خطا", "ОШИБКА"),
 "Completed": ("تکمیل‌شده", "Завершено"),
 "Partial": ("ناقص", "Частично"),
 "Failed": ("ناموفق", "Не удалось"),
 "Running": ("در حال اجرا", "Выполняется"),
 # finding fields
 "Severity": ("شدت", "Важность"),
 "Confidence": ("اطمینان", "Уверенность"),
 "Status": ("وضعیت", "Статус"),
 "Evidence": ("شواهد", "Доказательства"),
 "Remediation": ("راهکار اصلاح", "Исправление"),
 "Verification": ("روش تأیید", "Проверка"),
 "Check": ("بررسی", "Проверка"),
 "Category": ("دسته", "Категория"),
 # settings / monitoring / language
 "Change monitoring": ("پایش تغییرات", "Мониторинг изменений"),
 "Needs scan": ("نیازمند اسکن", "Нужно сканирование"),
 "Scan Now": ("اکنون اسکن کن", "Сканировать сейчас"),
 "Language": ("زبان", "Язык"),
 "English": ("انگلیسی", "Английский"),
 "Persian": ("فارسی", "Персидский"),
 "Russian": ("روسی", "Русский"),
 "AI providers": ("سرویس‌دهنده‌های هوش مصنوعی", "Провайдеры ИИ"),
 "Custom provider": ("سرویس‌دهندهٔ سفارشی", "Свой провайдер"),
 "Provider": ("سرویس‌دهنده", "Провайдер"),
 "Model": ("مدل", "Модель"),
 "Base URL": ("آدرس پایه", "Базовый URL"),
 "API key": ("کلید API", "Ключ API"),
 "Timeout": ("مهلت", "Таймаут"),
 "Requests": ("درخواست‌ها", "Запросы"),
 "Test connection": ("آزمایش اتصال", "Проверить подключение"),
 "Save provider": ("ذخیرهٔ سرویس‌دهنده", "Сохранить провайдера"),
 "Delete provider": ("حذف سرویس‌دهنده", "Удалить провайдера"),
 "No API key stored": ("هیچ کلید API ذخیره نشده", "Ключ API не сохранён"),
 "Connection OK": ("اتصال برقرار است", "Подключение работает"),
 "Connection failed": ("اتصال ناموفق", "Ошибка подключения"),
 # help headings
 "Install and activate": ("نصب و فعال‌سازی", "Установка и активация"),
 "Pair the CLI (optional)": ("اتصال CLI (اختیاری)", "Подключение CLI (необязательно)"),
 "Reading a finding": ("خواندن یک یافته", "Как читать находку"),
 "Evidence and remediation": ("شواهد و راهکار اصلاح", "Доказательства и исправление"),
 "Export and compare": ("خروجی و مقایسه", "Экспорт и сравнение"),
 "AI and its limits": ("هوش مصنوعی و محدودیت‌هایش", "ИИ и его ограничения"),
 "Security and privacy": ("امنیت و حریم خصوصی", "Безопасность и приватность"),
 "Troubleshooting": ("عیب‌یابی", "Устранение неполадок"),
 "Revoke and clean up": ("لغو اتصال و پاک‌سازی", "Отзыв и очистка"),
}

def po(lang, idx):
    lines = ['msgid ""', 'msgstr ""',
             '"Project-Id-Version: RezHunting Security Evidence Connector\\n"',
             f'"Language: {lang}\\n"',
             '"MIME-Version: 1.0\\n"',
             '"Content-Type: text/plain; charset=UTF-8\\n"',
             '"Content-Transfer-Encoding: 8bit\\n"',
             '"X-Generator: rezhunting-security-evidence-connector-build-translations\\n"', '']
    for en, tr in T.items():
        dst = tr[idx]
        lines += [f'msgid "{en}"', f'msgstr "{dst}"', '']
    (OUT / f"rezhunting-security-evidence-connector-{lang}.po").write_text("\n".join(lines), encoding="utf-8")

pot = ['msgid ""', 'msgstr ""', '"Content-Type: text/plain; charset=UTF-8\\n"', '']
for en in T:
    pot += [f'#: plugin UI', f'msgid "{en}"', 'msgstr ""', '']
(OUT / "rezhunting-security-evidence-connector.pot").write_text("\n".join(pot), encoding="utf-8")

po("fa_IR", 0)
po("ru_RU", 1)
data = {lang: {en: tr[i] for en, tr in T.items()} for i, lang in enumerate(("fa_IR", "ru_RU"), start=0)}
(OUT / ".translations.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
print(json.dumps({"strings": len(T), "locales": ["fa_IR", "ru_RU"]}))
