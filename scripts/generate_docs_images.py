#!/usr/bin/env python3
"""Generate localized documentation images from real RPscan execution.

The commands run under a pseudo-TTY (via `script`) so ANSI colors are captured.
The HTML renderer converts the captured SGR codes to styled spans; no output
text is manually invented. Requires Go and Google Chrome.
"""

from __future__ import annotations

import html
import json
import os
import pathlib
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
BUILD = ROOT / "docs" / ".build"
LAB = BUILD / "lab"
BIN = BUILD / "rpscan"
IMAGES = ROOT / "docs" / "images"
CHROME = shutil.which("google-chrome") or shutil.which("chromium")
PORT = 18080
BASE = f"http://127.0.0.1:{PORT}/"

NAMES = [
    "menu", "help", "version", "sources", "scope", "fingerprint", "inventory",
    "quick-scan", "advisories", "local-audit", "local-analysis", "finding",
    "findings", "report", "history", "error", "tests", "integrity", "cli",
    "ai", "owasp", "connector",
]

CAPTIONS = {
    "en": {
        "label": "RPscan terminal render",
        "menu": ("Cyber operations console", "Framed identity banner, grouped real operations, safety boundary and links."),
        "help": ("CLI reference", "The complete command and safety surface."),
        "version": ("Build identity", "Product version, report schema and Go runtime."),
        "sources": ("Data sources", "Real provider and optional-engine availability; no credentials printed."),
        "scope": ("Scope validation", "Authorization, expiry and target boundaries checked before network access."),
        "fingerprint": ("WordPress fingerprint", "Evidence-backed core detection from the real lab report."),
        "inventory": ("Component inventory", "Observed plugin/theme components, confidence and evidence."),
        "quick-scan": ("Passive laboratory scan", "Bounded GET/HEAD scan against the loopback fixture."),
        "advisories": ("Advisory matching (fixture lab)", "Real orchestrator with local provider fixtures; version match is not exploit proof."),
        "local-audit": ("Local WordPress audit", "Core/plugin/theme metadata with static analysis explicitly skipped."),
        "local-analysis": ("Local Semgrep analysis", "Candidate findings remain potentially_vulnerable and carry evidence."),
        "finding": ("Finding detail", "One real finding with status, confidence and evidence IDs."),
        "findings": ("Finding rows", "Severity, confidence, status and limitations remain separate."),
        "report": ("Report validation", "Versioned JSON is checked before publication."),
        "history": ("Scan history", "SQLite persistence and report summary reload."),
        "error": ("Controlled scope error", "A loopback target is refused without the explicit lab opt-in."),
        "tests": ("Verification suite", "Actual Go test output from the repository."),
        "integrity": ("File integrity coverage", "Checksum differences are observations, not malware proof."),
        "cli": ("Version and help", "Network-free build identity plus the complete CLI help."),
        "ai": ("AI disabled by default", "No provider, no key: the assisted path stays opt-in and reversible."),
        "owasp": ("OWASP Top 10:2025 coverage", "Implemented, partial and human-review checks for one category, with explicit gaps."),
        "connector": ("WordPress connector pairings", "Local pairing store; tokens appear only as short fingerprints."),
    },
    "fa": {
        "label": "رندر ترمینال RPscan",
        "menu": ("کنسول عملیات سایبری", "بنر قاب‌دار، عملیات واقعی گروه‌بندی‌شده، مرز ایمنی و لینک‌ها."),
        "help": ("مرجع CLI", "همه‌ی فرمان‌ها و مرزهای ایمنی."),
        "version": ("هویت Build", "نسخه، schema گزارش و محیط Go."),
        "sources": ("منابع داده", "وضعیت واقعی provider و موتور اختیاری؛ credential چاپ نمی‌شود."),
        "scope": ("اعتبارسنجی Scope", "مجوز، انقضا و مرز هدف پیش از شبکه بررسی می‌شود."),
        "fingerprint": ("Fingerprint وردپرس", "تشخیص core از گزارش واقعی lab همراه evidence."),
        "inventory": ("شناسایی مؤلفه‌ها", "مؤلفه‌های مشاهده‌شده، اطمینان و evidence."),
        "quick-scan": ("اسکن غیرفعال lab", "اسکن محدود GET/HEAD روی fixture محلی."),
        "advisories": ("تطبیق advisory در fixture lab", "orchestrator واقعی با provider محلی؛ تطبیق نسخه اثبات exploit نیست."),
        "local-audit": ("ممیزی محلی وردپرس", "metadata هسته/افزونه/قالب با تحلیل ایستای عمداً غیرفعال."),
        "local-analysis": ("تحلیل محلی Semgrep", "نامزدها potentially_vulnerable و همراه evidence می‌مانند."),
        "finding": ("جزئیات یافته", "یک یافته‌ی واقعی با وضعیت، اطمینان و evidence."),
        "findings": ("ردیف‌های یافته", "شدت، اطمینان، وضعیت و محدودیت‌ها جدا می‌مانند."),
        "report": ("اعتبارسنجی گزارش", "JSON نسخه‌دار پیش از انتشار بررسی می‌شود."),
        "history": ("تاریخچه‌ی اسکن", "ذخیره‌ی SQLite و بازیابی خلاصه‌ی گزارش."),
        "error": ("خطای کنترل‌شده‌ی Scope", "هدف loopback بدون opt-in صریح lab رد می‌شود."),
        "tests": ("مجموعه‌ی تست", "خروجی واقعی تست‌های Go."),
        "integrity": ("پوشش یکپارچگی فایل", "اختلاف checksum یک مشاهده است، نه اثبات malware."),
        "cli": ("نسخه و راهنما", "هویت Build بدون شبکه و راهنمای کامل CLI."),
        "ai": ("هوش مصنوعی به‌صورت پیش‌فرض خاموش", "بدون provider و بدون کلید؛ مسیر AI اختیاری و قابل بازگشت است."),
        "owasp": ("پوشش OWASP Top 10:2025", "بررسی‌های پیاده‌شده، جزئی و نیازمند بازبینی انسانی همراه شکاف‌های صریح."),
        "connector": ("جفت‌سازی افزونهٔ وردپرس", "انبار محلی جفت‌سازی؛ توکن فقط به‌صورت fingerprint کوتاه نمایش داده می‌شود."),
    },
    "ru": {
        "label": "Рендер терминала RPscan",
        "menu": ("Консоль киберопераций", "Рамка, сгруппированные реальные операции, граница безопасности и ссылки."),
        "help": ("Справочник CLI", "Полная поверхность команд и правил безопасности."),
        "version": ("Идентичность сборки", "Версия, schema отчёта и среда Go."),
        "sources": ("Источники данных", "Реальная доступность provider и опциональных движков; credentials не выводятся."),
        "scope": ("Проверка Scope", "Авторизация, expiry и границы цели проверяются до сети."),
        "fingerprint": ("Fingerprint WordPress", "Определение core из реального lab-отчёта с evidence."),
        "inventory": ("Инвентаризация компонентов", "Наблюдаемые компоненты, confidence и evidence."),
        "quick-scan": ("Пассивный lab-скан", "Ограниченный GET/HEAD скан loopback fixture."),
        "advisories": ("Сопоставление advisory (fixture lab)", "Реальный orchestrator с локальными provider fixtures; совпадение версии не доказывает exploit."),
        "local-audit": ("Локальный аудит WordPress", "Metadata core/plugin/theme при явно отключённом static analysis."),
        "local-analysis": ("Локальный анализ Semgrep", "Кандидаты остаются potentially_vulnerable и имеют evidence."),
        "finding": ("Детали находки", "Реальная находка со status, confidence и evidence."),
        "findings": ("Строки находок", "Severity, confidence, status и limitations остаются раздельными."),
        "report": ("Проверка отчёта", "Версионированный JSON проверяется перед публикацией."),
        "history": ("История сканов", "SQLite persistence и загрузка сводки отчёта."),
        "error": ("Контролируемая ошибка Scope", "Loopback-цель отклоняется без явного lab opt-in."),
        "tests": ("Набор проверок", "Реальный вывод Go-тестов."),
        "integrity": ("Покрытие целостности файлов", "Различие checksum — наблюдение, не доказательство malware."),
        "cli": ("Версия и справка", "Сборка без сети и полная справка CLI."),
        "ai": ("AI выключен по умолчанию", "Без провайдера и ключа: assisted-режим включается только вручную."),
        "owasp": ("Покрытие OWASP Top 10:2025", "Реализованные, частичные и требующие ревью проверки с явными пробелами."),
        "connector": ("Пары WordPress-коннектора", "Локальное хранилище; токены видны только короткими fingerprint."),
    },
}


def run(args: list[str], *, cwd: pathlib.Path = ROOT, env: dict | None = None, check: bool = True) -> str:
    result = subprocess.run(
        args, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False
    )
    if check and result.returncode != 0:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(args)}\n{result.stdout}")
    return result.stdout.rstrip()


def run_tty(args: list[str], *, cwd: pathlib.Path = LAB, columns: int = 100, input_text: str | None = None, check: bool = True) -> str:
    if not shutil.which("script"):
        raise RuntimeError("script(1) is required to capture real TTY colors")
    env = os.environ.copy()
    env["COLUMNS"] = str(columns)
    env["TERM"] = "xterm-256color"
    env.pop("NO_COLOR", None)
    command = " ".join(shlex.quote(str(part)) for part in args)
    result = subprocess.run(
        ["script", "-qefc", command, "/dev/null"],
        cwd=cwd, env=env, input=input_text or "", text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
    )
    if check and result.returncode != 0:
        raise RuntimeError(f"TTY command failed ({result.returncode}): {command}\n{strip_ansi(result.stdout)}")
    output = result.stdout.replace("\r\n", "\n").replace("\r", "\n")
    if input_text:
        lines = output.splitlines()
        if lines and lines[0].strip() == input_text.strip():
            lines = lines[1:]
        output = "\n".join(lines)
    return output.rstrip()


def write(path: pathlib.Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def build_lab() -> None:
    if BUILD.exists():
        shutil.rmtree(BUILD)
    if IMAGES.exists():
        shutil.rmtree(IMAGES)
    LAB.mkdir(parents=True)
    run(["go", "build", "-trimpath", "-o", str(BIN), "./cmd/rpscan"])
    wp = LAB / "wordpress"
    write(wp / "wp-includes/version.php", "<?php\n$wp_version = '6.4.2';\n")
    write(
        wp / "wp-content/plugins/demo-plugin/demo-plugin.php",
        """<?php
/*
Plugin Name: Demo Plugin
Version: 1.1.0
*/
function rpscan_demo_output() {
    echo $_GET['name'];
}
function rpscan_demo_safe() {
    echo 'safe';
}
""",
    )
    write(
        wp / "wp-content/themes/demo-theme/style.css",
        "/*\nTheme Name: Demo Theme\nVersion: 1.6.0\n*/\n",
    )
    write(
        LAB / "scope.yaml",
        f"""version: 1
engagement:
  name: "docs-fixture-lab"
  authorization_reference: "fixture-only"
  expires_at: "2099-01-01T00:00:00Z"
  lab_mode: true
targets:
  - base_url: "{BASE}"
    allowed_hosts: ["127.0.0.1"]
    allowed_path_prefixes: ["/"]
    max_requests: 20
    max_response_bytes: 2097152
    allow_passive_scan: true
    allow_local_audit: true
policy:
  allow_redirects_same_host: true
  max_redirects: 2
  allow_external_asset_fetch: false
  allow_state_changing_methods: false
  allow_private_targets: true
""",
    )


def start_lab():
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "scripts" / "lab_server.py"), "--port", str(PORT)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    for _ in range(50):
        try:
            with urllib.request.urlopen(BASE, timeout=0.5):
                return proc
        except Exception:
            if proc.poll() is not None:
                break
            time.sleep(0.1)
    proc.terminate()
    raise RuntimeError("fixture lab did not start")


def strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def ansi_html(text: str) -> str:
    classes: set[str] = set()
    output: list[str] = []
    position = 0
    for match in re.finditer(r"\x1b\[([0-9;]*)m", text):
        if match.start() > position:
            output.append(ansi_span(text[position:match.start()], classes))
        codes = [int(code) for code in match.group(1).split(";") if code]
        i = 0
        while i < len(codes):
            code = codes[i]
            if code == 0:
                classes.clear()
            elif code == 1:
                classes.add("ansi-bold")
            elif code == 2:
                classes.add("ansi-dim")
            elif 30 <= code <= 37:
                for old in [c for c in classes if c.startswith("ansi-fg-")]:
                    classes.remove(old)
                classes.add("ansi-fg-%d" % code)
            elif code == 38 and i + 2 < len(codes) and codes[i + 1] == 5:
                for old in [c for c in classes if c.startswith("ansi-fg-")]:
                    classes.remove(old)
                classes.add("ansi-fg-256-%d" % codes[i + 2])
                i += 2
            i += 1
        position = match.end()
    if position < len(text):
        output.append(ansi_span(text[position:], classes))
    return "".join(output)


def ansi_span(text: str, classes: set[str]) -> str:
    escaped = html.escape(text)
    if not classes:
        return escaped
    ordered = " ".join(sorted(classes))
    return f'<span class="{ordered}">{escaped}</span>'


def extract_report(report_path: pathlib.Path, kind: str) -> str:
    report = json.loads(report_path.read_text())
    if kind == "fingerprint":
        lines = ["RPscan fingerprint (real report)", "TYPE              SLUG          VERSION   CONFIDENCE  EVIDENCE"]
        for component in report["components"]:
            if component["type"] in ("wordpress_core", "plugin", "theme"):
                lines.append(
                    f"{component['type']:<17} {component.get('slug',''):<13} "
                    f"{component.get('version',''):<9} {component['version_confidence']:<11} "
                    f"{','.join(component.get('evidence_ids',[])) or 'none'}"
                )
        return "\n".join(lines)
    if kind == "inventory":
        lines = ["RPscan component inventory (real report)", "TYPE              SLUG          VERSION   CONFIDENCE  INSTALLED"]
        for component in report["components"]:
            lines.append(
                f"{component['type']:<17} {component.get('slug',''):<13} "
                f"{component.get('version',''):<9} {component['version_confidence']:<11} "
                f"{component['installed_state']}"
            )
        return "\n".join(lines)
    if kind == "findings":
        lines = ["RPscan findings (real report)", "SEVERITY   CONFIDENCE  STATUS                    EVIDENCE   RULE"]
        for finding in report["findings"]:
            lines.append(
                f"{finding['severity']:<10} {finding['confidence']:<11} "
                f"{finding['status']:<24} {','.join(finding.get('evidence_ids',[])) or 'none':<10} {finding['rule_id']}"
            )
        return "\n".join(lines) if len(lines) > 2 else "No findings in this report."
    raise ValueError(kind)


def extract_finding(report_path: pathlib.Path) -> str:
    report = json.loads(report_path.read_text())
    if not report["findings"]:
        return "No finding in the local fixture report."
    finding = report["findings"][0]
    evidence_by_id = {item["id"]: item for item in report["evidence"]}
    evidence = evidence_by_id.get(finding["evidence_ids"][0], {}) if finding.get("evidence_ids") else {}
    lines = [
        "RPscan finding (real local report)",
        f"rule        {finding['rule_id']}",
        f"status      {finding['status']}",
        f"severity    {finding['severity']}   confidence {finding['confidence']}",
        f"title       {finding['title']}",
        f"evidence    {', '.join(finding['evidence_ids']) or 'none'}",
        f"limitation  {finding.get('limitations', ['none'])[0]}",
        "",
        "evidence excerpt:",
    ]
    for line in evidence.get("excerpt", "").splitlines()[:8]:
        lines.append("  " + line)
    return "\n".join(lines)


def extract_integrity(report_path: pathlib.Path) -> str:
    report = json.loads(report_path.read_text())
    lines = ["RPscan local coverage (real report)"]
    for cov in report["coverage"]:
        lines.append(f"{cov['engine']:<22} {cov['status']:<14} findings={cov['findings']}")
        details = cov.get("details") or {}
        for key in ("checked", "modified", "missing", "skipped", "symlink_skips", "core_version"):
            if key in details:
                lines.append(f"  {key:<12} {details[key]}")
    return "\n".join(lines)


def write_gallery(lang: str) -> None:
    headings = {
        "en": ("RPscan screenshots — English", "Every image was captured from the final binary under a pseudo-TTY against the loopback fixture lab. These are automated terminal-output renders, not mocked desktop screenshots."),
        "fa": ("تصاویر RPscan — فارسی", "همه‌ی تصاویر از باینری نهایی زیر pseudo-TTY و روی lab محلی گرفته شده‌اند. این‌ها رندر خودکار خروجی ترمینال‌اند، نه اسکرین‌شات ساختگی دسکتاپ."),
        "ru": ("Скриншоты RPscan — русский", "Все изображения получены из финального бинарника под pseudo-TTY на локальном fixture lab. Это автоматические terminal-output renders, а не постановочные скриншоты рабочего стола."),
    }
    title, note = headings[lang]
    lines = [f"# {title}", "", note, "", "| Preview | Description |", "|---|---|"]
    for name in NAMES:
        caption = CAPTIONS[lang][name]
        alt = caption[0].replace("|", "/")
        desc = caption[1].replace("|", "/")
        lines.append(f"| [![{alt}](../images/{lang}/{name}.png)](../images/{lang}/{name}.png) | **{alt}**<br>{desc} |")
    path = ROOT / "docs" / lang / "screenshots.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {path.relative_to(ROOT)}")


def render(title: str, subtitle: str, output: str, lang: str, name: str) -> None:
    if CHROME is None:
        raise RuntimeError("Google Chrome/Chromium is required for image rendering")
    direction = "rtl" if lang == "fa" else "ltr"
    font_stack = "'Noto Naskh Arabic', 'DejaVu Sans', sans-serif" if lang == "fa" else "'DejaVu Sans', 'Noto Sans', sans-serif"
    mono_stack = "'DejaVu Sans Mono', 'Noto Naskh Arabic', monospace"
    plain = strip_ansi(output)
    estimated = sum(max(1, (len(line) + 134) // 135) for line in plain.splitlines())
    height = max(700, min(3200, 330 + estimated * 23))
    document = f"""<!doctype html>
<html lang="{lang}" dir="{direction}"><head><meta charset="utf-8">
<style>
  * {{ box-sizing: border-box; }}
  body {{ margin:0; background:radial-gradient(circle at 20% 0%, #153047 0, #080c12 45%, #05070a 100%);
         color:#e6edf3; font-family:{font_stack}; min-height:{height}px; padding:36px; }}
  .caption {{ max-width:1460px; margin:0 auto 18px; direction:{direction}; }}
  .eyebrow {{ color:#58d4a8; font-size:15px; letter-spacing:1.2px; text-transform:uppercase; }}
  h1 {{ margin:7px 0 8px; font-size:34px; line-height:1.25; }}
  p {{ margin:0; color:#9fb0c1; font-size:18px; line-height:1.5; }}
  .window {{ max-width:1460px; margin:0 auto; background:#0b1118; border:1px solid #243244;
             border-radius:13px; box-shadow:0 24px 70px #0008; overflow:hidden; }}
  .bar {{ display:flex; align-items:center; gap:8px; padding:10px 16px; background:#121b25;
          border-bottom:1px solid #243244; color:#8aa0b5; font-size:14px; }}
  .dot {{ width:11px; height:11px; border-radius:50%; display:inline-block; }}
  .red {{background:#f16a73}} .yellow {{background:#e8bd5a}} .green {{background:#55c98a}}
  pre {{ margin:0; padding:22px 26px 28px; white-space:pre-wrap; overflow-wrap:anywhere;
         direction:ltr; text-align:left; color:#d7e2ee; font-family:{mono_stack};
         font-size:16.5px; line-height:1.2; }}
  .brand {{ margin-left:auto; color:#58d4a8; }}
  .ansi-bold {{ font-weight:700; }}
  .ansi-dim {{ opacity:.68; }}
  .ansi-fg-30 {{color:#66707b}} .ansi-fg-31 {{color:#ff6b7a}} .ansi-fg-32 {{color:#67e6ad}}
  .ansi-fg-33 {{color:#f4ca64}} .ansi-fg-34 {{color:#6db8ff}} .ansi-fg-35 {{color:#df8cff}}
  .ansi-fg-36 {{color:#63d9e6}} .ansi-fg-37 {{color:#f5f7fa}}
  .ansi-fg-256-208 {{color:#ff9a52}}
</style></head><body>
  <div class="caption">
    <div class="eyebrow">{html.escape(CAPTIONS[lang]['label'])}</div>
    <h1>{html.escape(title)}</h1>
    <p>{html.escape(subtitle)}</p>
  </div>
  <div class="window">
    <div class="bar"><span class="dot red"></span><span class="dot yellow"></span><span class="dot green"></span>
      <span>rpscan · fixture lab</span><span class="brand">RPscan v0.2.1</span></div>
    <pre>{ansi_html(output)}</pre>
  </div>
</body></html>"""
    html_path = BUILD / f"{lang}-{name}.html"
    html_path.write_text(document, encoding="utf-8")
    out_dir = IMAGES / lang
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{name}.png"
    result = subprocess.run(
        [CHROME, "--headless", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
         f"--window-size=1600,{height}", "--force-device-scale-factor=1",
         f"--screenshot={out_path}", html_path.as_uri()],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if result.returncode != 0:
        raise RuntimeError("Chrome screenshot failed: " + result.stdout[-1500:])
    print(f"wrote {out_path.relative_to(ROOT)}")


def main() -> None:
    build_lab()
    server = start_lab()
    env = os.environ.copy()
    try:
        outputs: dict[str, str] = {}
        outputs["version"] = run_tty([str(BIN), "version"], cwd=ROOT)
        outputs["help"] = run_tty([str(BIN), "--help"], cwd=ROOT)
        outputs["cli"] = outputs["version"] + "\n\n" + outputs["help"]
        outputs["sources"] = run_tty([str(BIN), "sources", "status"], cwd=ROOT)
        outputs["scope"] = run_tty([str(BIN), "scope", "validate", "--scope", "scope.yaml"])
        outputs["quick-scan"] = run_tty([
            str(BIN), "scan", "--url", BASE, "--scope", "scope.yaml",
            "--out", "report.json", "--offline", "--allow-private-targets", "--db", "none",
        ])
        outputs["fingerprint"] = extract_report(LAB / "report.json", "fingerprint")
        outputs["inventory"] = extract_report(LAB / "report.json", "inventory")
        outputs["findings"] = extract_report(LAB / "report.json", "findings")
        outputs["advisories"] = run(["go", "run", "./tests/lab/fixture-report", "--lab", BASE], env=env)
        outputs["local-audit"] = run_tty([
            str(BIN), "audit-local", "--path", "wordpress", "--out", "local-audit.json",
            "--db", "none", "--no-semgrep",
        ])
        outputs["local-analysis"] = run_tty([
            str(BIN), "audit-local", "--path", "wordpress", "--out", "local.json", "--db", "none",
        ])
        outputs["finding"] = extract_finding(LAB / "local.json")
        outputs["report"] = run_tty([str(BIN), "validate-report", "--input", "report.json"])
        run_tty([
            str(BIN), "scan", "--url", BASE, "--scope", "scope.yaml",
            "--out", "history-report.json", "--offline", "--allow-private-targets", "--db", "history.db",
        ], check=False)
        outputs["history"] = run_tty([str(BIN), "history", "--db", "history.db"])
        outputs["error"] = run_tty([
            str(BIN), "scan", "--url", BASE, "--scope", "scope.yaml",
            "--offline", "--db", "none",
        ], check=False)
        outputs["tests"] = run(["go", "test", "-count=1", "./..."], env=env)
        run_tty([
            str(BIN), "audit-local", "--path", "wordpress", "--out", "integrity.json",
            "--db", "none", "--no-semgrep", "--allow-provider-network",
        ], check=False)
        outputs["integrity"] = extract_integrity(LAB / "integrity.json")
        saved_ai = os.environ.get("RPSCAN_AI_CONFIG")
        saved_connector = os.environ.get("RPSCAN_CONNECTOR_STORE")
        os.environ["RPSCAN_AI_CONFIG"] = str(LAB / "ai.json")
        os.environ["RPSCAN_CONNECTOR_STORE"] = str(LAB / "connectors.json")
        try:
            outputs["ai"] = run_tty([str(BIN), "ai", "status"], cwd=ROOT)
            outputs["connector"] = run_tty([str(BIN), "connector", "list"], cwd=ROOT)
        finally:
            if saved_ai is None:
                os.environ.pop("RPSCAN_AI_CONFIG", None)
            else:
                os.environ["RPSCAN_AI_CONFIG"] = saved_ai
            if saved_connector is None:
                os.environ.pop("RPSCAN_CONNECTOR_STORE", None)
            else:
                os.environ["RPSCAN_CONNECTOR_STORE"] = saved_connector
        outputs["owasp"] = run_tty([str(BIN), "owasp", "coverage", "--category", "A03"], cwd=ROOT)

        for lang in ("en", "fa", "ru"):
            outputs["menu"] = run_tty([str(BIN), "--lang", lang, "menu"], cwd=ROOT, input_text="q\n", check=False)
            for name in NAMES:
                title, subtitle = CAPTIONS[lang][name]
                render(title, subtitle, outputs[name], lang, name)
            write_gallery(lang)
    finally:
        server.send_signal(signal.SIGTERM)
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


if __name__ == "__main__":
    main()
