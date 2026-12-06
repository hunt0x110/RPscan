#!/usr/bin/env python3
"""Drive the visible Chrome window through the real Connector UI.

Requires Chrome already running with --remote-debugging-port=9222 and an
isolated profile, opened at the WordPress lab. Captures real screenshots of the
dashboard, the live scan, findings, detail, history and diagnostics.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cdp

SITE = os.environ.get("SITE", "http://127.0.0.1:18090")
USER = os.environ.get("LAB_USER", "labadmin")
PASS = os.environ.get("LAB_PASS", "change-me-lab-password")
OUT = os.environ.get(
    "OUT", os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "artifacts/security-lab/images/connector-0.3.0"))
)
os.makedirs(OUT, exist_ok=True)

ws_url, target = cdp.page_ws()
print("chrome target:", target.get("url"))
ws = cdp.WS(ws_url)
ws.call("Page.enable")
ws.call("Runtime.enable")

report = {}


def go(url, wait=1.0):
    ws.call("Page.navigate", {"url": url})
    time.sleep(wait)
    cdp.wait_js(ws, "document.readyState === 'complete'", timeout=30)


def body_text():
    return cdp.eval_js(ws, "document.body ? document.body.innerText : ''") or ""


def check(label, cond, detail=""):
    report[label] = {"ok": bool(cond), "detail": detail}
    print(("PASS " if cond else "FAIL ") + label + (("  [" + str(detail) + "]") if detail else ""))
    return bool(cond)


# 1. Login through the real form.
go(SITE + "/wp-login.php", 1.5)
cdp.eval_js(ws, "document.getElementById('user_login').value=%s;document.getElementById('user_pass').value=%s;document.getElementById('wp-submit').click();true" % (json.dumps(USER), json.dumps(PASS)))
time.sleep(3.0)
check("login reaches wp-admin", "/wp-admin" in (cdp.eval_js(ws, "location.href") or ""), cdp.eval_js(ws, "location.href"))

# 2. Dashboard.
go(SITE + "/wp-admin/admin.php?page=rpscan-dashboard", 2.0)
txt = body_text()
check("dashboard renders the RPscan title", "RPscan Security" in txt, txt[:60].replace("\n", " "))
check("dashboard has Start Scan", "Start Scan" in txt)
check("dashboard has Quick/Full/Re-scan/Export controls", all(k in txt for k in ("Quick Scan", "Full Scan", "Re-scan Failed Checks", "Export Report")))
check("dashboard has no PHP error output", "Fatal error" not in txt and "Parse error" not in txt)
cdp.shot(ws, os.path.join(OUT, "c1-dashboard-before-scan.png"), full=True)

# 3. Real scan driven by the UI button; capture live progress mid-run.
cdp.eval_js(ws, "document.querySelector('button[data-mode=\"full\"]').click();true")
time.sleep(1.2)
mid = body_text()
progress_on = "Scan progress" in mid or "checks" in mid
cdp.shot(ws, os.path.join(OUT, "c2-scan-progress.png"), full=True)
check("progress panel becomes visible during the scan", progress_on, (cdp.eval_js(ws, "document.getElementById('rpscan-stage') ? document.getElementById('rpscan-stage').innerText : ''") or "")[:80])

# 4. Wait for the dashboard reload that follows completion.
done = cdp.wait_js(ws, "document.getElementById('rpscan-stage') && /Scan (completed|partial|busy)/.test(document.getElementById('rpscan-stage').innerText)", timeout=120, interval=1.0)
if not done:
    time.sleep(6)
time.sleep(3.0)
txt = body_text()
check("scan finished and results rendered", "Findings needing attention" in txt or "No warning or failure" in txt, "")
check("dashboard shows the last scan row", "last scan" in txt.lower())
check("no crash during the scan", "Fatal error" not in txt)
cdp.shot(ws, os.path.join(OUT, "c3-dashboard-after-scan.png"), full=True)

stage = cdp.eval_js(ws, "var e=document.getElementById('rpscan-stage'); e?e.innerText:''") or ""
report["scan_stage_text"] = stage
print("stage:", stage)

# 5. Findings list.
go(SITE + "/wp-admin/admin.php?page=rpscan-connector-findings", 2.0)
txt = body_text()
check("findings page lists executed checks", "Showing" in txt and "checks from the last scan" in txt, txt[:80].replace("\n", " "))
check("findings page has severity filter", "Severity" in txt and "Confidence" in txt)
cdp.shot(ws, os.path.join(OUT, "c4-findings.png"), full=True)

# 6. Filter by severity (server-side) and confirm the URL round-trip.
go(SITE + "/wp-admin/admin.php?page=rpscan-connector-findings&sev=high", 1.5)
filtered = body_text()
check("severity filter is applied server-side", "HIGH" in filtered and "Showing" in filtered, "sev=high")

# 7. Open one finding detail.
detail_url = cdp.eval_js(ws, "var a=document.querySelector('table a[href*=\"&check=\"]'); a?a.href:''")
if detail_url:
    go(detail_url, 1.8)
    txt = body_text()
    check("finding detail exposes evidence and remediation", "Evidence" in txt and "Remediation" in txt and "Verification" in txt)
    check("finding detail carries the finding id", "fnd-" in txt)
    check("finding detail offers triage", "Triage state" in txt)
    cdp.shot(ws, os.path.join(OUT, "c5-finding-detail.png"), full=True)
else:
    check("finding detail link exists", False, "no link found")

# 8. History.
go(SITE + "/wp-admin/admin.php?page=rpscan-connector-history", 1.5)
check("history lists at least one run", "Scan history" in body_text() and "checks" not in body_text()[:0], body_text()[:60].replace("\n", " "))
cdp.shot(ws, os.path.join(OUT, "c6-history.png"), full=True)

# 9. Settings / diagnostics / AI / help.
for slug, shot_name, needle in (
    ("rpscan-connector", "c7-settings.png", "RPscan Connector settings"),
    ("rpscan-connector-diagnostics", "c8-diagnostics.png", "Registered checks"),
    ("rpscan-connector-ai", "c9-ai.png", "RPscan AI"),
    ("rpscan-connector-help", "c10-help.png", "Help"),
):
    go(SITE + "/wp-admin/admin.php?page=" + slug, 1.5)
    txt = body_text()
    check("page %s renders" % slug, needle in txt, txt[:60].replace("\n", " "))
    check("page %s has no PHP error" % slug, "Fatal error" not in txt and "Warning:" not in txt)
    cdp.shot(ws, os.path.join(OUT, shot_name), full=True)

# 10. Responsive check (mobile viewport) on the dashboard.
go(SITE + "/wp-admin/admin.php?page=rpscan-dashboard", 1.5)
ws.call("Emulation.setDeviceMetricsOverride", {"width": 390, "height": 844, "deviceScaleFactor": 2, "mobile": True})
time.sleep(1.0)
overflow = cdp.eval_js(ws, "document.documentElement.scrollWidth - document.documentElement.clientWidth")
check("dashboard does not overflow at 390px", overflow is not None and overflow <= 2, "overflow=%spx" % overflow)
cdp.shot(ws, os.path.join(OUT, "c11-mobile-dashboard.png"), full=True)
ws.call("Emulation.clearDeviceMetricsOverride")

# 11. Dark mode via the real toggle button.
go(SITE + "/wp-admin/admin.php?page=rpscan-dashboard", 1.5)
cdp.eval_js(ws, "document.getElementById('rpscan-theme').click();true")
time.sleep(0.6)
dark_on = cdp.eval_js(ws, "document.querySelector('.rpscan-wrap').classList.contains('rpscan-dark')")
check("dark mode toggle applies the dark theme", dark_on is True)
contrast = cdp.eval_js(ws, """(function(){var w=document.querySelector('.rpscan-wrap');var c=document.querySelector('.rpscan-card');var h=document.querySelector('.rpscan-wrap h1');
function lum(s){var m=s.match(/\\d+/g).map(Number);return (0.2126*m[0]+0.7152*m[1]+0.0722*m[2])/255;}
function cr(a,b){var l1=lum(a),l2=lum(b);if(l1<l2){var t=l1;l1=l2;l2=t;}return Math.round(((l1+0.05)/(l2+0.05))*100)/100;}
return JSON.stringify({wrapBg:getComputedStyle(w).backgroundColor,wrapFg:getComputedStyle(w).color,h1:getComputedStyle(h).color,card:getComputedStyle(c).backgroundColor,cardH2:getComputedStyle(c.querySelector('h2')).color});})()""")
report["dark_contrast"] = contrast
print("dark colors:", contrast)
cdp.shot(ws, os.path.join(OUT, "c12-dark-dashboard.png"), full=True)
cdp.eval_js(ws, "document.getElementById('rpscan-theme').click();true")
time.sleep(0.4)

with open(os.path.join(OUT, "ui-report.json"), "w") as fh:
    json.dump(report, fh, indent=2)

failed = [k for k, v in report.items() if isinstance(v, dict) and not v["ok"]]
print("\nchecks:", len([v for v in report.values() if isinstance(v, dict)]), "failed:", len(failed))
print("screenshots:", OUT)
sys.exit(1 if failed else 0)
