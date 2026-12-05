#!/usr/bin/env python3
"""Pair the Connector through the real WordPress settings form.

Reads the token from the CLI store file (never printed), fills the form in the
visible Chrome window, submits it, and verifies the success notice.

Usage: python3 pair-ui.py runtime/connectors-v3.json
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cdp

SITE = os.environ.get("SITE", "http://127.0.0.1:18090")
store = sys.argv[1]
data = json.load(open(store))
entry = data["connectors"][-1]
token = entry["token"]

ws_url, target = cdp.page_ws()
ws = cdp.WS(ws_url)
ws.call("Page.enable")
ws.call("Runtime.enable")

ws.call("Page.navigate", {"url": SITE + "/wp-admin/admin.php?page=rpscan-connector"})
time.sleep(2.5)

tok_json = json.dumps(token)
filled = cdp.eval_js(
    ws,
    """(function(t){
        var f=document.getElementById('rpscan_token');
        var c=document.querySelector('input[name="rpscan_allow_insecure_local"]');
        if(!f) return 'no-form';
        f.value=t;
        if(c && !c.checked) c.checked=true;
        var form=f.closest('form');
        var btn=form.querySelector('input[type=submit], button[type=submit]');
        btn.click();
        return 'submitted';
    })(%s)""" % tok_json,
)
print("form:", filled)
time.sleep(3.0)
body = cdp.eval_js(ws, "document.body.innerText") or ""
ok = "Pairing token stored as a hash." in body
print("notice present:", ok)
print("page url:", cdp.eval_js(ws, "location.href"))
print("token leaked into page after save:", token in body)
sys.exit(0 if ok and token not in body else 1)
