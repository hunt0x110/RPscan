#!/usr/bin/env python3
"""Publish RPscan 0.3.2 to GitHub.

The token is read from GITHUB_TOKEN / GH_TOKEN or from
~/.config/rpscan/github.token (mode 0600). It is never printed, never passed on
a command line and never written into the repository.

Usage: python3 scripts/release-0.3.2.py [--dry-run]
"""
import json, os, pathlib, stat, subprocess, sys, tempfile, urllib.request, urllib.error

REPO = "hunt0x110/RPscan"
TAG = "v0.3.2"
BRANCH = "main"
ASSETS = [
    "dist/rpscan_0.3.2_linux_amd64",
    "dist/rpscan_0.3.2_linux_amd64.tar.gz",
    "dist/rpscan-connector-0.3.2.zip",
    "dist/SHA256SUMS",
]
DRY = "--dry-run" in sys.argv
ROOT = pathlib.Path(__file__).resolve().parent.parent

def token():
    t = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if t:
        return t.strip()
    f = pathlib.Path.home() / ".config/rpscan/github.token"
    if not f.exists():
        sys.exit("no credential: set GITHUB_TOKEN or write ~/.config/rpscan/github.token")
    if stat.S_IMODE(f.stat().st_mode) & 0o077:
        sys.exit("refusing: token file must be 0600")
    return f.read_text().strip()

TOKEN = token()

def api(method, path, body=None, raw=False, ctype="application/json"):
    url = "https://api.github.com" + path
    data = body if raw else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": "Bearer " + TOKEN,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "rpscan-release",
        **({"Content-Type": ctype} if data else {}),
    })
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

def redact(text):
    return (text or "").replace(TOKEN, "***REDACTED***")

def git(*args):
    env = dict(os.environ)
    # The helper lives outside the repository and is removed in every path so
    # nothing can be committed, and the value is only passed through the
    # environment, never on a command line.
    with tempfile.TemporaryDirectory(prefix="rpscan-git-") as tmp:
        ask = pathlib.Path(tmp) / "askpass.sh"
        ask.write_text('#!/bin/sh\ncase "$1" in *[Uu]sername*) echo x-access-token;; '
                       '*) printf "%s" "$RPSCAN_GIT_TOKEN";; esac\n')
        ask.chmod(0o700)
        env.update({"RPSCAN_GIT_TOKEN": TOKEN, "GIT_ASKPASS": str(ask),
                    "GIT_TERMINAL_PROMPT": "0"})
        try:
            return subprocess.run(["git", *args], cwd=ROOT, env=env, check=True,
                                  capture_output=True, text=True)
        except subprocess.CalledProcessError as e:
            sys.exit(f"git {' '.join(args)} failed (exit {e.returncode})\n"
                     f"{redact(e.stderr).strip()}\n{redact(e.stdout).strip()}")

st, me = api("GET", "/user")
if st != 200:
    sys.exit(f"token rejected by GitHub API (HTTP {st})")
st, repo = api("GET", f"/repos/{REPO}")
if st != 200:
    sys.exit(f"repository not accessible (HTTP {st})")
print("authenticated as", me.get("login"), "| repo push:", (repo.get("permissions") or {}).get("push"))
if not (repo.get("permissions") or {}).get("push"):
    sys.exit("token lacks Contents: write on this repository")

for a in ASSETS:
    if not (ROOT / a).exists():
        sys.exit("missing asset " + a)
if DRY:
    print("dry-run: push, tag, release and uploads skipped"); sys.exit(0)

git("push", "origin", BRANCH)
st, refs = api("GET", f"/repos/{REPO}/git/ref/tags/{TAG}")
if st == 200:
    print("tag already exists on remote:", refs.get("ref"))
else:
    local = subprocess.run(["git", "rev-parse", "-q", "--verify", f"refs/tags/{TAG}"],
                           cwd=ROOT, capture_output=True, text=True)
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                          capture_output=True, text=True).stdout.strip()
    if local.returncode == 0:
        at = subprocess.run(["git", "rev-parse", f"refs/tags/{TAG}^{{commit}}"], cwd=ROOT,
                            capture_output=True, text=True).stdout.strip()
        if at != head:
            sys.exit(f"local tag {TAG} points at {at[:12]}, not HEAD {head[:12]}; "
                     "refusing to rewrite a published tag")
        print("local tag exists at HEAD, pushing it")
    else:
        git("tag", "-a", TAG, "-m", "RPscan 0.3.2")
    git("push", "origin", TAG)

st, rel = api("GET", f"/repos/{REPO}/releases/tags/{TAG}")
if st != 200:
    st, rel = api("POST", f"/repos/{REPO}/releases", {
        "tag_name": TAG, "target_commitish": BRANCH, "name": "RPscan 0.3.2",
        "body": (ROOT / "docs/release-notes-0.3.2.md").read_text(),
        "draft": False, "prerelease": False,
    })
    if st not in (200, 201):
        sys.exit(f"release creation failed HTTP {st}: {rel.get('message')}")
print("release:", rel.get("html_url"))

existing = {a["name"]: a for a in rel.get("assets", [])}
upload_base = (rel.get("upload_url") or "").split("{")[0]
if not upload_base:
    sys.exit("release response has no upload_url")
for name in ASSETS:
    base = os.path.basename(name)
    if base in existing:
        print("asset present:", base); continue
    data = (ROOT / name).read_bytes()
    # Uploads go to uploads.github.com, which is what upload_url points at;
    # posting to api.github.com returns a redirect that would drop the body.
    req = urllib.request.Request(
        f"{upload_base}?name={urllib.parse.quote(base)}", data=data, method="POST",
        headers={"Authorization": "Bearer " + TOKEN,
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28",
                 "Content-Type": "application/octet-stream",
                 "Content-Length": str(len(data)),
                 "User-Agent": "rpscan-release"})
    try:
        with urllib.request.urlopen(req, timeout=600) as r:
            up = json.loads(r.read() or b"{}")
        print("uploaded:", up.get("name"), up.get("size"), "bytes")
    except urllib.error.HTTPError as e:
        detail = json.loads(e.read() or b"{}")
        sys.exit(f"upload failed for {base}: HTTP {e.code} {detail.get('message')}")
print("done:", f"https://github.com/{REPO}/releases/tag/{TAG}")
