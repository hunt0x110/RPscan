#!/usr/bin/env python3
"""Minimal Chrome DevTools Protocol client (no third-party packages).

Used to drive a *visible* Chrome window for real UI checks and screenshots.
Nothing here runs headless, and it never touches the user's default profile:
the caller passes an isolated --user-data-dir.
"""
import base64
import hashlib
import json
import os
import socket
import struct
import time
import urllib.request


class WS:
    def __init__(self, url, timeout=30):
        assert url.startswith("ws://")
        rest = url[5:]
        hostport, path = rest.split("/", 1)
        host, port = hostport.split(":")
        self.sock = socket.create_connection((host, int(port)), timeout=timeout)
        self.sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += self.sock.recv(4096)
        head, _, tail = buf.partition(b"\r\n\r\n")
        if b"101" not in head.split(b"\r\n")[0]:
            raise RuntimeError("websocket handshake failed: " + head.decode(errors="replace"))
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        if accept.encode() not in head:
            raise RuntimeError("bad Sec-WebSocket-Accept")
        self.buf = tail
        self.next_id = 1

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise RuntimeError("socket closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _send_frame(self, payload, opcode=1):
        mask = os.urandom(4)
        n = len(payload)
        header = bytes([0x80 | opcode])
        if n < 126:
            header += bytes([0x80 | n])
        elif n < 65536:
            header += bytes([0x80 | 126]) + struct.pack("!H", n)
        else:
            header += bytes([0x80 | 127]) + struct.pack("!Q", n)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(header + mask + masked)

    def _recv_message(self):
        data = b""
        while True:
            b1, b2 = self._read_exact(2)
            fin = b1 & 0x80
            opcode = b1 & 0x0F
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            masked = b2 & 0x80
            mask = self._read_exact(4) if masked else b""
            payload = self._read_exact(length)
            if masked:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:
                raise RuntimeError("websocket closed by peer")
            if opcode == 0x9:
                self._send_frame(payload, opcode=0xA)
                continue
            data += payload
            if fin:
                return data

    def call(self, method, params=None, timeout=60):
        cid = self.next_id
        self.next_id += 1
        self._send_frame(json.dumps({"id": cid, "method": method, "params": params or {}}).encode())
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.sock.settimeout(max(1, deadline - time.time()))
            msg = json.loads(self._recv_message())
            if msg.get("id") == cid:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})
        raise TimeoutError(method)

    def close(self):
        try:
            self._send_frame(b"", opcode=0x8)
        except Exception:
            pass
        self.sock.close()


def page_ws(port=9222, url_filter="127.0.0.1:18090", tries=40):
    for _ in range(tries):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=3) as r:
                targets = json.load(r)
            pages = [t for t in targets if t.get("type") == "page"]
            for t in pages:
                if url_filter in t.get("url", ""):
                    return t["webSocketDebuggerUrl"], t
            if pages:
                return pages[0]["webSocketDebuggerUrl"], pages[0]
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError("no Chrome page target found on port %s" % port)


def eval_js(ws, expression, await_promise=False):
    res = ws.call(
        "Runtime.evaluate",
        {"expression": expression, "returnByValue": True, "awaitPromise": await_promise, "userGesture": True},
    )
    if res.get("exceptionDetails"):
        raise RuntimeError("JS error: " + json.dumps(res["exceptionDetails"])[:400])
    return res.get("result", {}).get("value")


def shot(ws, path, full=False):
    params = {"format": "png"}
    if full:
        params["captureBeyondViewport"] = True
    data = ws.call("Page.captureScreenshot", params)["data"]
    with open(path, "wb") as fh:
        fh.write(base64.b64decode(data))
    return path


def wait_js(ws, expression, timeout=60, interval=0.5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if eval_js(ws, expression):
                return True
        except Exception:
            pass
        time.sleep(interval)
    return False
