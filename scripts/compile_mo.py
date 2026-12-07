#!/usr/bin/env python3
"""Compile the connector translation table into gettext .mo binaries."""
import json, struct, pathlib
d = pathlib.Path("wordpress-plugin/rezhunting-security-evidence-connector/languages")
t = json.loads((d / ".translations.json").read_text())

def build(pairs):
    pairs = [(k.encode(), v.encode()) for k, v in sorted(pairs.items())]
    n = len(pairs)
    orig = b""; trans = b""
    off_o = 28 + 16 * n; off_t = off_o + sum(len(k) + 1 for k, _ in pairs)
    entries_o = []; entries_t = []
    for k, v in pairs:
        entries_o.append((len(k), off_o)); orig += k + b"\x00"; off_o += len(k) + 1
        entries_t.append((len(v), off_t)); trans += v + b"\x00"; off_t += len(v) + 1
    header = struct.pack("<7I", 0x950412DE, 0, n, 28, 28 + 8 * n, 0, 28 + 16 * n)
    out = header + b"".join(struct.pack("<2I", *e) for e in entries_o) + b"".join(struct.pack("<2I", *e) for e in entries_t)
    return out + orig + trans

for locale, table in t.items():
    (d / f"rezhunting-security-evidence-connector-{locale}.mo").write_bytes(build(table))
    print(locale, "strings", len(table))
