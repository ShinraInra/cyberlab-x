"""Dependency-free PNG builder that hides a flag inside the image file.

Used by the hospital training target to produce a medical scan (chest-xray.png)
with a flag tucked into a PNG tEXt chunk. Players recover it with ordinary
forensics tools (strings / exiftool / pngcheck / binwalk) — the same skill a
real analyst uses on a suspicious attachment. No Pillow / numpy required: we
assemble a valid PNG by hand with the standard library only.
"""
from __future__ import annotations

import struct
import zlib


def _chunk(tag: bytes, data: bytes) -> bytes:
    body = tag + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def _text_chunk(keyword: str, text: str) -> bytes:
    return _chunk(b"tEXt", keyword.encode("latin-1") + b"\x00" + text.encode("latin-1", "replace"))


def make_png(width: int = 120, height: int = 120, hidden: dict[str, str] | None = None,
             trailer: bytes | None = None) -> bytes:
    """A small grayscale gradient PNG. `hidden` -> tEXt chunks, `trailer` -> bytes appended after IEND."""
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # filter type 0 (none) at the start of every scanline
        for x in range(width):
            raw.append((x * 255 // max(width - 1, 1) + y) & 0xFF)
    png = b"\x89PNG\r\n\x1a\n"
    png += _chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0))  # 8-bit grayscale
    for kw, txt in (hidden or {}).items():
        png += _text_chunk(kw, txt)
    png += _chunk(b"IDAT", zlib.compress(bytes(raw), 9))
    png += _chunk(b"IEND", b"")
    if trailer:
        png += trailer
    return png
