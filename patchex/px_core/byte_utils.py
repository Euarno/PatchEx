# -*- coding: utf-8 -*-
"""Byte parsing/formatting helpers for PatchEx.

This module is deliberately free of IDA and Qt dependencies.
"""

from __future__ import annotations

import re
from typing import Iterable


class ByteParseError(ValueError):
    """Raised when user-provided byte text cannot be parsed."""


_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_HEX_TOKEN_RE = re.compile(r"(?:0x)?([0-9a-fA-F]{1,4})h?")
_DB_PREFIX_RE = re.compile(r"^\s*(?:db|byte\s+ptr)\s+", re.I)


def parse_byte_text(text: str) -> bytes:
    """Parse common byte-patch input formats into bytes.

    Supported examples::

        90 90 C3
        9090C3
        \\x90\\x90\\xC3
        0x90, 0x90, 0xC3
        db 90h, 90h, 0C3h
    """
    src = (text or "").strip()
    if not src:
        return b""

    src = _strip_comments(src)
    src = _DB_PREFIX_RE.sub("", src)

    if "\\x" in src.lower():
        chunks = _ESCAPE_RE.findall(src)
        compact = _ESCAPE_RE.sub("", src)
        compact = re.sub(r"[\s,;]+", "", compact)
        if compact:
            raise ByteParseError(f"Invalid escape byte syntax near: {compact!r}")
        return bytes(int(x, 16) for x in chunks)

    normalized = src.replace(",", " ").replace(";", " ")
    parts = [p for p in normalized.split() if p]

    if len(parts) == 1:
        token = parts[0]
        if token.lower().startswith("0x") and len(token) > 4:
            token = token[2:]
        if token.endswith(("h", "H")) and len(token) > 2:
            token = token[:-1]
        if re.fullmatch(r"[0-9a-fA-F]+", token):
            if len(token) % 2:
                raise ByteParseError("Continuous hex must contain an even number of digits.")
            return bytes(int(token[i:i + 2], 16) for i in range(0, len(token), 2))

    out = bytearray()
    for part in parts:
        m = _HEX_TOKEN_RE.fullmatch(part)
        if not m:
            raise ByteParseError(f"Invalid byte token: {part!r}")
        value = int(m.group(1), 16)
        if not 0 <= value <= 0xFF:
            raise ByteParseError(f"Byte out of range: {part!r}")
        out.append(value)
    return bytes(out)


def format_hex(data: bytes, group: int = 16) -> str:
    """Format bytes as grouped uppercase hex."""
    if not data:
        return ""
    pairs = [f"{b:02X}" for b in data]
    if group <= 0:
        return " ".join(pairs)
    lines = []
    for i in range(0, len(pairs), group):
        lines.append(" ".join(pairs[i:i + group]))
    return "\n".join(lines)


def format_escaped(data: bytes) -> str:
    """Format bytes as a Python/C-style escaped byte string body."""
    return "".join(f"\\x{b:02x}" for b in data)


def iter_byte_diff(before: bytes, after: bytes) -> Iterable[tuple[int, int | None, int | None]]:
    """Yield byte differences as (offset, before, after)."""
    max_len = max(len(before), len(after))
    for i in range(max_len):
        old = before[i] if i < len(before) else None
        new = after[i] if i < len(after) else None
        if old != new:
            yield (i, old, new)


def _strip_comments(text: str) -> str:
    lines = []
    for line in text.splitlines():
        for marker in ("//", "#"):
            idx = line.find(marker)
            if idx != -1:
                line = line[:idx]
        lines.append(line)
    return "\n".join(lines).strip()
