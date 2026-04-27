# -*- coding: utf-8 -*-
"""
PatchEx - Keystone assembler wrapper.

Provides a single ``assemble()`` function that:
  1. Resolves IDA symbols via ``symbol_resolver``.
  2. Fixes common IDA syntax quirks for Keystone.
  3. Assembles the result and returns raw bytes.
"""

from __future__ import annotations

import re
import struct
from typing import List, Optional, Tuple

from .arch_info import (
    ArchInfo, HAS_KEYSTONE, Ks, KsError,
    KS_ARCH_X86, KS_OPT_SYNTAX, KS_OPT_SYNTAX_INTEL,
    JMP_REL32_SIZE, REL32_MIN, REL32_MAX,
)
from .assembler_cache import get_keystone
from .symbol_resolver import resolve_asm, ResolveResult

# ---------------------------------------------------------------------------
# IDA syntax fixes (Keystone-compatible)
# ---------------------------------------------------------------------------

def _fix_ida_syntax(text: str, ai: ArchInfo) -> str:
    """Normalize IDA disassembly quirks into Keystone-compatible syntax."""
    lines = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(';'):
            lines.append(line)
            continue

        if ai.is_x86:
            s_upper = s.upper()
            # RETN -> RET
            if s_upper.startswith('RETN'):
                s = s.replace('RETN', 'RET', 1).replace('retn', 'ret', 1)
            # Drop flat code/data segment overrides after resolver has turned
            # memory symbols into bracketed operands.  Preserve fs:/gs:
            # because those are semantically meaningful on x86/x64 TLS/TEB.
            s = re.sub(r'\b(?:cs|ds|es|ss):', '', s, flags=re.I)
            s = re.sub(
                r'\b(fs|gs):\s*([0-9][0-9A-Fa-f]*h|0x[0-9A-Fa-f]+|\d+)\b',
                lambda m: f"{m.group(1).lower()}:[{m.group(2)}]",
                s, flags=re.I)
            # OFFSET keyword (Keystone doesn't want it for x86)
            s = re.sub(r'\bOFFSET\s+', ' ', s, flags=re.I)
            # NEAR PTR / SHORT
            s = re.sub(r'\bNEAR\s+PTR\b', '', s, flags=re.I)
            s = re.sub(r'\bSHORT\b', '', s, flags=re.I)
            # IDA hex format: 120h / 0ABCDh -> 0x120 / 0xABCD
            s = re.sub(
                r'\b([0-9][0-9A-Fa-f]*)h\b',
                lambda m: '0x' + m.group(1),
                s)
            # Negative IDA hex: -120h -> -0x120
            s = re.sub(
                r'-([0-9][0-9A-Fa-f]*)h\b',
                lambda m: '-0x' + m.group(1),
                s)
            # 0X -> 0x (Keystone is case-sensitive here)
            s = s.replace('0X', '0x')

        lines.append(s)
    return '\n'.join(lines)

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

class AssembleResult:
    """Holds the output of the ``assemble()`` function."""
    __slots__ = ('code', 'resolved_text', 'resolutions', 'warnings', 'error',
                 'listing')

    def __init__(self):
        self.code: Optional[bytes] = None
        self.resolved_text: str = ""
        self.resolutions: List[str] = []
        self.warnings: List[str] = []
        self.error: Optional[str] = None
        self.listing: List[Tuple[bytes, str]] = []

    @property
    def ok(self) -> bool:
        return self.code is not None and self.error is None

    @property
    def size(self) -> int:
        return len(self.code) if self.code else 0


def assemble(asm_text: str, address: int, arch_info: ArchInfo,
             syntax: int = KS_OPT_SYNTAX_INTEL) -> AssembleResult:
    """Assemble *asm_text* with full symbol resolution."""
    ar = AssembleResult()
    if not HAS_KEYSTONE:
        ar.error = "Keystone Engine is not installed. Run: pip install keystone-engine"
        return ar
    if not arch_info.supported:
        ar.error = f"Unsupported architecture: {arch_info.cpu_name}"
        return ar

    text = asm_text.strip()
    if not text:
        return ar

    ks = get_keystone(arch_info.arch, arch_info.mode, syntax)
    if ks is None:
        ar.error = "Keystone Engine is not installed. Run: pip install keystone-engine"
        return ar

    # Resolve and assemble iteratively.  This lets symbol_resolver use real
    # instruction lengths from the previous pass for RIP-relative operands,
    # instead of relying on hand-written estimates.
    length_hints = None
    last_code = None
    last_rr = None
    last_listing: List[Tuple[bytes, str]] = []
    try:
        for _ in range(5):
            rr = resolve_asm(text, address, arch_info, length_hints=length_hints)
            unresolved = [w for w in rr.warnings if w.startswith("Unresolved symbol:")]
            if unresolved:
                ar.error = "; ".join(unresolved)
                ar.resolved_text = rr.text
                ar.resolutions = rr.resolutions
                ar.warnings = rr.warnings
                return ar
            fixed = _fix_ida_syntax(rr.text, arch_info)
            code, line_lengths, listing = _assemble_lines(ks, fixed, address)

            last_code = code
            last_rr = rr
            last_listing = listing
            if length_hints == line_lengths:
                break
            length_hints = line_lengths

        if last_code is None:
            ar.error = "Keystone returned empty encoding -- check syntax."
            return ar
        encoding = list(last_code)
        if not encoding:
            ar.error = "Keystone returned empty encoding -- check syntax."
            return ar
        ar.code = bytes(encoding)
        if last_rr is not None:
            ar.resolutions = last_rr.resolutions
            ar.warnings = last_rr.warnings
            ar.resolved_text = last_rr.text
            ar.listing = _pair_listing_with_display(last_listing, last_rr.text)
    except KsError as e:
        ar.error = f"Keystone error: {e}"
    except Exception as e:
        ar.error = f"Assembly error: {e}"

    return ar


def _assemble_lines(ks, text: str, address: int) -> Tuple[bytes, dict[int, int], List[Tuple[bytes, str]]]:
    """Assemble line-by-line and return bytes plus concrete line lengths."""
    blob = bytearray()
    line_lengths: dict[int, int] = {}
    listing: List[Tuple[bytes, str]] = []
    current = address
    logical_idx = 0

    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(';'):
            continue
        if re.match(r'^[A-Za-z_.$?][A-Za-z0-9_.$?@]*\s*:\s*$', s):
            continue
        encoding, count = ks.asm(s, current)
        if encoding is None or count == 0:
            raise KsError("empty encoding")
        chunk = bytes(encoding)
        blob.extend(chunk)
        listing.append((chunk, s))
        line_lengths[logical_idx] = len(chunk)
        current += len(chunk)
        logical_idx += 1

    return bytes(blob), line_lengths, listing


def _pair_listing_with_display(listing: List[Tuple[bytes, str]],
                               display_text: str) -> List[Tuple[bytes, str]]:
    """Pair final bytes with resolved display lines instead of fixed syntax."""
    display_lines = []
    for line in display_text.splitlines():
        s = line.strip()
        if not s or s.startswith(';'):
            continue
        if re.match(r'^[A-Za-z_.$?][A-Za-z0-9_.$?@]*\s*:\s*$', s):
            continue
        display_lines.append(s)
    paired = []
    for idx, (data, fixed_line) in enumerate(listing):
        shown = display_lines[idx] if idx < len(display_lines) else fixed_line
        paired.append((data, shown))
    return paired


# ---------------------------------------------------------------------------
# JMP rel32 helper
# ---------------------------------------------------------------------------

def make_jmp_rel32(from_addr: int, to_addr: int) -> Optional[bytes]:
    """Build an ``E9 rel32`` JMP instruction, or None if out of range."""
    rel = to_addr - (from_addr + JMP_REL32_SIZE)
    if rel < REL32_MIN or rel > REL32_MAX:
        return None
    return b'\xE9' + struct.pack('<i', rel)
