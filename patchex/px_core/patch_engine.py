# -*- coding: utf-8 -*-
"""
PatchEx - Patch execution engine.

Handles all IDB byte-level operations:
  - In-place patching (overwrite + NOP padding)
  - Cave patching (JMP trampoline + cave payload + JMP back)
  - Range filling (NOP fill etc.)
  - IDA re-analysis after patching
  - Undo / restore
"""

from __future__ import annotations

import re
import time
import traceback
from typing import Dict, List, Optional, Tuple, Set

import ida_bytes
import ida_segment
import ida_ua
import ida_auto
import ida_name
import ida_funcs
import ida_kernwin
import idc
import idautils

from .arch_info import ArchInfo, JMP_REL32_SIZE, X86_NOP, FILL_VALUES
from .assembler import assemble, make_jmp_rel32, AssembleResult

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

PLUGIN_NAME = "PatchEx"

def _log(msg: str) -> None:
    ida_kernwin.msg(f"[{PLUGIN_NAME}] {msg}\n")

def _warn(msg: str) -> None:
    ida_kernwin.warning(f"[{PLUGIN_NAME}] {msg}")

# ---------------------------------------------------------------------------
# IDA helpers: read / classify / decode / disassemble
# ---------------------------------------------------------------------------

def read_bytes(ea: int, size: int) -> bytes:
    return bytes(ida_bytes.get_byte(ea + i) for i in range(size))


def classify_ea(ea: int) -> str:
    if not ida_bytes.is_mapped(ea):
        return "unmapped"
    flags = ida_bytes.get_flags(ea)
    if ida_bytes.is_tail(flags):
        return "tail"
    if ida_bytes.is_code(flags):
        return "code"
    if ida_bytes.is_data(flags):
        if ida_bytes.is_align(flags):
            return "align"
        return "data"
    return "unknown"


def get_selection_range() -> Optional[Tuple[int, int]]:
    """Return the current IDA disassembly selection as (start, end), or None."""
    try:
        viewer = ida_kernwin.get_current_viewer()
        if viewer is not None:
            result = ida_kernwin.read_range_selection(viewer)
            if isinstance(result, tuple):
                if len(result) == 3:
                    ok, s, e = result
                elif len(result) == 2:
                    s, e = result
                    ok = True
                else:
                    ok = False
                if ok and isinstance(s, int) and isinstance(e, int) and s < e:
                    return (s, e)
    except Exception:
        pass
    try:
        s = idc.read_selection_start()
        e = idc.read_selection_end()
        if s != idc.BADADDR and e != idc.BADADDR and s < e:
            return (s, e)
    except Exception:
        pass
    return None


def get_cursor_ea() -> int:
    """Return current cursor address (single instruction, no selection)."""
    try:
        ea = ida_kernwin.get_screen_ea()
        if ea is not None and ea != idc.BADADDR:
            return ea
    except Exception:
        pass
    return idc.BADADDR


def disassemble_range(start: int, end: int) -> str:
    """Produce Keystone-friendly disassembly text from IDA."""
    lines: List[str] = []
    ea = start
    while ea < end:
        insn = ida_ua.insn_t()
        length = ida_ua.decode_insn(insn, ea)
        if length <= 0:
            break
        try:
            raw = idc.generate_disasm_line(ea, 0)
        except Exception:
            raw = idc.GetDisasm(ea) if hasattr(idc, 'GetDisasm') else ""
        if raw:
            for marker in (' ; ', ' // '):
                idx = raw.find(marker)
                if idx != -1:
                    raw = raw[:idx]
            line = raw.strip()
            line = re.sub(r'\b[cdefgs]s:', '', line)
        else:
            line = f"db 0x{ida_bytes.get_byte(ea):02X}"
        if line:
            lines.append(line)
        ea += length
    return '\n'.join(lines)


MAX_LISTING_BYTES = 4096
MAX_LISTING_ITEMS = 512
MAX_CAVE_SCAN_BYTES = 0
MAX_CAVE_RESULTS = 0


def disassemble_range_with_bytes(start: int, end: int) -> str:
    """Produce a compact bytes + disassembly listing for UI preview."""
    return format_instruction_listing(read_instruction_listing(start, end))


def read_instruction_listing(start: int, end: int,
                             max_bytes: int = MAX_LISTING_BYTES,
                             max_items: int = MAX_LISTING_ITEMS
                             ) -> List[Tuple[bytes, str]]:
    """Return [(instruction bytes, disassembly text)] for a range."""
    items: List[Tuple[bytes, str]] = []
    ea = start
    hard_end = min(end, start + max_bytes)
    truncated = False
    while ea < hard_end and len(items) < max_items:
        insn = ida_ua.insn_t()
        length = ida_ua.decode_insn(insn, ea)
        if length <= 0:
            length = 1
        try:
            raw = idc.generate_disasm_line(ea, 0)
        except Exception:
            raw = idc.GetDisasm(ea) if hasattr(idc, 'GetDisasm') else ""
        for marker in (' ; ', ' // '):
            idx = raw.find(marker) if raw else -1
            if idx != -1:
                raw = raw[:idx]
        data = read_bytes(ea, min(length, hard_end - ea))
        items.append((data, raw.strip() or ('db 0x%02X' % data[0])))
        ea += length
    if ea < end:
        truncated = True
    if truncated:
        items.append((b"", f"... listing truncated at {max_bytes} bytes / {max_items} items"))
    return items


def format_instruction_listing(items: List[Tuple[bytes, str]]) -> str:
    """Format instruction listing as aligned bytes + disassembly."""
    lines: List[str] = []
    for data, asm in items:
        lines.append(f"{data.hex(' ').upper():<52} {asm}")
    return '\n'.join(lines)


def validate_and_expand_selection(start: int, end: int,
                                  min_bytes: int = 1
                                  ) -> Tuple[int, int, List[str]]:
    """Snap to instruction boundaries and optionally expand to *min_bytes*."""
    warnings: List[str] = []

    head = ida_bytes.get_item_head(start)
    if head != start:
        warnings.append(f"Snapped start {start:#x} to head {head:#x}")
        start = head

    new_end = start
    ea = start
    for _ in range(512):
        insn = ida_ua.insn_t()
        length = ida_ua.decode_insn(insn, ea)
        if length <= 0:
            break
        ea += length
        new_end = ea
        if ea >= end:
            break

    if new_end - start < min_bytes:
        ea = new_end
        for _ in range(16):
            insn = ida_ua.insn_t()
            length = ida_ua.decode_insn(insn, ea)
            if length <= 0:
                break
            ea += length
            new_end = ea
            if new_end - start >= min_bytes:
                break

    if new_end != end:
        warnings.append(
            f"Adjusted to instruction boundary: {start:#x}..{new_end:#x} "
            f"({new_end - start} bytes)")

    return (start, new_end, warnings)


# ---------------------------------------------------------------------------
# Byte-level patch operations
# ---------------------------------------------------------------------------

def apply_patch_bytes(ea: int, data: bytes) -> bool:
    if not data:
        return True
    for off in range(len(data)):
        cur = ea + off
        if not ida_bytes.is_mapped(cur):
            raise RuntimeError(f"Patch target contains unmapped byte at {cur:#x}")
    ok = ida_bytes.patch_bytes(ea, data)
    if ok is False:
        raise RuntimeError(f"ida_bytes.patch_bytes failed at {ea:#x}")
    written = ida_bytes.get_bytes(ea, len(data))
    if written is None:
        raise RuntimeError(f"Could not read back patched bytes at {ea:#x}")
    if bytes(written) != data:
        raise RuntimeError(f"Patch verification failed at {ea:#x}")
    return True


def nop_range(start: int, end: int) -> None:
    if end > start:
        apply_patch_bytes(start, bytes([X86_NOP]) * (end - start))


def _request_ida_refresh() -> None:
    """Refresh views without blocking on full auto-analysis."""
    try:
        ida_kernwin.refresh_idaview_anyway()
    except Exception:
        pass


def refresh_after_patch(start: int, end: int) -> None:
    """Refresh patched bytes without blocking the UI thread.

    Strategy:
      1. Save the parent function boundaries BEFORE touching items.
      2. Undefine only the patched range.
      3. Try to recreate code items instruction-by-instruction.
      4. Queue function/range analysis asynchronously.

    Calling ``ida_auto.auto_wait()`` from the patch button handler can
    easily wedge IDA on complex functions. Keep this path non-blocking.
    """
    func = ida_funcs.get_func(start)
    func_start = func.start_ea if func else 0
    func_end = func.end_ea if func else 0

    try:
        ida_bytes.del_items(start, ida_bytes.DELIT_SIMPLE, end - start)
    except Exception:
        try:
            ida_bytes.del_items(start, ida_bytes.DELIT_EXPAND, end - start)
        except Exception:
            pass

    if func_start:
        func = ida_funcs.get_func(func_start)
        if func is None:
            try:
                ida_funcs.add_func(func_start, func_end)
            except Exception:
                pass
        _reanalyze_func(func_start)
    else:
        ida_auto.plan_range(start, end)

    _request_ida_refresh()


def undefine_range(start: int, end: int) -> None:
    try:
        ida_bytes.del_items(start, ida_bytes.DELIT_EXPAND, end - start)
    except Exception:
        pass
    ida_auto.plan_range(start, end)
    _request_ida_refresh()


def _reanalyze_func(func_or_ea) -> None:
    """Queue function reanalysis without blocking the UI thread."""
    try:
        func = func_or_ea
        if isinstance(func_or_ea, int):
            func = ida_funcs.get_func(func_or_ea)
        if func is None:
            return
        ida_auto.plan_range(func.start_ea, func.end_ea)
    except Exception:
        pass


def create_code_at_cave(cave_start: int, cave_end: int,
                        parent_func_ea: int = 0) -> None:
    """Make cave region code + attach as function tail chunk."""
    try:
        ida_bytes.del_items(cave_start, ida_bytes.DELIT_EXPAND,
                            cave_end - cave_start)
    except Exception:
        pass
    try:
        ida_auto.auto_make_code(cave_start)
        ida_auto.plan_range(cave_start, cave_end)
    except Exception:
        pass

    auto_func = ida_funcs.get_func(cave_start)
    if auto_func and auto_func.start_ea == cave_start:
        try:
            ida_funcs.del_func(cave_start)
        except Exception:
            pass

    if parent_func_ea:
        parent = ida_funcs.get_func(parent_func_ea)
        if parent:
            try:
                ok = ida_funcs.append_func_tail(parent, cave_start, cave_end)
                if ok:
                    _log(f"Cave {cave_start:#x}..{cave_end:#x} attached as chunk of {parent.start_ea:#x}")
            except Exception:
                pass
            _reanalyze_func(parent)
            return

    try:
        ida_funcs.add_func(cave_start, cave_end)
    except Exception:
        pass
    _request_ida_refresh()


# ---------------------------------------------------------------------------
# Cave scanning
# ---------------------------------------------------------------------------

class CaveContentInfo:
    __slots__ = ('code_heads', 'data_heads', 'align_heads', 'total_heads')

    def __init__(self):
        self.code_heads = 0
        self.data_heads = 0
        self.align_heads = 0
        self.total_heads = 0

    @property
    def has_any(self) -> bool:
        return self.total_heads > 0

    @property
    def has_code(self) -> bool:
        return self.code_heads > 0

    @property
    def has_data(self) -> bool:
        return self.data_heads > 0

    def describe(self) -> str:
        if not self.has_any:
            return "clean"
        parts = []
        if self.code_heads:
            parts.append(f"{self.code_heads} code")
        if self.data_heads:
            parts.append(f"{self.data_heads} data")
        if self.align_heads:
            parts.append(f"{self.align_heads} align")
        return f"{' + '.join(parts)} head(s)"

    def warning_text(self) -> Optional[str]:
        if not self.has_any:
            return None
        if self.has_code:
            return (f"Cave has {self.code_heads} CODE head(s) -- "
                    f"patching WILL destroy existing instructions!")
        if self.has_data:
            return (f"Cave has {self.data_heads} DATA head(s) -- "
                    f"may corrupt referenced data.")
        return f"Cave has {self.align_heads} alignment item(s) -- generally safe."


def _analyse_cave(start: int, end: int) -> CaveContentInfo:
    info = CaveContentInfo()
    ea = ida_bytes.next_head(start, end)
    while ea != idc.BADADDR and ea < end:
        flags = ida_bytes.get_flags(ea)
        if ida_bytes.is_code(flags):
            info.code_heads += 1
        elif ida_bytes.is_data(flags):
            if ida_bytes.is_align(flags):
                info.align_heads += 1
            else:
                info.data_heads += 1
        info.total_heads += 1
        ea = ida_bytes.next_head(ea, end)
    return info


class CaveResult:
    __slots__ = ('start', 'end', 'size', 'seg_name', 'content_info', 'insufficient')

    def __init__(self, start: int, end: int, seg_name: str = "",
                 content_info: Optional[CaveContentInfo] = None):
        self.start = start
        self.end = end
        self.size = end - start
        self.seg_name = seg_name
        self.content_info = content_info or CaveContentInfo()
        self.insufficient = False

    @property
    def has_defined_items(self) -> bool:
        return self.content_info.has_any


def scan_caves(fill_set: Set[int],
               scope: str = "executable",
               sel_start: int = 0, sel_end: int = 0,
               max_scan_bytes: int = MAX_CAVE_SCAN_BYTES,
               max_results: int = MAX_CAVE_RESULTS,
               cancel_cb=None,
               progress_cb=None,
               ) -> List[CaveResult]:
    """Scan segments for code caves (contiguous fill bytes)."""
    ranges: List[Tuple[int, int]] = []
    if scope == "current":
        seg = ida_segment.getseg(sel_start)
        if seg:
            ranges.append((seg.start_ea, seg.end_ea))
    elif scope == "executable":
        for seg_ea in idautils.Segments():
            seg = ida_segment.getseg(seg_ea)
            if seg and (seg.perm & ida_segment.SEGPERM_EXEC
                        or seg.type == ida_segment.SEG_CODE):
                ranges.append((seg.start_ea, seg.end_ea))
    else:
        for seg_ea in idautils.Segments():
            seg = ida_segment.getseg(seg_ea)
            if seg:
                ranges.append((seg.start_ea, seg.end_ea))

    total = sum(max(0, e - s) for s, e in ranges)
    caves: List[CaveResult] = []
    scanned = 0
    last_progress = 0
    for rng_s, rng_e in ranges:
        seg = ida_segment.getseg(rng_s)
        seg_name = ida_segment.get_segm_name(seg) if seg else "?"
        run_start = None
        ea = rng_s
        while ea < rng_e:
            if cancel_cb is not None and cancel_cb():
                if run_start is not None:
                    _emit_cave(caves, run_start, ea, seg_name, sel_start, sel_end)
                _log(f"Cave scan cancelled after {scanned} bytes and {len(caves)} results")
                return caves
            if ((max_scan_bytes and scanned >= max_scan_bytes) or
                    (max_results and len(caves) >= max_results)):
                if run_start is not None:
                    _emit_cave(caves, run_start, ea, seg_name, sel_start, sel_end)
                _log(f"Cave scan stopped early after {scanned} bytes and {len(caves)} results")
                return caves
            b = ida_bytes.get_byte(ea)
            scanned += 1
            if progress_cb is not None and total:
                pct = int(scanned * 100 / total)
                if pct >= last_progress + 1:
                    last_progress = pct
                    progress_cb(min(100, pct), scanned, total)
            if b in fill_set:
                if run_start is None:
                    run_start = ea
            else:
                if run_start is not None:
                    _emit_cave(caves, run_start, ea, seg_name, sel_start, sel_end)
                    run_start = None
            ea += 1
        if run_start is not None:
            _emit_cave(caves, run_start, ea, seg_name, sel_start, sel_end)

    return caves


def cave_scan_ranges(scope: str = "executable",
                     sel_start: int = 0) -> List[Tuple[int, int, str]]:
    """Return candidate scan ranges as (start, end, segment_name)."""
    ranges: List[Tuple[int, int, str]] = []
    if scope == "current":
        seg = ida_segment.getseg(sel_start)
        if seg:
            ranges.append((seg.start_ea, seg.end_ea, ida_segment.get_segm_name(seg) or "?"))
    elif scope == "executable":
        for seg_ea in idautils.Segments():
            seg = ida_segment.getseg(seg_ea)
            if seg and (seg.perm & ida_segment.SEGPERM_EXEC
                        or seg.type == ida_segment.SEG_CODE):
                ranges.append((seg.start_ea, seg.end_ea, ida_segment.get_segm_name(seg) or "?"))
    else:
        for seg_ea in idautils.Segments():
            seg = ida_segment.getseg(seg_ea)
            if seg:
                ranges.append((seg.start_ea, seg.end_ea, ida_segment.get_segm_name(seg) or "?"))
    return ranges


def _emit_cave(caves, start, end, seg_name, excl_s, excl_e):
    if excl_s < excl_e:
        if start < excl_e and end > excl_s:
            return
    ci = _analyse_cave(start, end)
    caves.append(CaveResult(start, end, seg_name, ci))


def filter_caves(caves: List[CaveResult], min_size: int) -> List[CaveResult]:
    return [c for c in caves if c.size >= min_size]


# ---------------------------------------------------------------------------
# Overwritable section scanning (e.g. .eh_frame for Linux ELF patching)
# ---------------------------------------------------------------------------

# Sections whose content is safe to overwrite in CTF / AWDP scenarios.
# They are only used for C++ exception handling, debug info, or metadata —
# pure-C programs never need them at runtime.
OVERWRITABLE_SECTIONS: Set[str] = {
    ".eh_frame",
    ".eh_frame_hdr",
    ".gcc_except_table",
    ".note.gnu.build-id",
    ".note.ABI-tag",
    ".note.gnu.property",
    ".comment",
}


class OverwritableContentInfo(CaveContentInfo):
    """Extended content info for overwritable sections."""

    def __init__(self, section_name: str = ""):
        super().__init__()
        self.section_name = section_name

    def describe(self) -> str:
        base = super().describe()
        return f"overwritable ({self.section_name}) {base}"

    def warning_text(self) -> Optional[str]:
        return (f"Section '{self.section_name}' contains DWARF/metadata that "
                f"will be overwritten. Safe for CTF/AWDP (C programs).")


def scan_overwritable_sections(
    sel_start: int = 0, sel_end: int = 0,
    min_size: int = 1,
    extra_names: Optional[Set[str]] = None,
) -> List[CaveResult]:
    """Scan for overwritable ELF sections (.eh_frame, etc.).

    Unlike ``scan_caves`` which looks for contiguous fill-byte runs, this
    function returns the **entire** section as a usable cave — the caller
    is expected to overwrite existing DWARF / metadata content.

    Parameters
    ----------
    sel_start, sel_end : int
        Current selection to exclude (avoid patching over ourselves).
    min_size : int
        Minimum section size to include in results.
    extra_names : set[str] | None
        Additional section names to consider overwritable.

    Returns
    -------
    list[CaveResult]
        One entry per qualifying section found.
    """
    target_names = set(OVERWRITABLE_SECTIONS)
    if extra_names:
        target_names |= extra_names

    results: List[CaveResult] = []

    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        if seg is None:
            continue
        seg_name = ida_segment.get_segm_name(seg) or ""

        # Check if segment name matches any known overwritable section.
        # IDA may prefix names (e.g. ".eh_frame" or "LOAD" with renamed
        # sub-segments), so try exact match first, then substring.
        matched_name = ""
        for tname in target_names:
            if seg_name == tname or seg_name.endswith(tname):
                matched_name = tname
                break
        if not matched_name:
            continue

        start = seg.start_ea
        end = seg.end_ea
        size = end - start

        if size < min_size:
            continue

        # Skip if it overlaps with the current selection
        if sel_start < sel_end:
            if start < sel_end and end > sel_start:
                continue

        # Build content info
        ci = OverwritableContentInfo(matched_name)
        ea = ida_bytes.next_head(start, end)
        while ea != idc.BADADDR and ea < end:
            flags = ida_bytes.get_flags(ea)
            if ida_bytes.is_code(flags):
                ci.code_heads += 1
            elif ida_bytes.is_data(flags):
                if ida_bytes.is_align(flags):
                    ci.align_heads += 1
                else:
                    ci.data_heads += 1
            ci.total_heads += 1
            ea = ida_bytes.next_head(ea, end)

        results.append(CaveResult(start, end, seg_name, ci))

    # Sort: prefer .eh_frame first (largest, most reliable), then by size
    def _sort_key(c: CaveResult) -> tuple:
        ci = c.content_info
        name = ci.section_name if isinstance(ci, OverwritableContentInfo) else ""
        # Prefer .eh_frame > .eh_frame_hdr > .gcc_except_table > others
        priority = {
            ".eh_frame": 0,
            ".eh_frame_hdr": 1,
            ".gcc_except_table": 2,
        }
        return (priority.get(name, 9), -c.size)

    results.sort(key=_sort_key)
    return results


def select_best_cave(caves: List[CaveResult], want: int, origin: int = 0
                     ) -> Optional[CaveResult]:
    if not caves:
        return None
    fitting = [c for c in caves if c.size >= want]
    if fitting:
        fitting.sort(key=lambda c: (c.has_defined_items, c.size, abs(c.start - origin)))
        return fitting[0]
    largest = max(caves, key=lambda c: c.size)
    largest.insufficient = True
    return largest


# ---------------------------------------------------------------------------
# Patch strategy decision
# ---------------------------------------------------------------------------

class PatchStrategy:
    """The result of analyzing whether in-place or cave patch is needed."""
    IN_PLACE = "in_place"
    CAVE     = "cave"
    ERROR    = "error"

    __slots__ = ('strategy', 'asm_result', 'sel_start', 'sel_end', 'sel_size',
                 'code_size', 'nop_padding', 'warnings', 'errors')

    def __init__(self):
        self.strategy: str = self.ERROR
        self.asm_result: Optional[AssembleResult] = None
        self.sel_start: int = 0
        self.sel_end: int = 0
        self.sel_size: int = 0
        self.code_size: int = 0
        self.nop_padding: int = 0
        self.warnings: List[str] = []
        self.errors: List[str] = []

    @property
    def fits_in_place(self) -> bool:
        return self.strategy == self.IN_PLACE

    @property
    def needs_cave(self) -> bool:
        return self.strategy == self.CAVE


def decide_strategy(asm_text: str, sel_start: int, sel_end: int,
                    arch_info: ArchInfo) -> PatchStrategy:
    """Determine whether in-place or cave patch is needed."""
    ps = PatchStrategy()
    ps.sel_start = sel_start
    ps.sel_end = sel_end
    ps.sel_size = sel_end - sel_start

    ar = assemble(asm_text, sel_start, arch_info)
    ps.asm_result = ar

    if ar.error:
        ps.errors.append(ar.error)
        return ps

    ps.code_size = ar.size
    ps.warnings = list(ar.warnings)

    if ar.size <= ps.sel_size:
        ps.strategy = PatchStrategy.IN_PLACE
        ps.nop_padding = ps.sel_size - ar.size
    else:
        ps.strategy = PatchStrategy.CAVE
        if ps.sel_size < JMP_REL32_SIZE:
            ps.errors.append(
                f"Selection too small for JMP trampoline "
                f"({ps.sel_size} < {JMP_REL32_SIZE} bytes)")

    return ps


# ---------------------------------------------------------------------------
# Apply: In-Place patch
# ---------------------------------------------------------------------------

def apply_inplace(asm_text: str, sel_start: int, sel_end: int,
                  arch_info: ArchInfo) -> Tuple[bool, str, Optional['PatchRecord']]:
    """Apply an in-place patch: overwrite + NOP padding."""
    ar = assemble(asm_text, sel_start, arch_info)
    if not ar.ok:
        return (False, f"Assembly failed: {ar.error}", None)

    sel_size = sel_end - sel_start
    if ar.size > sel_size:
        return (False, f"Code ({ar.size}B) exceeds selection ({sel_size}B)", None)

    from .patch_record import build_patch_record, commit_patch_record

    patched = ar.code + bytes([X86_NOP]) * (sel_size - ar.size)
    rec = build_patch_record(
        patch_type="in_place",
        sel_start=sel_start, sel_end=sel_end,
        cave_start=0, cave_end=0,
        asm_text=asm_text,
        patched_sel_bytes=patched,
    )

    try:
        apply_patch_bytes(sel_start, patched)
    except Exception:
        if rec.original_sel_bytes:
            ida_bytes.patch_bytes(sel_start, rec.original_sel_bytes)
        raise

    commit_patch_record(rec)
    nop_start = sel_start + ar.size

    meta = (f"[{PLUGIN_NAME}] In-Place Patch: {ar.size}B code + "
            f"{sel_end - nop_start}B NOP")
    idc.set_cmt(sel_start, meta, 1)

    refresh_after_patch(sel_start, sel_end)

    msg = (f"In-Place Patch applied at {sel_start:#x}..{sel_end:#x}: "
           f"{ar.size}B code + {sel_end - nop_start}B NOP")
    _log(msg)
    return (True, msg, rec)


# ---------------------------------------------------------------------------
# Apply: Cave (Trampoline) patch
# ---------------------------------------------------------------------------

def apply_cave_patch(asm_text: str, sel_start: int, sel_end: int,
                     cave_start: int, cave_end: int,
                     arch_info: ArchInfo) -> Tuple[bool, str, Optional['PatchRecord']]:
    """Apply a cave (trampoline) patch."""
    ar = assemble(asm_text, cave_start, arch_info)
    if not ar.ok:
        return (False, f"Assembly failed: {ar.error}", None)

    want_size = ar.size + JMP_REL32_SIZE
    if cave_end - cave_start < want_size:
        return (False, f"Cave too small: need {want_size}B, have {cave_end - cave_start}B", None)

    if sel_end - sel_start < JMP_REL32_SIZE:
        return (False, f"Selection too small for JMP ({sel_end - sel_start} < {JMP_REL32_SIZE})", None)

    jmp_to_cave = make_jmp_rel32(sel_start, cave_start)
    if jmp_to_cave is None:
        return (False, f"Cave too far from selection (rel32 overflow)", None)

    jmp_back_addr = cave_start + ar.size
    jmp_back = make_jmp_rel32(jmp_back_addr, sel_end)
    if jmp_back is None:
        return (False, f"Cave end too far from selection end (rel32 overflow)", None)

    from .patch_record import build_patch_record, commit_patch_record
    cave_used_end = cave_start + want_size
    sel_patch = jmp_to_cave + bytes([X86_NOP]) * (sel_end - sel_start - JMP_REL32_SIZE)
    cave_patch = ar.code + jmp_back
    rec = build_patch_record(
        patch_type="cave",
        sel_start=sel_start, sel_end=sel_end,
        cave_start=cave_start, cave_end=cave_used_end,
        asm_text=asm_text,
        patched_sel_bytes=sel_patch,
        patched_cave_bytes=cave_patch,
    )

    try:
        apply_patch_bytes(sel_start, sel_patch)
        apply_patch_bytes(cave_start, cave_patch)
    except Exception:
        if rec.original_sel_bytes:
            ida_bytes.patch_bytes(sel_start, rec.original_sel_bytes)
        if rec.original_cave_bytes:
            ida_bytes.patch_bytes(cave_start, rec.original_cave_bytes)
        raise

    commit_patch_record(rec)

    refresh_after_patch(sel_start, sel_end)
    create_code_at_cave(cave_start, cave_used_end, parent_func_ea=sel_start)

    label = f"cave_for_{sel_start:X}"
    ida_name.set_name(cave_start, label, ida_name.SN_NOWARN | ida_name.SN_NOCHECK)

    meta_sel = (f"[{PLUGIN_NAME}] Trampoline -> {label} @ {cave_start:#x}")
    meta_cave = (f"[{PLUGIN_NAME}] Cave from {sel_start:#x}: "
                 f"{ar.size}B code + {JMP_REL32_SIZE}B JMP = {want_size}B")
    idc.set_cmt(sel_start, meta_sel, 1)
    idc.set_cmt(cave_start, meta_cave, 1)

    msg = (f"Cave Patch applied: {sel_start:#x} -> {cave_start:#x}, "
           f"{ar.size}B code + {JMP_REL32_SIZE}B JMP")
    _log(msg)
    return (True, msg, rec)


# ---------------------------------------------------------------------------
# Apply: Fill Range
# ---------------------------------------------------------------------------

def apply_fill_range(asm_text: str, addr_begin: int, addr_end: int,
                     arch_info: ArchInfo) -> Tuple[bool, str, Optional['PatchRecord']]:
    """Fill [addr_begin, addr_end) by repeating *asm_text* + NOP padding."""
    ar = assemble(asm_text, addr_begin, arch_info)
    if not ar.ok:
        return (False, f"Assembly failed: {ar.error}", None)

    size = addr_end - addr_begin
    pattern = ar.code
    fill_data = bytearray()
    while len(fill_data) + len(pattern) <= size:
        fill_data.extend(pattern)
    while len(fill_data) < size:
        fill_data.append(X86_NOP)

    from .patch_record import build_patch_record, commit_patch_record
    rec = build_patch_record(
        patch_type="fill_range",
        sel_start=addr_begin, sel_end=addr_end,
        cave_start=0, cave_end=0,
        asm_text=asm_text,
        patched_sel_bytes=bytes(fill_data),
    )

    try:
        apply_patch_bytes(addr_begin, bytes(fill_data))
    except Exception:
        if rec.original_sel_bytes:
            ida_bytes.patch_bytes(addr_begin, rec.original_sel_bytes)
        raise
    commit_patch_record(rec)
    refresh_after_patch(addr_begin, addr_end)

    meta = (f"[{PLUGIN_NAME}] Fill Range: {size}B with '{asm_text.strip()}'")
    idc.set_cmt(addr_begin, meta, 1)

    msg = f"Filled {addr_begin:#x}..{addr_end:#x} ({size}B)"
    _log(msg)
    return (True, msg, rec)


def apply_raw_bytes(data: bytes, addr_begin: int, addr_end: int,
                    pad_byte: Optional[int] = None
                    ) -> Tuple[bool, str, Optional['PatchRecord']]:
    """Apply raw bytes to [addr_begin, addr_end).

    If *pad_byte* is provided and data is shorter than the target range, the
    remaining bytes are padded.  Oversized data is rejected by this low-level
    helper; callers can choose cave patching explicitly.
    """
    size = addr_end - addr_begin
    if size <= 0:
        return (False, "Invalid target range", None)
    if len(data) > size:
        return (False, f"Byte patch ({len(data)}B) exceeds selection ({size}B)", None)
    if len(data) < size:
        if pad_byte is None:
            return (False, f"Byte patch ({len(data)}B) is shorter than selection ({size}B)", None)
        data = data + bytes([pad_byte & 0xFF]) * (size - len(data))

    from .patch_record import build_patch_record, commit_patch_record
    rec = build_patch_record(
        patch_type="raw_bytes",
        sel_start=addr_begin, sel_end=addr_end,
        cave_start=0, cave_end=0,
        asm_text=data.hex(" ").upper(),
        patched_sel_bytes=data,
    )

    try:
        apply_patch_bytes(addr_begin, data)
    except Exception:
        if rec.original_sel_bytes:
            ida_bytes.patch_bytes(addr_begin, rec.original_sel_bytes)
        raise
    commit_patch_record(rec)
    refresh_after_patch(addr_begin, addr_end)
    idc.set_cmt(addr_begin, f"[{PLUGIN_NAME}] Raw bytes patch: {len(data)}B", 1)
    msg = f"Raw byte patch applied at {addr_begin:#x}..{addr_end:#x} ({len(data)}B)"
    _log(msg)
    return (True, msg, rec)


