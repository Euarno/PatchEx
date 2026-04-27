# -*- coding: utf-8 -*-
"""
PatchEx - Patch record & persistent history (netnode-backed).

Each patch is recorded with its original bytes so that it can be fully
undone.  Records are persisted in the IDB via a netnode so they survive
save/load cycles.
"""

from __future__ import annotations

import json
import time
import traceback
from typing import Dict, List, Optional, Tuple

import ida_bytes
import ida_kernwin
import ida_netnode
import idc

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PLUGIN_NAME = "PatchEx"
NETNODE_TAG = "PatchEx_History"
BLOB_TAG = ord('H')

def _log(msg: str) -> None:
    ida_kernwin.msg(f"[{PLUGIN_NAME}] {msg}\n")


# ---------------------------------------------------------------------------
# Patch Record
# ---------------------------------------------------------------------------

class PatchRecord:
    """One recorded patch, with enough info to undo it."""

    __slots__ = (
        'timestamp',
        'patch_type',       # "in_place" | "cave" | "fill_range"
        'sel_start', 'sel_end',
        'cave_start', 'cave_end',
        'asm_text',
        'patched_sel_bytes',
        'patched_cave_bytes',
        'original_sel_bytes',   # bytes before patching (selection)
        'original_cave_bytes',  # bytes before patching (cave region)
        'comment',
    )

    def __init__(self, *,
                 patch_type: str = "in_place",
                 sel_start: int = 0, sel_end: int = 0,
                 cave_start: int = 0, cave_end: int = 0,
                 asm_text: str = "",
                 original_sel_bytes: bytes = b"",
                 original_cave_bytes: bytes = b"",
                 patched_sel_bytes: bytes = b"",
                 patched_cave_bytes: bytes = b"",
                 comment: str = "",
                 timestamp: float = 0.0):
        self.patch_type = patch_type
        self.sel_start = sel_start
        self.sel_end = sel_end
        self.cave_start = cave_start
        self.cave_end = cave_end
        self.asm_text = asm_text
        self.original_sel_bytes = original_sel_bytes
        self.original_cave_bytes = original_cave_bytes
        self.patched_sel_bytes = patched_sel_bytes
        self.patched_cave_bytes = patched_cave_bytes
        self.comment = comment
        self.timestamp = timestamp or time.time()

    # -- serialization --

    def to_dict(self) -> dict:
        return {
            "ts": self.timestamp,
            "pt": self.patch_type,
            "ss": self.sel_start,
            "se": self.sel_end,
            "cs": self.cave_start,
            "ce": self.cave_end,
            "at": self.asm_text,
            "ob_sel": self.original_sel_bytes.hex(),
            "ob_cave": self.original_cave_bytes.hex(),
            "pb_sel": self.patched_sel_bytes.hex(),
            "pb_cave": self.patched_cave_bytes.hex(),
            "cmt": self.comment,
        }

    @classmethod
    def from_dict(cls, d: dict) -> 'PatchRecord':
        return cls(
            timestamp=d.get("ts", 0),
            patch_type=d.get("pt", "in_place"),
            sel_start=d.get("ss", 0),
            sel_end=d.get("se", 0),
            cave_start=d.get("cs", 0),
            cave_end=d.get("ce", 0),
            asm_text=d.get("at", ""),
            original_sel_bytes=bytes.fromhex(d.get("ob_sel", "")),
            original_cave_bytes=bytes.fromhex(d.get("ob_cave", "")),
            patched_sel_bytes=bytes.fromhex(d.get("pb_sel", "")),
            patched_cave_bytes=bytes.fromhex(d.get("pb_cave", "")),
            comment=d.get("cmt", ""),
        )

    # -- display helpers --

    def short_desc(self) -> str:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp))
        sel_size = self.sel_end - self.sel_start
        if self.patch_type == "cave":
            return (f"[{ts}] Cave {self.sel_start:#x} -> {self.cave_start:#x}  "
                    f"({sel_size}B)  {self._asm_preview()}")
        elif self.patch_type == "fill_range":
            return (f"[{ts}] Fill {self.sel_start:#x}..{self.sel_end:#x}  "
                    f"({sel_size}B)  {self._asm_preview()}")
        else:
            return (f"[{ts}] InPlace {self.sel_start:#x}  "
                    f"({sel_size}B)  {self._asm_preview()}")

    def _asm_preview(self) -> str:
        t = self.asm_text.replace('\n', '; ')
        if len(t) > 50:
            t = t[:47] + '...'
        return t


# ---------------------------------------------------------------------------
# Public: record a patch (called BEFORE writing bytes)
# ---------------------------------------------------------------------------

def record_patch(*,
                 patch_type: str,
                 sel_start: int, sel_end: int,
                 cave_start: int, cave_end: int,
                 asm_text: str,
                 comment: str = "") -> PatchRecord:
    """Capture current bytes and create a PatchRecord.

    Call this BEFORE actually writing the patch bytes so that the
    original bytes are correctly preserved for undo.
    """
    rec = build_patch_record(
        patch_type=patch_type,
        sel_start=sel_start, sel_end=sel_end,
        cave_start=cave_start, cave_end=cave_end,
        asm_text=asm_text,
        comment=comment,
    )

    _history_append(rec)
    return rec


def build_patch_record(*,
                       patch_type: str,
                       sel_start: int, sel_end: int,
                       cave_start: int, cave_end: int,
                       asm_text: str,
                       patched_sel_bytes: bytes = b"",
                       patched_cave_bytes: bytes = b"",
                       comment: str = "") -> PatchRecord:
    """Build a PatchRecord without committing it to persistent history."""
    orig_sel = _read_bytes_safe(sel_start, sel_end - sel_start) if sel_end > sel_start else b""
    orig_cave = _read_bytes_safe(cave_start, cave_end - cave_start) if cave_end > cave_start else b""

    return PatchRecord(
        patch_type=patch_type,
        sel_start=sel_start, sel_end=sel_end,
        cave_start=cave_start, cave_end=cave_end,
        asm_text=asm_text,
        original_sel_bytes=orig_sel,
        original_cave_bytes=orig_cave,
        patched_sel_bytes=patched_sel_bytes,
        patched_cave_bytes=patched_cave_bytes,
        comment=comment,
    )


def commit_patch_record(rec: PatchRecord) -> None:
    """Append a fully-applied patch record to history."""
    _history_append(rec)


def _read_bytes_safe(ea: int, size: int) -> bytes:
    buf = bytearray()
    for i in range(size):
        try:
            buf.append(ida_bytes.get_byte(ea + i))
        except Exception:
            buf.append(0)
    return bytes(buf)


# ---------------------------------------------------------------------------
# Undo
# ---------------------------------------------------------------------------

def undo_patch(rec: PatchRecord) -> Tuple[bool, str]:
    """Restore original bytes stored in *rec*.

    Returns (success, message).
    """
    try:
        # Restore selection region
        if rec.original_sel_bytes and rec.sel_end > rec.sel_start:
            if rec.patched_sel_bytes:
                cur = _read_bytes_safe(rec.sel_start, len(rec.patched_sel_bytes))
                if cur != rec.patched_sel_bytes:
                    return (False, "Undo refused: selection bytes were modified after this patch")
            ida_bytes.patch_bytes(rec.sel_start, rec.original_sel_bytes)
            _refresh_safe(rec.sel_start, rec.sel_end)

        # Restore cave region
        if rec.original_cave_bytes and rec.cave_end > rec.cave_start:
            if rec.patched_cave_bytes:
                cur = _read_bytes_safe(rec.cave_start, len(rec.patched_cave_bytes))
                if cur != rec.patched_cave_bytes:
                    return (False, "Undo refused: cave bytes were modified after this patch")
            ida_bytes.patch_bytes(rec.cave_start, rec.original_cave_bytes)
            _refresh_safe(rec.cave_start, rec.cave_end)

        msg = f"Undo applied: {rec.short_desc()}"
        _log(msg)
        return (True, msg)

    except Exception as e:
        msg = f"Undo failed: {e}"
        _log(msg)
        return (False, msg)


def _refresh_safe(start: int, end: int) -> None:
    try:
        import ida_auto
        try:
            ida_bytes.del_items(start, ida_bytes.DELIT_SIMPLE, end - start)
        except Exception:
            ida_bytes.del_items(start, ida_bytes.DELIT_EXPAND, end - start)
        ida_auto.auto_make_code(start)
        ida_auto.plan_range(start, end)
        ida_kernwin.refresh_idaview_anyway()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# History (in-memory + netnode)
# ---------------------------------------------------------------------------

_history: List[PatchRecord] = []
_loaded = False


def _ensure_loaded() -> None:
    global _loaded, _history
    if _loaded:
        return
    _loaded = True
    _history = _load_from_netnode()


def get_history() -> List[PatchRecord]:
    """Return the full history (newest-last)."""
    _ensure_loaded()
    return list(_history)


def _history_append(rec: PatchRecord) -> None:
    _ensure_loaded()
    _history.append(rec)
    _save_to_netnode()


def remove_from_history(rec: PatchRecord) -> None:
    """Remove *rec* from history after undo."""
    _ensure_loaded()
    try:
        _history.remove(rec)
    except ValueError:
        pass
    _save_to_netnode()


def clear_history() -> None:
    global _history, _loaded
    _loaded = True
    _history = []
    _save_to_netnode()


# ---------------------------------------------------------------------------
# Netnode persistence
# ---------------------------------------------------------------------------

def _get_netnode() -> ida_netnode.netnode:
    nn = ida_netnode.netnode()
    if not nn.create(NETNODE_TAG):
        nn = ida_netnode.netnode(NETNODE_TAG)
    return nn


def _save_to_netnode() -> None:
    try:
        blob = json.dumps([r.to_dict() for r in _history]).encode('utf-8')
        nn = _get_netnode()
        nn.setblob(blob, 0, BLOB_TAG)
    except Exception:
        traceback.print_exc()


def _load_from_netnode() -> List[PatchRecord]:
    try:
        nn = ida_netnode.netnode(NETNODE_TAG, 0, False)
        if nn == idc.BADADDR:
            return []
        blob = nn.getblob(0, BLOB_TAG)
        if not blob:
            return []
        data = json.loads(blob.decode('utf-8'))
        return [PatchRecord.from_dict(d) for d in data]
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Reload (e.g. after IDB open)
# ---------------------------------------------------------------------------

def reload_history() -> None:
    global _loaded
    _loaded = False
    _ensure_loaded()
