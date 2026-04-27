# -*- coding: utf-8 -*-
"""
PatchEx - Main patch dialog.

Uses the default Qt/IDA style.

Workflow:
 1. User right-clicks a selection and opens PatchEx.
 2. Selection bytes / address shown at the top.
 3. User types assembly code.
 4. On every edit the code is assembled in the background; the status
    bar shows: "In-Place (XB code + YB NOP)" or "Cave Patch required
    (code XB > selection YB)".
 5. If in-place: user clicks [Patch].
 6. If cave required: user clicks [Find Cave] -> cave list -> picks one -> [Patch].
 7. History tab shows all patches with [Undo] button.
"""

from __future__ import annotations

import traceback
from typing import List, Optional, Tuple

try:
    from PyQt5 import QtCore, QtGui, QtWidgets
    from PyQt5.QtCore import Qt
    HAS_PYQT5 = True
except ImportError:
    HAS_PYQT5 = False

import ida_kernwin
import ida_ida
import ida_bytes
import idc

from px_core.arch_info import ArchInfo, JMP_REL32_SIZE, FILL_VALUES
from px_core.assembler import assemble
from px_core.patch_engine import (
    apply_inplace, apply_cave_patch, apply_raw_bytes,
    decide_strategy, PatchStrategy,
    scan_caves, filter_caves, select_best_cave,
    scan_overwritable_sections,
    disassemble_range, get_selection_range, get_cursor_ea,
    disassemble_range_with_bytes, read_bytes, read_instruction_listing,
    cave_scan_ranges,
    validate_and_expand_selection,
    CaveResult, CaveContentInfo,
)
from px_core.byte_utils import ByteParseError, format_hex, parse_byte_text
from px_core.patch_record import (
    get_history, undo_patch, remove_from_history, PatchRecord,
)
from px_ui.widgets import (
    AsmEditor, StatusBar, CaveTable, HistoryTable, make_separator,
)

PLUGIN_NAME = "PatchEx"

def _log(msg: str) -> None:
    ida_kernwin.msg(f"[{PLUGIN_NAME}] {msg}\n")


def _ranges_overlap(s1: int, e1: int, s2: int, e2: int) -> bool:
    """Return True if two half-open ranges [s1,e1) and [s2,e2) overlap."""
    if e1 <= s1 or e2 <= s2:
        return False
    return s1 < e2 and s2 < e1


def _paired_bytes_asm(data: bytes, asm_text: str) -> str:
    """Best-effort linked bytes/asm preview."""
    asm_lines = [ln for ln in asm_text.splitlines() if ln.strip()]
    if not data:
        return asm_text
    if not asm_lines:
        return format_hex(data)
    # Without a decoder outside IDA item creation, use a compact full-byte
    # block plus resolved asm.  This keeps byte truth visible for patch review.
    return f"{format_hex(data)}\n\n{asm_text}"


def _format_listing(listing, fallback_data: bytes = b"", fallback_asm: str = "") -> str:
    if listing:
        return "\n".join(
            f"{chunk.hex(' ').upper():<52} {asm}"
            for chunk, asm in listing
        )
    return _paired_bytes_asm(fallback_data, fallback_asm)


def _bytes_patch_preview(original: bytes, patched_input: bytes, padded: bytes) -> str:
    lines = ["Original:"]
    lines.append(format_hex(original) if original else "(empty)")
    lines.append("")
    lines.append(f"Input bytes ({len(patched_input)}B):")
    lines.append(format_hex(patched_input) if patched_input else "(empty)")
    if len(padded) != len(patched_input):
        lines.append("")
        lines.append(f"Final bytes with padding ({len(padded)}B):")
        lines.append(format_hex(padded))
    return "\n".join(lines)


def _format_bytes_with_original_asm(byte_lines: list[bytes], original_listing) -> str:
    lines = []
    for idx, chunk in enumerate(byte_lines):
        asm = original_listing[idx][1] if idx < len(original_listing) else ""
        lines.append(f"{chunk.hex(' ').upper():<52} {asm}")
    if not lines:
        return ""
    return "\n".join(lines)


def _is_elf_idb() -> bool:
    try:
        ft = ida_ida.inf_get_filetype()
        elf = getattr(ida_ida, "f_ELF", None)
        if elf is not None:
            return ft == elf
    except Exception:
        pass
    try:
        ft = idc.get_inf_attr(idc.INF_FILETYPE)
        elf = getattr(idc, "FT_ELF", None)
        if elf is not None:
            return ft == elf
    except Exception:
        pass
    return False


if HAS_PYQT5:
    class CaveScanWorker(QtCore.QObject):
        progress = QtCore.pyqtSignal(int, int, int)
        finished = QtCore.pyqtSignal(list, int)
        failed = QtCore.pyqtSignal(str)

        CHUNK_SIZE = 1024 * 1024

        def __init__(self, fill_set, ranges, sel_start, sel_end):
            super().__init__()
            self.fill_set = set(fill_set)
            self.ranges = list(ranges)
            self.sel_start = sel_start
            self.sel_end = sel_end
            self._cancelled = False

        def cancel(self):
            self._cancelled = True

        def run(self):
            try:
                raw = self._scan_ranges()
                self.finished.emit(raw, len(raw))
            except Exception as e:
                self.failed.emit(str(e))

        def _scan_ranges(self):
            caves = []
            total = sum(max(0, e - s) for s, e, _name in self.ranges)
            done = 0
            last_pct = -1
            run_start = None
            run_seg = "?"

            for start, end, seg_name in self.ranges:
                ea = start
                while ea < end:
                    if self._cancelled:
                        if run_start is not None:
                            caves.append(CaveResult(run_start, ea, run_seg, CaveContentInfo()))
                        return caves
                    want = min(self.CHUNK_SIZE, end - ea)
                    base = ea
                    data = self._read_chunk(base, want)
                    if not data:
                        ea += want
                        done += want
                        continue
                    for off, b in enumerate(data):
                        cur = base + off
                        if b in self.fill_set:
                            if run_start is None:
                                run_start = cur
                                run_seg = seg_name
                        else:
                            if run_start is not None:
                                self._emit_if_not_selection(caves, run_start, cur, run_seg)
                                run_start = None
                    ea += len(data)
                    done += len(data)
                    if total:
                        pct = min(100, int(done * 100 / total))
                        if pct != last_pct:
                            last_pct = pct
                            self.progress.emit(pct, done, total)
                if run_start is not None:
                    self._emit_if_not_selection(caves, run_start, end, run_seg)
                    run_start = None
            return caves

        def _read_chunk(self, ea, size):
            holder = {"data": b""}

            def _read():
                try:
                    data = ida_bytes.get_bytes(ea, size)
                    holder["data"] = bytes(data) if data else b""
                except Exception:
                    holder["data"] = b""
                return 1

            ida_kernwin.execute_sync(_read, ida_kernwin.MFF_READ)
            return holder["data"]

        def _emit_if_not_selection(self, caves, start, end, seg_name):
            if self.sel_start < self.sel_end and start < self.sel_end and end > self.sel_start:
                return
            caves.append(CaveResult(start, end, seg_name, CaveContentInfo()))


# ===========================================================================
# Main Dialog
# ===========================================================================

if HAS_PYQT5:

    class PatchExDialog(QtWidgets.QDialog):
        """The single unified Patch dialog."""

        # Cave fill byte presets (label -> byte set)
        CAVE_FILL_PRESETS = [
            ("INT3 (0xCC)",                {0xCC}),
            ("NOP (0x90)",                 {0x90}),
            ("Zero (0x00)",                {0x00}),
            ("INT3 + Zero (0xCC, 0x00)",   {0xCC, 0x00}),
            ("INT3 + NOP (0xCC, 0x90)",    {0xCC, 0x90}),
            ("All (0xCC, 0x90, 0x00)",     {0xCC, 0x00, 0x90}),
        ]

        def __init__(self, parent=None):
            super().__init__(parent)
            self.setWindowTitle(f"{PLUGIN_NAME} - Universal Patcher")
            self.setMinimumSize(860, 560)

            self.arch_info = ArchInfo()
            self.sel_start: int = 0
            self.sel_end: int = 0
            self.current_strategy: Optional[PatchStrategy] = None
            self.current_raw_bytes: bytes = b""
            self.original_listing = []
            self._syncing_original = False
            self._cave_thread = None
            self._cave_worker = None
            self._cave_need = 0
            self.caves: List[CaveResult] = []
            self.selected_cave: Optional[CaveResult] = None
            self._input_timer = QtCore.QTimer(self)
            self._input_timer.setSingleShot(True)
            self._input_timer.setInterval(180)
            self._input_timer.timeout.connect(self._on_asm_changed)

            self._build_ui()
            self._connect_signals()
            self._init_selection()
            self._update_original_asm()
            self._on_asm_changed()

        # ---------------------------------------------------------------
        # UI construction
        # ---------------------------------------------------------------

        def _build_ui(self):
            root = QtWidgets.QVBoxLayout(self)
            root.setSpacing(6)

            tabs = QtWidgets.QTabWidget()
            root.addWidget(tabs)

            # --- Tab 1: Patch ---
            patch_tab = QtWidgets.QWidget()
            patch_layout = QtWidgets.QVBoxLayout(patch_tab)
            patch_layout.setSpacing(6)

            # Selection info
            sel_group = QtWidgets.QGroupBox("Selection")
            sel_gl = QtWidgets.QGridLayout(sel_group)

            sel_gl.addWidget(QtWidgets.QLabel("Start:"), 0, 0)
            self.lbl_sel_start = QtWidgets.QLabel("-")
            self.lbl_sel_start.setFont(QtGui.QFont("Consolas", 9))
            sel_gl.addWidget(self.lbl_sel_start, 0, 1)

            sel_gl.addWidget(QtWidgets.QLabel("End:"), 0, 2)
            self.lbl_sel_end = QtWidgets.QLabel("-")
            self.lbl_sel_end.setFont(QtGui.QFont("Consolas", 9))
            sel_gl.addWidget(self.lbl_sel_end, 0, 3)

            sel_gl.addWidget(QtWidgets.QLabel("Size:"), 0, 4)
            self.lbl_sel_size = QtWidgets.QLabel("-")
            self.lbl_sel_size.setFont(QtGui.QFont("Consolas", 9))
            sel_gl.addWidget(self.lbl_sel_size, 0, 5)

            sel_gl.addWidget(QtWidgets.QLabel("Arch:"), 1, 0)
            self.lbl_arch = QtWidgets.QLabel("-")
            sel_gl.addWidget(self.lbl_arch, 1, 1, 1, 5)

            patch_layout.addWidget(sel_group)

            # Original ASM (read-only)
            orig_group = QtWidgets.QGroupBox("Original Bytes / Assembly")
            orig_vl = QtWidgets.QVBoxLayout(orig_group)
            self.txt_original = QtWidgets.QPlainTextEdit()
            self.txt_original.setReadOnly(True)
            self.txt_original.setFont(QtGui.QFont("Consolas", 10))
            orig_vl.addWidget(self.txt_original)
            patch_layout.addWidget(orig_group, 1)

            work_splitter = QtWidgets.QSplitter(Qt.Horizontal)
            patch_layout.addWidget(work_splitter, 2)

            left_pane = QtWidgets.QWidget()
            left_layout = QtWidgets.QVBoxLayout(left_pane)
            left_layout.setContentsMargins(0, 0, 0, 0)
            left_layout.setSpacing(6)

            right_pane = QtWidgets.QWidget()
            right_layout = QtWidgets.QVBoxLayout(right_pane)
            right_layout.setContentsMargins(0, 0, 0, 0)
            right_layout.setSpacing(6)

            work_splitter.addWidget(left_pane)
            work_splitter.addWidget(right_pane)
            work_splitter.setStretchFactor(0, 1)
            work_splitter.setStretchFactor(1, 1)

            # Patch input
            asm_group = QtWidgets.QGroupBox("Patch Input")
            asm_vl = QtWidgets.QVBoxLayout(asm_group)
            self.input_tabs = QtWidgets.QTabWidget()
            self.asm_editor = AsmEditor(
                placeholder="Enter new assembly code here...")
            self.bytes_editor = QtWidgets.QPlainTextEdit()
            self.bytes_editor.setPlaceholderText(
                "Enter bytes: 90 90 C3, 9090C3, \\x90\\x90\\xC3, or db 90h, 90h")
            self.bytes_editor.setLineWrapMode(QtWidgets.QPlainTextEdit.NoWrap)
            self.bytes_editor.setFont(QtGui.QFont("Consolas", 10))
            self.input_tabs.addTab(self.asm_editor, "ASM")
            self.input_tabs.addTab(self.bytes_editor, "Bytes")
            asm_vl.addWidget(self.input_tabs)
            left_layout.addWidget(asm_group, 1)

            preview_group = QtWidgets.QGroupBox("Patch Preview")
            preview_vl = QtWidgets.QVBoxLayout(preview_group)
            self.txt_preview = QtWidgets.QPlainTextEdit()
            self.txt_preview.setReadOnly(True)
            self.txt_preview.setFont(QtGui.QFont("Consolas", 9))
            preview_vl.addWidget(self.txt_preview)
            right_layout.addWidget(preview_group)

            # Strategy info
            strat_hl = QtWidgets.QHBoxLayout()
            self.lbl_strategy = QtWidgets.QLabel("")
            self.lbl_strategy.setWordWrap(True)
            strat_hl.addWidget(self.lbl_strategy, 1)
            patch_layout.addLayout(strat_hl)

            # Cave selection (hidden by default)
            self.cave_group = QtWidgets.QGroupBox("Code Cave Selection")
            cave_vl = QtWidgets.QVBoxLayout(self.cave_group)

            cave_ctl = QtWidgets.QHBoxLayout()
            cave_ctl.addWidget(QtWidgets.QLabel("Scan scope:"))
            self.cmb_scope = QtWidgets.QComboBox()
            self.cmb_scope.addItems([
                "Executable Segments", "Current Segment", "All Segments"])
            self.cmb_scope.setCurrentIndex(1)
            cave_ctl.addWidget(self.cmb_scope)

            cave_ctl.addWidget(QtWidgets.QLabel("Fill type:"))
            self.cmb_fill_type = QtWidgets.QComboBox()
            for label, _ in self.CAVE_FILL_PRESETS:
                self.cmb_fill_type.addItem(label)
            self.cmb_fill_type.setCurrentIndex(5)  # default: All
            cave_ctl.addWidget(self.cmb_fill_type)

            self.btn_scan = QtWidgets.QPushButton("Scan Caves")
            cave_ctl.addWidget(self.btn_scan)

            self.btn_cancel_scan = QtWidgets.QPushButton("Cancel")
            self.btn_cancel_scan.setEnabled(False)
            cave_ctl.addWidget(self.btn_cancel_scan)

            self.btn_scan_ehframe = QtWidgets.QPushButton("Scan .eh_frame")
            self.btn_scan_ehframe.setToolTip(
                "Scan overwritable ELF sections (.eh_frame, .eh_frame_hdr,\n"
                ".gcc_except_table, .note.*, etc.) as code caves.\n\n"
                "These sections contain DWARF/metadata that is NOT needed\n"
                "at runtime for pure-C programs. Their entire content can\n"
                "be safely overwritten for AWDP/CTF patching.\n\n"
                "Unlike normal cave scan, this does NOT require the section\n"
                "to be filled with 0x00/0xCC/0x90 bytes.")
            cave_ctl.addWidget(self.btn_scan_ehframe)
            self.btn_scan_ehframe.setVisible(_is_elf_idb())

            self.btn_refresh_sel = QtWidgets.QPushButton("Refresh Selection")
            cave_ctl.addWidget(self.btn_refresh_sel)

            cave_ctl.addStretch()
            cave_vl.addLayout(cave_ctl)

            self.cave_table = CaveTable()
            self.cave_table.setMaximumHeight(150)
            cave_vl.addWidget(self.cave_table)

            self.lbl_cave_info = QtWidgets.QLabel("")
            self.lbl_cave_info.setWordWrap(True)
            cave_vl.addWidget(self.lbl_cave_info)

            self.cave_progress = QtWidgets.QProgressBar()
            self.cave_progress.setRange(0, 100)
            self.cave_progress.setValue(0)
            self.cave_progress.setVisible(False)
            cave_vl.addWidget(self.cave_progress)

            self.cave_group.setVisible(False)
            patch_layout.addWidget(self.cave_group)

            # Buttons
            btn_hl = QtWidgets.QHBoxLayout()
            btn_hl.addStretch()
            self.btn_patch = QtWidgets.QPushButton("Patch")
            self.btn_patch.setEnabled(False)
            btn_hl.addWidget(self.btn_patch)
            self.btn_close = QtWidgets.QPushButton("Close")
            btn_hl.addWidget(self.btn_close)
            patch_layout.addLayout(btn_hl)

            # Status bar
            self.status = StatusBar()
            patch_layout.addWidget(self.status)

            tabs.addTab(patch_tab, "Patch")

            # --- Tab 2: History ---
            hist_tab = QtWidgets.QWidget()
            hist_vl = QtWidgets.QVBoxLayout(hist_tab)

            hist_vl.addWidget(QtWidgets.QLabel(
                "Note: If patches overlap, undo them in reverse order "
                "(newest first) to avoid corruption."))

            self.hist_table = HistoryTable()
            hist_vl.addWidget(self.hist_table)

            hist_btn = QtWidgets.QHBoxLayout()
            hist_btn.addStretch()
            self.btn_undo = QtWidgets.QPushButton("Undo Selected")
            hist_btn.addWidget(self.btn_undo)
            self.btn_undo_all = QtWidgets.QPushButton("Undo All")
            self.btn_undo_all.setToolTip(
                "Undo ALL patches in reverse chronological order (newest first).\n"
                "This is the safest way to revert everything.")
            hist_btn.addWidget(self.btn_undo_all)
            self.btn_goto = QtWidgets.QPushButton("Go To")
            hist_btn.addWidget(self.btn_goto)
            self.btn_hist_refresh = QtWidgets.QPushButton("Refresh")
            hist_btn.addWidget(self.btn_hist_refresh)
            hist_vl.addLayout(hist_btn)
            tabs.addTab(hist_tab, "History")

            self.tabs = tabs

        # ---------------------------------------------------------------
        # Signal wiring
        # ---------------------------------------------------------------

        def _connect_signals(self):
            self.asm_editor.textModified.connect(self._schedule_input_changed)
            self.bytes_editor.textChanged.connect(self._schedule_input_changed)
            self.input_tabs.currentChanged.connect(lambda _idx: self._on_asm_changed())
            self.btn_refresh_sel.clicked.connect(self._refresh_selection)
            self.btn_scan.clicked.connect(self._scan_caves)
            self.btn_cancel_scan.clicked.connect(self._cancel_cave_scan)
            self.btn_scan_ehframe.clicked.connect(self._scan_overwritable)
            self.cave_table.cave_selected.connect(self._on_cave_selected)
            self.cave_table.cave_double_clicked.connect(self._on_cave_dblclick)
            self.btn_patch.clicked.connect(self._do_patch)
            self.btn_close.clicked.connect(self.close)
            self.btn_undo.clicked.connect(self._do_undo)
            self.btn_undo_all.clicked.connect(self._do_undo_all)
            self.btn_goto.clicked.connect(self._do_goto)
            self.btn_hist_refresh.clicked.connect(self._refresh_history)
            self.tabs.currentChanged.connect(self._on_tab_changed)

        # ---------------------------------------------------------------
        # Initialisation helpers
        # ---------------------------------------------------------------

        def _init_selection(self):
            rng = get_selection_range()
            if rng:
                self.sel_start, self.sel_end = rng
            else:
                ea = get_cursor_ea()
                if ea != idc.BADADDR:
                    import ida_ua
                    insn = ida_ua.insn_t()
                    length = ida_ua.decode_insn(insn, ea)
                    if length > 0:
                        self.sel_start = ea
                        self.sel_end = ea + length
                    else:
                        self.sel_start = ea
                        self.sel_end = ea + 1

            self._update_selection_labels()

        def _update_selection_labels(self):
            sz = self.sel_end - self.sel_start
            self.lbl_sel_start.setText(f"0x{self.sel_start:X}")
            self.lbl_sel_end.setText(f"0x{self.sel_end:X}")
            self.lbl_sel_size.setText(f"{sz} bytes")
            self.lbl_arch.setText(self.arch_info.name)

        def _update_original_asm(self):
            if self.sel_end > self.sel_start:
                try:
                    text = disassemble_range(self.sel_start, self.sel_end)
                    self.original_listing = read_instruction_listing(self.sel_start, self.sel_end)
                    shown = disassemble_range_with_bytes(self.sel_start, self.sel_end)
                    self.txt_original.setPlainText(shown)
                    if not self.asm_editor.get_asm():
                        self.asm_editor.setPlainText(text)
                    if not self.bytes_editor.toPlainText().strip():
                        self._syncing_original = True
                        self.bytes_editor.setPlainText(
                            "\n".join(chunk.hex(" ").upper()
                                      for chunk, _asm in self.original_listing))
                        self._syncing_original = False
                except Exception:
                    self.original_listing = []
                    self.txt_original.setPlainText("(disassembly failed)")
            else:
                self.original_listing = []
                self.txt_original.setPlainText("")

        def _refresh_selection(self):
            self._init_selection()
            self._update_original_asm()
            self._on_asm_changed()
            self.status.set_info("Selection refreshed")

        # ---------------------------------------------------------------
        # Core: auto-detect strategy on every ASM edit
        # ---------------------------------------------------------------

        def _schedule_input_changed(self):
            if self._syncing_original:
                return
            self.btn_patch.setEnabled(False)
            self.status.set_info("Analyzing patch input...")
            self._input_timer.start()

        def _on_asm_changed(self):
            if self.input_tabs.currentIndex() == 1:
                self._on_bytes_changed()
                return

            asm = self.asm_editor.get_asm()
            if not asm:
                self.lbl_strategy.setText("")
                self.cave_group.setVisible(False)
                self.btn_patch.setEnabled(False)
                self.current_strategy = None
                self.txt_preview.clear()
                self.status.clear_status()
                return

            ps = decide_strategy(asm, self.sel_start, self.sel_end, self.arch_info)
            self.current_strategy = ps

            if ps.errors:
                self.lbl_strategy.setStyleSheet("color: red;")
                self.lbl_strategy.setText("[Error] " + "; ".join(ps.errors))
                self.cave_group.setVisible(False)
                self.btn_patch.setEnabled(False)
                self.status.set_error(ps.errors[0])
                self.txt_preview.clear()
                return

            if ps.fits_in_place:
                nop = ps.nop_padding
                self.lbl_strategy.setStyleSheet("color: green;")
                msg = f"[OK] In-Place Patch: {ps.code_size}B code"
                if nop:
                    msg += f" + {nop}B NOP padding"
                self.lbl_strategy.setText(msg)
                self.cave_group.setVisible(False)
                self.btn_patch.setEnabled(True)
                self.btn_patch.setText("Patch (In-Place)")
                self.status.set_success(
                    f"Ready to patch in-place ({ps.code_size}B)")
                if ps.asm_result and ps.asm_result.code:
                    self.txt_preview.setPlainText(
                        _format_listing(
                            ps.asm_result.listing,
                            ps.asm_result.code,
                            ps.asm_result.resolved_text))
            else:
                overflow = ps.code_size - ps.sel_size
                self.lbl_strategy.setStyleSheet("color: #b8860b;")
                self.lbl_strategy.setText(
                    f"[Cave Required] Code ({ps.code_size}B) exceeds selection "
                    f"({ps.sel_size}B) by {overflow}B")
                self.cave_group.setVisible(True)
                self.btn_patch.setText("Patch (Cave)")
                self.btn_patch.setEnabled(self.selected_cave is not None)
                self.status.set_warning(
                    f"Need Cave Patch ({overflow}B overflow). "
                    f"Click 'Scan Caves' to find a code cave.")
                if ps.asm_result and ps.asm_result.code:
                    self.txt_preview.setPlainText(
                        "Cave payload:\n" + _format_listing(
                            ps.asm_result.listing,
                            ps.asm_result.code,
                            ps.asm_result.resolved_text))

            if ps.warnings:
                self.lbl_cave_info.setText("Warnings: " + "; ".join(ps.warnings))

        def _on_bytes_changed(self):
            text = self.bytes_editor.toPlainText()
            self.current_strategy = None
            self.selected_cave = None
            self.cave_group.setVisible(False)
            try:
                data = parse_byte_text(text)
            except ByteParseError as e:
                self.current_raw_bytes = b""
                self.lbl_strategy.setStyleSheet("color: red;")
                self.lbl_strategy.setText(f"[Byte Error] {e}")
                self.btn_patch.setEnabled(False)
                self.status.set_error(str(e))
                self.txt_preview.clear()
                return

            self.current_raw_bytes = data
            original = b""
            try:
                original = read_bytes(self.sel_start, max(0, self.sel_end - self.sel_start))
            except Exception:
                pass
            if not data:
                self.lbl_strategy.setText("")
                self.btn_patch.setEnabled(False)
                self.txt_preview.clear()
                self.status.clear_status()
                return

            sel_size = self.sel_end - self.sel_start
            final = data
            if len(data) > sel_size:
                self.lbl_strategy.setStyleSheet("color: red;")
                self.lbl_strategy.setText(
                    f"[Too Large] Bytes {len(data)}B exceed selection {sel_size}B")
                self.btn_patch.setEnabled(False)
                self.status.set_error("Byte patch exceeds selection")
            else:
                pad = sel_size - len(data)
                final = data + (bytes([0x90]) * pad)
                self.lbl_strategy.setStyleSheet("color: green;")
                msg = f"[OK] Raw Bytes Patch: {len(data)}B"
                if pad:
                    msg += f" + {pad}B NOP padding"
                self.lbl_strategy.setText(msg)
                self.btn_patch.setText("Patch (Bytes)")
                self.btn_patch.setEnabled(True)
                self.status.set_success(f"Ready to patch raw bytes ({len(data)}B)")
            byte_lines = []
            try:
                for line in text.splitlines():
                    if line.strip():
                        byte_lines.append(parse_byte_text(line))
            except ByteParseError:
                byte_lines = []
            if byte_lines and sum(len(x) for x in byte_lines) == len(data):
                preview = _format_bytes_with_original_asm(
                    byte_lines, self.original_listing)
                if final != data:
                    preview += "\n\nFinal bytes with padding:\n" + format_hex(final)
            else:
                preview = _bytes_patch_preview(original, data, final)
            self.txt_preview.setPlainText(preview)

        # ---------------------------------------------------------------
        # Cave scanning
        # ---------------------------------------------------------------

        def _scan_caves(self):
            if self.current_strategy is None:
                return
            if self._cave_thread is not None:
                self.status.set_warning("Cave scan already running")
                return
            scope_map = {0: "executable", 1: "current", 2: "all"}
            scope = scope_map.get(self.cmb_scope.currentIndex(), "executable")

            need = self.current_strategy.code_size + JMP_REL32_SIZE
            self._cave_need = need

            fill_idx = self.cmb_fill_type.currentIndex()
            if 0 <= fill_idx < len(self.CAVE_FILL_PRESETS):
                _, fill_set = self.CAVE_FILL_PRESETS[fill_idx]
            else:
                fill_set = {0xCC, 0x00, 0x90}

            self._set_cave_scan_busy(True)
            self.status.set_info("Scanning caves...")
            self.lbl_cave_info.setText("Scanning in background. You can keep using IDA or cancel.")
            self.cave_progress.setValue(0)
            self.cave_progress.setVisible(True)

            ranges = cave_scan_ranges(scope, self.sel_start)
            if not ranges:
                self._set_cave_scan_busy(False)
                self.cave_progress.setVisible(False)
                self.status.set_warning("No segments to scan")
                return

            self._cave_thread = QtCore.QThread(self)
            self._cave_worker = CaveScanWorker(fill_set, ranges, self.sel_start, self.sel_end)
            self._cave_worker.moveToThread(self._cave_thread)
            self._cave_thread.started.connect(self._cave_worker.run)
            self._cave_worker.progress.connect(self._on_cave_scan_progress)
            self._cave_worker.finished.connect(self._on_cave_scan_finished)
            self._cave_worker.failed.connect(self._on_cave_scan_failed)
            self._cave_worker.finished.connect(self._cave_thread.quit)
            self._cave_worker.failed.connect(self._cave_thread.quit)
            self._cave_thread.finished.connect(self._cleanup_cave_scan_thread)
            self._cave_thread.start()
            self.selected_cave = None
            self.btn_patch.setEnabled(False)

        def _set_cave_scan_busy(self, busy: bool):
            self.btn_scan.setEnabled(not busy)
            self.btn_scan_ehframe.setEnabled(not busy)
            self.btn_cancel_scan.setEnabled(busy)

        def _cancel_cave_scan(self):
            if self._cave_worker is not None:
                self._cave_worker.cancel()
                self.status.set_warning("Cancelling cave scan...")
                self.btn_cancel_scan.setEnabled(False)

        def _on_cave_scan_progress(self, pct: int, done: int, total: int):
            self.cave_progress.setValue(pct)
            self.status.set_info(
                f"Scanning caves... {pct}% ({done // 1024} KB / {max(1, total // 1024)} KB)")

        def _on_cave_scan_finished(self, raw_caves, raw_count: int):
            need = self._cave_need
            self.caves = filter_caves(raw_caves, min_size=need)
            self.cave_table.populate(self.caves, origin=self.sel_start)

            if not self.caves:
                self.status.set_warning(f"No caves >= {need}B found.")
                self.lbl_cave_info.setText(
                    f"No caves found (raw {raw_count}, need >= {need}B). "
                    f"Try a different fill type or scope.")
            else:
                self.status.set_info(
                    f"Found {len(self.caves)} caves >= {need}B "
                    f"(double-click to jump in IDA)")
                self.lbl_cave_info.setText(f"Scan complete. Raw caves: {raw_count}.")

        def _on_cave_scan_failed(self, msg: str):
            self.status.set_error(f"Cave scan failed: {msg}")
            self.lbl_cave_info.setText(msg)

        def _cleanup_cave_scan_thread(self):
            self._set_cave_scan_busy(False)
            self.cave_progress.setVisible(False)
            if self._cave_worker is not None:
                self._cave_worker.deleteLater()
            if self._cave_thread is not None:
                self._cave_thread.deleteLater()
            self._cave_worker = None
            self._cave_thread = None

        def _scan_overwritable(self):
            """Scan overwritable ELF sections (.eh_frame, etc.) as caves."""
            if self.current_strategy is None:
                return

            need = self.current_strategy.code_size + JMP_REL32_SIZE

            ow_caves = scan_overwritable_sections(
                sel_start=self.sel_start,
                sel_end=self.sel_end,
                min_size=need,
            )

            self.caves = ow_caves
            self.cave_table.populate(self.caves, origin=self.sel_start)

            if not self.caves:
                self.status.set_warning(
                    f"No overwritable sections >= {need}B found.")
                self.lbl_cave_info.setText(
                    f"No .eh_frame or similar sections found with "
                    f">= {need}B available.")
            else:
                parts = [f"{len(ow_caves)} overwritable section(s)"]
                self.status.set_info(
                    f"Found {' + '.join(parts)} >= {need}B "
                    f"(double-click to jump in IDA)")
                if True:
                    self.lbl_cave_info.setText(
                        "Overwritable sections (.eh_frame etc.) are listed "
                        "first. Their existing data (DWARF/metadata) WILL be "
                        "overwritten — safe for C programs in CTF/AWDP.")

            self.selected_cave = None
            self.btn_patch.setEnabled(False)

        def _on_cave_selected(self, idx: int):
            if 0 <= idx < len(self.caves):
                cave = self.caves[idx]
                if abs(cave.start - self.sel_start) > 0x7FFFFFFF:
                    self.selected_cave = None
                    self.btn_patch.setEnabled(False)
                    self.lbl_cave_info.setText(
                        f"Selected cave 0x{cave.start:X} is outside rel32 jump range.")
                    return
                self.selected_cave = cave
                self.btn_patch.setEnabled(True)
                info = f"Selected: 0x{cave.start:X}..0x{cave.end:X} ({cave.size}B)"
                if cave.content_info:
                    w = cave.content_info.warning_text()
                    if w:
                        info += f" -- {w}"
                self.lbl_cave_info.setText(info)

        def _on_cave_dblclick(self, idx: int):
            """Double-click a cave row -> jump to its address in IDA."""
            if 0 <= idx < len(self.caves):
                cave = self.caves[idx]
                ida_kernwin.jumpto(cave.start)

        # ---------------------------------------------------------------
        # Patch execution
        # ---------------------------------------------------------------

        def _do_patch(self):
            if self.input_tabs.currentIndex() == 1:
                self._do_byte_patch()
                return

            asm = self.asm_editor.get_asm()
            if not asm:
                return

            ps = self.current_strategy
            if ps is None or ps.errors:
                return

            # --- Determine patch regions for overlap check + confirm ---
            if ps.fits_in_place:
                patch_sel = (self.sel_start, self.sel_end)
                patch_cave = (0, 0)
                mode_desc = "In-Place"
            else:
                if self.selected_cave is None:
                    self.status.set_error("No cave selected!")
                    return
                cave = self.selected_cave
                patch_sel = (self.sel_start, self.sel_end)
                patch_cave = (cave.start, cave.end)
                mode_desc = "Cave"

            # --- Check overlap with existing patches ---
            overlap_msg = self._check_overlap_for_patch(
                patch_sel[0], patch_sel[1],
                patch_cave[0], patch_cave[1])

            # --- Confirmation dialog ---
            confirm_lines = [f"Apply {mode_desc} Patch?\n"]
            confirm_lines.append(
                f"Selection: 0x{self.sel_start:X} .. 0x{self.sel_end:X} "
                f"({self.sel_end - self.sel_start} bytes)")
            if not ps.fits_in_place:
                confirm_lines.append(
                    f"Cave: 0x{cave.start:X} .. 0x{cave.end:X} "
                    f"({cave.size} bytes)")
            confirm_lines.append(f"Code size: {ps.code_size} bytes")
            if ps.nop_padding:
                confirm_lines.append(f"NOP padding: {ps.nop_padding} bytes")
            asm_preview = asm.replace('\n', '; ')
            if len(asm_preview) > 80:
                asm_preview = asm_preview[:77] + '...'
            confirm_lines.append(f"ASM: {asm_preview}")

            if overlap_msg:
                confirm_lines.append(f"\nWARNING:\n{overlap_msg}")

            reply = QtWidgets.QMessageBox.question(
                self, "Confirm Patch",
                "\n".join(confirm_lines),
                QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No)
            if reply != QtWidgets.QMessageBox.Yes:
                return

            # --- Execute ---
            try:
                if ps.fits_in_place:
                    ok, msg, rec = apply_inplace(
                        asm, self.sel_start, self.sel_end, self.arch_info)
                else:
                    ok, msg, rec = apply_cave_patch(
                        asm, self.sel_start, self.sel_end,
                        cave.start, cave.end, self.arch_info)

                if ok:
                    self.status.set_success(msg)
                    self._update_original_asm()
                else:
                    self.status.set_error(msg)

            except Exception as e:
                self.status.set_error(f"Exception: {e}")
                traceback.print_exc()

        def _do_byte_patch(self):
            data = self.current_raw_bytes
            if not data:
                self.status.set_error("No byte patch data")
                return
            sel_size = self.sel_end - self.sel_start
            if len(data) > sel_size:
                self.status.set_error("Byte patch exceeds selection")
                return
            pad = sel_size - len(data)
            lines = [
                "Apply Raw Byte Patch?\n",
                f"Selection: 0x{self.sel_start:X} .. 0x{self.sel_end:X} ({sel_size} bytes)",
                f"Input bytes: {len(data)} bytes",
            ]
            if pad:
                lines.append(f"NOP padding: {pad} bytes")
            lines.append("\nBytes:\n" + format_hex(data, group=16))
            reply = QtWidgets.QMessageBox.question(
                self, "Confirm Byte Patch", "\n".join(lines),
                QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No)
            if reply != QtWidgets.QMessageBox.Yes:
                return
            try:
                ok, msg, rec = apply_raw_bytes(
                    data, self.sel_start, self.sel_end, pad_byte=0x90)
                if ok:
                    self.status.set_success(msg)
                    self._update_original_asm()
                else:
                    self.status.set_error(msg)
            except Exception as e:
                self.status.set_error(f"Exception: {e}")
                traceback.print_exc()

        # ---------------------------------------------------------------
        # History tab
        # ---------------------------------------------------------------

        def _on_tab_changed(self, idx):
            if idx == 1:
                self._refresh_history()

        def _refresh_history(self):
            records = get_history()
            self.hist_table.populate(records)

        def _do_undo(self):
            rows = self.hist_table.selectionModel().selectedRows()
            if not rows:
                ida_kernwin.warning("Select a patch to undo.")
                return
            row_idx = rows[0].row()
            records = get_history()
            if row_idx < 0 or row_idx >= len(records):
                return
            rec = records[row_idx]

            overlap_warning = self._check_overlap_for_undo(rec, records)

            confirm_msg = f"Undo this patch?\n\n{rec.short_desc()}"
            if overlap_warning:
                confirm_msg += f"\n\nWARNING:\n{overlap_warning}"

            reply = QtWidgets.QMessageBox.question(
                self, "Confirm Undo", confirm_msg,
                QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No)
            if reply != QtWidgets.QMessageBox.Yes:
                return

            ok, msg = undo_patch(rec)
            if ok:
                remove_from_history(rec)
                self._refresh_history()
                self.status.set_success(msg)
                self._update_original_asm()
            else:
                self.status.set_error(msg)

        def _do_undo_all(self):
            """Undo ALL patches in reverse chronological order (newest first)."""
            records = get_history()
            if not records:
                ida_kernwin.warning("No patches to undo.")
                return

            # Sort newest-first for safe undo order
            sorted_recs = sorted(records, key=lambda r: r.timestamp, reverse=True)

            # Build summary
            summary_lines = [
                f"Undo ALL {len(sorted_recs)} patch(es) in reverse order "
                f"(newest first)?\n"
            ]
            for i, r in enumerate(sorted_recs, 1):
                summary_lines.append(f"  {i}. {r.short_desc()}")
            summary_lines.append(
                "\nThis will restore all original bytes. Continue?")

            reply = QtWidgets.QMessageBox.question(
                self, "Confirm Undo All",
                "\n".join(summary_lines),
                QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No)
            if reply != QtWidgets.QMessageBox.Yes:
                return

            succeeded = 0
            failed = 0
            fail_msgs = []

            for rec in sorted_recs:
                ok, msg = undo_patch(rec)
                if ok:
                    remove_from_history(rec)
                    succeeded += 1
                else:
                    failed += 1
                    fail_msgs.append(
                        f"  0x{rec.sel_start:X}: {msg}")

            self._refresh_history()
            self._update_original_asm()

            if failed == 0:
                result_msg = f"All {succeeded} patch(es) undone successfully."
                self.status.set_success(result_msg)
            else:
                result_msg = (
                    f"Undo completed: {succeeded} succeeded, {failed} failed.\n"
                    + "\n".join(fail_msgs))
                self.status.set_warning(result_msg)
                QtWidgets.QMessageBox.warning(
                    self, "Undo All - Partial Failure", result_msg)

        def _check_overlap_for_patch(self, sel_s: int, sel_e: int,
                                      cave_s: int, cave_e: int) -> str:
            """Check if a NEW patch would overlap any existing patch."""
            records = get_history()
            if not records:
                return ""
            overlapping = []
            for r in records:
                # new sel vs existing sel
                if _ranges_overlap(sel_s, sel_e, r.sel_start, r.sel_end):
                    overlapping.append(r)
                    continue
                # new sel vs existing cave
                if r.cave_end > r.cave_start:
                    if _ranges_overlap(sel_s, sel_e, r.cave_start, r.cave_end):
                        overlapping.append(r)
                        continue
                # new cave vs existing sel
                if cave_e > cave_s:
                    if _ranges_overlap(cave_s, cave_e, r.sel_start, r.sel_end):
                        overlapping.append(r)
                        continue
                # new cave vs existing cave
                if cave_e > cave_s and r.cave_end > r.cave_start:
                    if _ranges_overlap(cave_s, cave_e, r.cave_start, r.cave_end):
                        overlapping.append(r)
                        continue

            if not overlapping:
                return ""
            lines = [
                f"This patch overlaps with {len(overlapping)} existing "
                f"patch(es). Applying it may prevent clean undo of the "
                f"older patches:"
            ]
            for r in overlapping:
                lines.append(f"  - {r.short_desc()}")
            return "\n".join(lines)

        def _check_overlap_for_undo(self, target: PatchRecord,
                                     all_records: List[PatchRecord]) -> str:
            """Check if any newer patch overlaps with *target*."""
            newer = [r for r in all_records
                     if r.timestamp > target.timestamp and r is not target]
            overlapping = []
            for r in newer:
                if _ranges_overlap(r.sel_start, r.sel_end,
                                   target.sel_start, target.sel_end):
                    overlapping.append(r)
                    continue
                if target.cave_end > target.cave_start:
                    if _ranges_overlap(r.sel_start, r.sel_end,
                                       target.cave_start, target.cave_end):
                        overlapping.append(r)
                        continue
                if r.cave_end > r.cave_start:
                    if _ranges_overlap(r.cave_start, r.cave_end,
                                       target.sel_start, target.sel_end):
                        overlapping.append(r)
                        continue
                # Also check cave-vs-cave overlap
                if (r.cave_end > r.cave_start and
                        target.cave_end > target.cave_start):
                    if _ranges_overlap(r.cave_start, r.cave_end,
                                       target.cave_start, target.cave_end):
                        overlapping.append(r)
                        continue

            if not overlapping:
                return ""

            lines = [
                f"Found {len(overlapping)} newer patch(es) that overlap "
                f"with this patch region. Undoing out of order may cause "
                f"corruption. Consider undoing newer patches first:"
            ]
            for r in overlapping:
                lines.append(f"  - {r.short_desc()}")
            return "\n".join(lines)

        def _do_goto(self):
            rows = self.hist_table.selectionModel().selectedRows()
            if not rows:
                return
            row_idx = rows[0].row()
            records = get_history()
            if row_idx < 0 or row_idx >= len(records):
                return
            rec = records[row_idx]
            ida_kernwin.jumpto(rec.sel_start)


    # -------------------------------------------------------------------
    # Public entry point
    # -------------------------------------------------------------------

    def show_patchex_dialog():
        """Create and display the PatchEx dialog."""
        dlg = PatchExDialog(parent=None)
        dlg.setModal(False)
        dlg.show()
        return dlg

else:
    def show_patchex_dialog():
        ida_kernwin.warning(
            f"[{PLUGIN_NAME}] PyQt5 not available - cannot show UI.")
        return None
