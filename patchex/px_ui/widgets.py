# -*- coding: utf-8 -*-
"""
PatchEx - Shared PyQt5 UI widgets.
Uses the default Qt/IDA style.
"""

from __future__ import annotations

from typing import List, Optional

try:
    from PyQt5 import QtCore, QtGui, QtWidgets
    from PyQt5.QtCore import Qt
    HAS_PYQT5 = True
except ImportError:
    HAS_PYQT5 = False


if HAS_PYQT5:

    class AsmEditor(QtWidgets.QPlainTextEdit):
        """Plain-text editor tuned for assembly input."""

        textModified = QtCore.pyqtSignal()

        def __init__(self, parent=None, placeholder: str = "Enter assembly here..."):
            super().__init__(parent)
            self.setPlaceholderText(placeholder)
            self.setTabChangesFocus(False)
            self.setLineWrapMode(QtWidgets.QPlainTextEdit.NoWrap)
            self.setFont(QtGui.QFont("Consolas", 10))
            self.textChanged.connect(self.textModified)

        def get_asm(self) -> str:
            return self.toPlainText().strip()


    class StatusBar(QtWidgets.QLabel):
        """Simple status label."""

        def __init__(self, parent=None):
            super().__init__(parent)
            self.setWordWrap(True)
            self.setMargin(4)
            self.clear_status()

        def set_info(self, msg: str) -> None:
            self.setStyleSheet("color: black;")
            self.setText(msg)

        def set_success(self, msg: str) -> None:
            self.setStyleSheet("color: green; font-weight: bold;")
            self.setText(msg)

        def set_warning(self, msg: str) -> None:
            self.setStyleSheet("color: #b8860b; font-weight: bold;")
            self.setText(msg)

        def set_error(self, msg: str) -> None:
            self.setStyleSheet("color: red; font-weight: bold;")
            self.setText(msg)

        def clear_status(self) -> None:
            self.setStyleSheet("color: gray;")
            self.setText("Ready")


    class CaveTable(QtWidgets.QTableWidget):
        """Table displaying available code caves."""

        cave_selected = QtCore.pyqtSignal(int)
        cave_double_clicked = QtCore.pyqtSignal(int)

        COLUMNS = ["Address", "Size", "Distance", "rel32", "Segment", "Content"]

        def __init__(self, parent=None):
            super().__init__(parent)
            self.setColumnCount(len(self.COLUMNS))
            self.setHorizontalHeaderLabels(self.COLUMNS)
            self.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
            self.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
            self.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
            self.verticalHeader().setVisible(False)
            self.horizontalHeader().setStretchLastSection(True)
            self.itemSelectionChanged.connect(self._on_sel)
            self.cellDoubleClicked.connect(self._on_dbl)

        def populate(self, caves, origin: int = 0) -> None:
            self.setRowCount(len(caves))
            for row, cave in enumerate(caves):
                self.setItem(row, 0, QtWidgets.QTableWidgetItem(f"0x{cave.start:X}"))
                self.setItem(row, 1, QtWidgets.QTableWidgetItem(f"{cave.size}"))
                dist = cave.start - origin if origin else 0
                self.setItem(row, 2, QtWidgets.QTableWidgetItem(
                    f"{dist:+#x}" if origin else "-"))
                rel = abs(dist) <= 0x7FFFFFFF if origin else True
                self.setItem(row, 3, QtWidgets.QTableWidgetItem("yes" if rel else "no"))
                self.setItem(row, 4, QtWidgets.QTableWidgetItem(cave.seg_name))
                desc = cave.content_info.describe() if cave.content_info else "?"
                self.setItem(row, 5, QtWidgets.QTableWidgetItem(desc))

                # Color coding:
                #   - overwritable sections (.eh_frame etc.): blue
                #   - caves with existing code: red
                #   - normal clean caves: default
                is_overwritable = (
                    desc.startswith("overwritable") if desc else False)
                if is_overwritable:
                    for col in range(len(self.COLUMNS)):
                        item = self.item(row, col)
                        if item:
                            item.setForeground(QtGui.QColor("#1565C0"))
                            item.setToolTip(
                                "Overwritable section — existing DWARF/metadata "
                                "will be overwritten. Safe for CTF/AWDP.")
                elif cave.content_info and cave.content_info.has_code:
                    for col in range(len(self.COLUMNS)):
                        item = self.item(row, col)
                        if item:
                            item.setForeground(QtGui.QColor("red"))
                if not rel:
                    for col in range(len(self.COLUMNS)):
                        item = self.item(row, col)
                        if item:
                            item.setForeground(QtGui.QColor("gray"))
            self.resizeColumnsToContents()

        def _on_sel(self):
            rows = self.selectionModel().selectedRows()
            if rows:
                self.cave_selected.emit(rows[0].row())

        def _on_dbl(self, row, col):
            self.cave_double_clicked.emit(row)


    class HistoryTable(QtWidgets.QTableWidget):
        """Table displaying patch history."""

        COLUMNS = ["Time", "Type", "Address", "Size", "ASM"]

        def __init__(self, parent=None):
            super().__init__(parent)
            self.setColumnCount(len(self.COLUMNS))
            self.setHorizontalHeaderLabels(self.COLUMNS)
            self.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
            self.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
            self.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
            self.verticalHeader().setVisible(False)
            self.horizontalHeader().setStretchLastSection(True)

        def populate(self, records) -> None:
            import time as _time
            self.setRowCount(len(records))
            for row, rec in enumerate(records):
                ts = _time.strftime("%H:%M:%S", _time.localtime(rec.timestamp))
                self.setItem(row, 0, QtWidgets.QTableWidgetItem(ts))
                self.setItem(row, 1, QtWidgets.QTableWidgetItem(rec.patch_type))
                self.setItem(row, 2, QtWidgets.QTableWidgetItem(f"0x{rec.sel_start:X}"))
                self.setItem(row, 3, QtWidgets.QTableWidgetItem(
                    f"{rec.sel_end - rec.sel_start}"))
                preview = rec.asm_text.replace('\n', '; ')[:60]
                self.setItem(row, 4, QtWidgets.QTableWidgetItem(preview))
            self.resizeColumnsToContents()
            if self.rowCount() > 0:
                self.scrollToBottom()


    def make_separator() -> QtWidgets.QFrame:
        line = QtWidgets.QFrame()
        line.setFrameShape(QtWidgets.QFrame.HLine)
        line.setFrameShadow(QtWidgets.QFrame.Sunken)
        return line

else:
    AsmEditor = None
    StatusBar = None
    CaveTable = None
    HistoryTable = None
    make_separator = None
