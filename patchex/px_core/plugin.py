# -*- coding: utf-8 -*-
"""
PatchEx - IDA Plugin class + right-click action handlers.

Registers "PatchEx -- Patch Selection..." (Ctrl+Shift+P) in the right-click
context menu.
"""

from __future__ import annotations

import traceback

import ida_idaapi
import ida_kernwin
import idautils
import idc

PLUGIN_NAME    = "PatchEx"
PLUGIN_VERSION = "1.1.0"
PLUGIN_HOTKEY  = "Ctrl+Shift+P"
ACTION_PATCH   = "patchex:open"

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def _log(msg: str) -> None:
    ida_kernwin.msg(f"[{PLUGIN_NAME}] {msg}\n")


# ---------------------------------------------------------------------------
# Action handlers
# ---------------------------------------------------------------------------

class PatchExOpenAction(ida_kernwin.action_handler_t):
    """Opens the PatchEx dialog."""

    def __init__(self):
        super().__init__()
        self._dlg = None

    def activate(self, ctx) -> int:
        try:
            from px_ui.main_dialog import show_patchex_dialog
            self._dlg = show_patchex_dialog()
        except Exception as e:
            _log(f"Failed to open dialog: {e}")
            traceback.print_exc()
        return 1

    def update(self, ctx) -> int:
        return ida_kernwin.AST_ENABLE_ALWAYS


# ---------------------------------------------------------------------------
# UI hooks: add right-click context-menu entries
# ---------------------------------------------------------------------------

class PatchExUIHooks(ida_kernwin.UI_Hooks):
    """Add PatchEx entries to the right-click popup in the disassembly view."""

    def finish_populating_widget_popup(self, form, popup):
        try:
            widget_type = ida_kernwin.get_widget_type(form)
            if widget_type == ida_kernwin.BWN_DISASM:
                ida_kernwin.attach_action_to_popup(
                    form, popup, ACTION_PATCH, f"{PLUGIN_NAME}/")
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Plugin class
# ---------------------------------------------------------------------------

class PatchExPlugin(ida_idaapi.plugin_t):
    """The IDA plugin_t subclass."""

    flags = ida_idaapi.PLUGIN_KEEP
    comment = "PatchEx -- In-place, bytes & cave patcher"
    help = "Select code, right-click -> PatchEx, or press Ctrl+Shift+P"
    wanted_name = PLUGIN_NAME
    wanted_hotkey = ""   # Hotkey is registered via action API instead

    def __init__(self):
        super().__init__()
        self._hooks: PatchExUIHooks | None = None

    # -- plugin_t interface --

    def init(self) -> int:
        """Called once when IDA loads the plugin."""
        try:
            self._register_actions()
            self._hooks = PatchExUIHooks()
            self._hooks.hook()
            _log(f"v{PLUGIN_VERSION} loaded  (hotkey: {PLUGIN_HOTKEY})")
            return ida_idaapi.PLUGIN_KEEP
        except Exception as e:
            _log(f"init failed: {e}")
            traceback.print_exc()
            return ida_idaapi.PLUGIN_SKIP

    def term(self) -> None:
        """Called when the plugin is unloaded."""
        try:
            if self._hooks:
                self._hooks.unhook()
                self._hooks = None
            self._unregister_actions()
            _log("unloaded")
        except Exception:
            pass

    def run(self, arg: int) -> bool:
        """Called when the user activates the plugin from the menu."""
        try:
            from px_ui.main_dialog import show_patchex_dialog
            show_patchex_dialog()
        except Exception as e:
            _log(f"run() failed: {e}")
            traceback.print_exc()
        return True

    # -- Internal --

    def _register_actions(self) -> None:
        # Action 1: Open dialog
        desc_patch = ida_kernwin.action_desc_t(
            ACTION_PATCH,
            f"{PLUGIN_NAME} -- Patch Selection...",
            PatchExOpenAction(),
            PLUGIN_HOTKEY,
            "Open PatchEx to patch the selected code",
            -1,
        )
        ida_kernwin.register_action(desc_patch)
        _log(f"Action '{ACTION_PATCH}' registered  (hotkey: {PLUGIN_HOTKEY})")

    @staticmethod
    def _unregister_actions() -> None:
        try:
            ida_kernwin.unregister_action(ACTION_PATCH)
        except Exception:
            pass
