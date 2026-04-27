# -*- coding: utf-8 -*-
"""PatchEx - IDA Pro assembly and byte patching plugin."""

from __future__ import annotations

import os
import sys

# Keep the plugin package directory importable when loaded by IDA.
_PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
if _PLUGIN_DIR not in sys.path:
    sys.path.insert(0, _PLUGIN_DIR)

PLUGIN_NAME = "PatchEx"
PLUGIN_VERSION = "1.1.0"
PLUGIN_HOTKEY = "Ctrl+Shift+P"
