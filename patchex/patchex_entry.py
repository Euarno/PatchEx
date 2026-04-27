# -*- coding: utf-8 -*-
"""PatchEx IDA directory plugin entry point."""

import os
import sys

# Keep the plugin package directory importable when loaded by IDA.
_PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
if _PLUGIN_DIR not in sys.path:
    sys.path.insert(0, _PLUGIN_DIR)

from px_core.plugin import PatchExPlugin


def PLUGIN_ENTRY():
    """Called by IDA to instantiate the plugin."""
    return PatchExPlugin()
