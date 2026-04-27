# -*- coding: utf-8 -*-
"""Cached Keystone assembler construction."""

from __future__ import annotations

from typing import Dict, Tuple

from .arch_info import HAS_KEYSTONE, Ks, KS_OPT_SYNTAX_INTEL


_KS_CACHE: Dict[Tuple[int, int, int], object] = {}


def get_keystone(arch: int, mode: int, syntax: int = KS_OPT_SYNTAX_INTEL):
    """Return a cached Keystone instance for arch/mode/syntax."""
    if not HAS_KEYSTONE:
        return None
    key = (arch, mode, syntax)
    ks = _KS_CACHE.get(key)
    if ks is None:
        ks = Ks(arch, mode)
        try:
            ks.syntax = syntax
        except Exception:
            pass
        _KS_CACHE[key] = ks
    return ks


def clear_keystone_cache() -> None:
    _KS_CACHE.clear()
