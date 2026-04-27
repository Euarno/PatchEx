# -*- coding: utf-8 -*-
"""
PatchEx - Unified Symbol Resolver for x86/x64.

Resolves IDA symbol names in user-supplied assembly text before passing
it to Keystone Engine.  Covers ALL instruction categories:

  1. call / jmp / jcc  symbol      -> call/jmp/jcc 0xABSOLUTE
  2. lea  reg, symbol              -> lea reg, [rip + disp32]   (x64)
  3. lea  reg, [symbol]            -> lea reg, [rip + disp32]   (x64)
  4. mov  reg, offset symbol       -> lea reg, [rip + disp32]   (x64)
  5. mov/cmp/test ... [symbol]     -> ... [rip + disp32]        (x64)
  6. push symbol  /  mov reg, sym  -> push 0xABSOLUTE           (with imm32 warning)
  7. Non-x86 archs                 -> legacy simple replacement
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

import ida_name
import ida_ida
import idc
import idautils

try:
    import idaapi
except ImportError:
    idaapi = None

try:
    import ida_frame
except ImportError:
    ida_frame = None

try:
    import ida_bytes
except ImportError:
    ida_bytes = None

from .arch_info import (
    ArchInfo, X86_REGISTERS, X86_KEYWORDS, X86_BRANCH_MNEMONICS,
    X86_EXCLUSIONS, RE_SYMBOL, HAS_KEYSTONE,
)

_AUTO_NAME_RE = re.compile(
    r'^(?:loc|sub|off|seg|asc|byte|word|dword|qword|xmmword|unk|stru)_([0-9A-Fa-f]+)$')
_LOCAL_LABEL_RE = re.compile(r'^\s*([A-Za-z_.$?][A-Za-z0-9_.$?@]*)\s*:\s*$')
_STACK_VAR_RE = re.compile(r'^(var|arg)_([0-9A-Fa-f]+)$', re.I)
_IDA_SIZE_PREFIXES = (
    ("byte_", "byte ptr"),
    ("word_", "word ptr"),
    ("dword_", "dword ptr"),
    ("qword_", "qword ptr"),
    ("xmmword_", "xmmword ptr"),
    ("ymmword_", "ymmword ptr"),
)
_DEMANGLE_CACHE = None

# ---------------------------------------------------------------------------
# Low-level: resolve a single name to an address
# ---------------------------------------------------------------------------

def _get_name_value_fixed(from_ea: int, name: str):
    """get_name_value with 64-bit truncation fix (see Keypatch)."""
    if idaapi is None:
        return (0, idc.BADADDR)
    (typ, value) = idaapi.get_name_value(from_ea, name)
    if typ == idaapi.NT_BYTE:
        value = idaapi.get_name_ea(from_ea, name)
    return (typ, value)


def resolve_symbol(name: str, from_ea: int = idc.BADADDR) -> Optional[int]:
    """Try to resolve *name* to a virtual address.

    Attempts multiple strategies:
      1. ``idaapi.get_name_value``
      2. ``idc.get_name_ea_simple``
      3. ``ida_name.get_name_ea``
      4. ``_`` -> ``.`` variant fallback
      5. Strip ``@@VERSION`` suffix (ELF versioned symbols)
      6. Strip to base name only (e.g. ``stdin@@GLIBC_2_2_5`` -> ``stdin``)
    """
    name = name.strip()
    if not name:
        return None

    auto = _AUTO_NAME_RE.match(name)
    if auto:
        try:
            return int(auto.group(1), 16)
        except ValueError:
            pass

    variants = [name]

    # Handle ELF versioned symbols: name@@VERSION or name@VERSION
    # e.g. stdin@@GLIBC_2_2_5 -> try stdin@@GLIBC_2_2_5, then stdin
    if '@@' in name:
        base = name.split('@@')[0]
        if base and base not in variants:
            variants.append(base)
    elif '@' in name:
        base = name.split('@')[0]
        if base and base not in variants:
            variants.append(base)

    if '_' in name:
        variants.append(name.replace('_', '.'))
        ridx = name.rfind('_')
        if ridx > 0:
            v = name[:ridx] + '.' + name[ridx + 1:]
            if v not in variants:
                variants.append(v)

    # Common import/thunk/name-decoration variants across PE/ELF/Mach-O.
    if name.startswith('__imp_'):
        variants.append(name[6:])
    if name.startswith('j_'):
        variants.append(name[2:])
    if name.startswith('_') and len(name) > 1:
        variants.append(name[1:])
    else:
        variants.append('_' + name)

    # Also try _ -> . on the base name (without @@VERSION)
    for v in list(variants):
        if '@@' in v:
            base = v.split('@@')[0]
            if base and base not in variants:
                variants.append(base)

    for n in variants:
        # Strategy 1
        if idaapi is not None:
            try:
                (typ, value) = _get_name_value_fixed(from_ea, n)
                if typ not in (idaapi.NT_SEG, idaapi.NT_NONE) and value is not None and value != idc.BADADDR:
                    return value
            except Exception:
                pass

        # Strategy 2
        try:
            ea = idc.get_name_ea_simple(n)
            if ea is not None and ea != idc.BADADDR:
                return ea
        except Exception:
            pass

        # Strategy 3
        try:
            ea = ida_name.get_name_ea(from_ea if from_ea != idc.BADADDR else ida_ida.inf_get_min_ea(), n)
            if ea != idc.BADADDR:
                return ea
        except Exception:
            pass

        # Strategy 4: demangled/display-name search.  This is cached because
        # idautils.Names() can be large on C++ binaries.
        try:
            ea = _lookup_demangled(n)
            if ea is not None:
                return ea
        except Exception:
            pass

    return None


def _lookup_demangled(display_name: str) -> Optional[int]:
    global _DEMANGLE_CACHE
    if _DEMANGLE_CACHE is None:
        cache = {}
        try:
            disable_mask = idc.get_inf_attr(idc.INF_SHORT_DN)
        except Exception:
            disable_mask = 0
        for ea, raw in idautils.Names():
            cache.setdefault(raw, ea)
            try:
                dem = idc.demangle_name(raw, disable_mask)
            except Exception:
                dem = None
            if dem:
                cache.setdefault(dem, ea)
                short = dem.split('(')[0].strip()
                if short:
                    cache.setdefault(short, ea)
        _DEMANGLE_CACHE = cache
    return _DEMANGLE_CACHE.get(display_name)


def resolve_symbol_expr(expr: str, from_ea: int = idc.BADADDR,
                        local_symbols: Optional[Dict[str, int]] = None) -> Optional[int]:
    """Resolve an IDA symbol expression to an address/value.

    Supported forms include arithmetic and bitwise expressions such as
    ``sym+0x10``, ``func-4``, ``PROT_READ|PROT_WRITE`` and parenthesized
    expressions.  This intentionally avoids Python ``eval``.
    """
    expr = _normalize_symbol_expr(expr)
    if not expr:
        return None
    try:
        parser = _ExprParser(expr, from_ea, local_symbols or {})
        return parser.parse()
    except Exception:
        return None


class _ExprParser:
    """Small Pratt parser for IDA symbol expressions."""

    _TOKEN_RE = re.compile(
        r'\s*(<<|>>|[()+\-*/&|^~]|0x[0-9A-Fa-f]+|[0-9A-Fa-f]+h|\d+|[A-Za-z_$?][A-Za-z0-9_.$?@]*)')
    _BP = {
        '|': 10,
        '^': 20,
        '&': 30,
        '<<': 40,
        '>>': 40,
        '+': 50,
        '-': 50,
        '*': 60,
        '/': 60,
    }

    def __init__(self, text: str, ea: int, local_symbols: Dict[str, int]):
        self.text = text
        self.ea = ea
        self.local_symbols = local_symbols
        self.tokens = self._tokenize(text)
        self.pos = 0

    def parse(self) -> Optional[int]:
        value = self._expr(0)
        if value is None or self._peek() is not None:
            return None
        return value

    def _expr(self, min_bp: int) -> Optional[int]:
        tok = self._next()
        if tok is None:
            return None
        if tok == '(':
            lhs = self._expr(0)
            if self._next() != ')':
                return None
        elif tok in ('+', '-', '~'):
            rhs = self._expr(70)
            if rhs is None:
                return None
            if tok == '+':
                lhs = rhs
            elif tok == '-':
                lhs = -rhs
            else:
                lhs = ~rhs
        else:
            lhs = self._atom(tok)
            if lhs is None:
                return None

        while True:
            op = self._peek()
            if op not in self._BP:
                break
            bp = self._BP[op]
            if bp < min_bp:
                break
            self._next()
            rhs = self._expr(bp + 1)
            if rhs is None:
                return None
            lhs = self._apply(op, lhs, rhs)
            if lhs is None:
                return None
        return lhs

    def _atom(self, tok: str) -> Optional[int]:
        if _is_hex_number(tok):
            try:
                return int(tok[:-1], 16) if tok.lower().endswith('h') else int(tok, 0)
            except ValueError:
                return None
        return _resolve_symbol_atom(tok, self.ea, self.local_symbols)

    @staticmethod
    def _apply(op: str, lhs: int, rhs: int) -> Optional[int]:
        if op == '+':
            return lhs + rhs
        if op == '-':
            return lhs - rhs
        if op == '*':
            return lhs * rhs
        if op == '/':
            return None if rhs == 0 else lhs // rhs
        if op == '&':
            return lhs & rhs
        if op == '|':
            return lhs | rhs
        if op == '^':
            return lhs ^ rhs
        if op == '<<':
            return lhs << rhs
        if op == '>>':
            return lhs >> rhs
        return None

    def _peek(self) -> Optional[str]:
        if self.pos >= len(self.tokens):
            return None
        return self.tokens[self.pos]

    def _next(self) -> Optional[str]:
        tok = self._peek()
        if tok is not None:
            self.pos += 1
        return tok

    @classmethod
    def _tokenize(cls, text: str) -> List[str]:
        tokens = []
        pos = 0
        while pos < len(text):
            m = cls._TOKEN_RE.match(text, pos)
            if not m:
                return []
            tokens.append(m.group(1))
            pos = m.end()
        return tokens


def _resolve_symbol_atom(name: str, from_ea: int,
                         local_symbols: Optional[Dict[str, int]] = None) -> Optional[int]:
    if local_symbols and name in local_symbols:
        return local_symbols[name]
    value = _resolve_stack_or_enum_atom(name, from_ea)
    if value is not None:
        return value
    value = _resolve_struct_member_atom(name)
    if value is not None:
        return value
    return resolve_symbol(name, from_ea)


def _resolve_stack_or_enum_atom(name: str, from_ea: int = idc.BADADDR) -> Optional[int]:
    """Resolve IDA frame-like names and enum constants as numeric values.

    The frame fallback intentionally handles IDA's common textual names even
    when the full frame API is unavailable: ``var_8`` -> -8 and ``arg_10`` ->
    +0x10.  IDA's ``get_name_value`` is still tried first for real enum names.
    """
    m = _STACK_VAR_RE.match(name)
    if m:
        frame_value = _resolve_frame_member(name, from_ea)
        if frame_value is not None:
            return frame_value
        value = int(m.group(2), 16)
        return -value if m.group(1).lower() == "var" else value

    enum_value = _resolve_enum_constant(name)
    if enum_value is not None:
        return enum_value

    if idaapi is not None:
        try:
            typ, value = _get_name_value_fixed(from_ea, name)
            if typ not in (idaapi.NT_NONE, idaapi.NT_SEG) and value is not None and value != idc.BADADDR:
                return value
        except Exception:
            pass
    return None


def _resolve_frame_member(name: str, from_ea: int = idc.BADADDR) -> Optional[int]:
    """Resolve a stack frame member name to its offset when IDA exposes it."""
    if from_ea == idc.BADADDR:
        return None
    try:
        frame_id = idc.get_frame_id(from_ea)
        if frame_id is None or frame_id == idc.BADADDR:
            return None
        off = idc.get_member_offset(frame_id, name)
        if off is not None and off != -1:
            # IDA frame offsets are frame-structure offsets.  For common
            # var_XX/arg_XX names the textual fallback below is often more
            # directly usable, but when IDA gives a signed offset, preserve it.
            if off > 0x7FFFFFFF:
                off -= 0x100000000
            return off
    except Exception:
        pass
    return None


def _resolve_enum_constant(name: str) -> Optional[int]:
    """Resolve an IDA enum member/constant name to its numeric value."""
    try:
        cid = idc.get_enum_member_by_name(name)
        if cid is not None and cid != idc.BADADDR and cid != -1:
            value = idc.get_enum_member_value(cid)
            if value is not None and value != idc.BADADDR:
                return value
    except Exception:
        pass

    if idaapi is not None:
        try:
            value = idaapi.get_enum_member_by_name(name)
            if value is not None and value != idc.BADADDR and value != -1:
                # Some IDA versions return the constant id here.
                try:
                    return idaapi.get_enum_member_value(value)
                except Exception:
                    return value
        except Exception:
            pass
    return None


def _resolve_struct_member_atom(name: str) -> Optional[int]:
    """Resolve ``Struct.member`` to a member offset."""
    if '.' not in name:
        return None
    struct_name, _, member_name = name.rpartition('.')
    if not struct_name or not member_name:
        return None
    try:
        sid = idc.get_struc_id(struct_name)
        if sid is not None and sid != idc.BADADDR and sid != -1:
            off = idc.get_member_offset(sid, member_name)
            if off is not None and off != -1:
                return off
    except Exception:
        pass
    if idaapi is not None:
        try:
            sid = idaapi.get_struc_id(struct_name)
            if sid is not None and sid != idc.BADADDR and sid != -1:
                off = idaapi.get_member_offset(sid, member_name)
                if off is not None and off != -1:
                    return off
        except Exception:
            pass
    return None


def _normalize_symbol_expr(expr: str) -> str:
    expr = expr.strip()
    expr = re.sub(r'\b(offset|flat|near|short|far|ptr)\b', '', expr, flags=re.I)
    expr = re.sub(r'\b(byte|word|dword|qword|tbyte|fword|oword|xmmword|ymmword)\b', '', expr, flags=re.I)
    expr = re.sub(r'\b(?:cs|ds|es|ss):', '', expr, flags=re.I)
    return expr.strip()

# ---------------------------------------------------------------------------
# Token classification helpers
# ---------------------------------------------------------------------------

def _is_register(tok: str) -> bool:
    return tok.lower() in X86_REGISTERS

def _is_keyword(tok: str) -> bool:
    return tok.lower() in X86_KEYWORDS

def _is_hex_number(tok: str) -> bool:
    t = tok.strip().lower()
    if t.startswith('0x') or t.startswith('-0x'):
        return True
    if t.endswith('h'):
        try:
            int(t[:-1], 16)
            return True
        except ValueError:
            pass
    try:
        int(t, 0)
        return True
    except ValueError:
        return False

def _is_gpr64(tok: str) -> bool:
    return tok.lower() in (
        'rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp',
        'r8','r9','r10','r11','r12','r13','r14','r15')

def _is_gpr32(tok: str) -> bool:
    return tok.lower() in (
        'eax','ebx','ecx','edx','esi','edi','ebp','esp',
        'r8d','r9d','r10d','r11d','r12d','r13d','r14d','r15d')

_GPR32_TO_64 = {
    'eax':'rax','ebx':'rbx','ecx':'rcx','edx':'rdx',
    'esi':'rsi','edi':'rdi','ebp':'rbp','esp':'rsp',
    'r8d':'r8','r9d':'r9','r10d':'r10','r11d':'r11',
    'r12d':'r12','r13d':'r13','r14d':'r14','r15d':'r15',
}

# ---------------------------------------------------------------------------
# Operand parsing helpers
# ---------------------------------------------------------------------------

def _split_operands(text: str) -> List[str]:
    """Split ``text`` by commas, respecting brackets."""
    result = []
    depth = 0
    current = ''
    for ch in text:
        if ch == '[':
            depth += 1
        elif ch == ']':
            depth -= 1
        elif ch == ',' and depth == 0:
            result.append(current)
            current = ''
            continue
        current += ch
    if current:
        result.append(current)
    return result


def _extract_symbol(operand: str, address: int,
                    local_symbols: Optional[Dict[str, int]] = None
                    ) -> Tuple[Optional[str], Optional[int]]:
    """Try to extract a single symbol from an operand.

    Handles:  ``symbol``, ``[symbol]``, ``qword ptr [symbol]``, ``offset symbol``.
    Returns (name, ea) or (None, None).
    """
    cleaned = re.sub(
        r'\b(byte|word|dword|qword|tbyte|fword|oword|xmmword|ymmword|xword)\s+ptr\b',
        '', operand, flags=re.I).strip()
    cleaned = re.sub(r'\boffset\b', '', cleaned, flags=re.I).strip()

    bracket = re.match(r'^\[\s*([^\[\]]+)\s*\]$', cleaned)
    if bracket:
        inner = bracket.group(1).strip()
        if '*' in inner:
            return (None, None)
        if any(_is_register(t) for t in re.findall(r'[a-z_]\w*', inner, re.I)):
            return (None, None)
        bare = inner
    else:
        bare = cleaned.strip()

    if not bare:
        return (None, None)
    # Allow @ for versioned ELF symbols (e.g. stdin@@GLIBC_2_2_5)
    if not re.match(r'^[A-Za-z_$][A-Za-z0-9_$.:@]*(?:\s*[+-]\s*(?:0x[0-9A-Fa-f]+|[0-9]+|[0-9A-Fa-f]+h))*$', bare):
        return (None, None)
    if _is_register(bare) or _is_keyword(bare) or _is_hex_number(bare):
        return (None, None)

    ea = resolve_symbol_expr(bare, address, local_symbols=local_symbols)
    if ea is not None:
        return (bare, ea)
    return (None, None)

# ---------------------------------------------------------------------------
# RIP-relative displacement helpers
# ---------------------------------------------------------------------------

def _rip_disp_str(disp: int) -> str:
    if disp >= 0:
        return f"0x{disp:X}"
    return f"-0x{-disp:X}"

def _in_rel32(disp: int) -> bool:
    return -0x80000000 <= disp <= 0x7FFFFFFF


def _rewrite_memory_expr(inner: str, address: int, ai: ArchInfo,
                         length_hint: Optional[int] = None,
                         local_symbols: Optional[Dict[str, int]] = None
                         ) -> Tuple[Optional[str], List[str]]:
    """Rewrite symbols inside ``[...]`` while preserving register terms.

    Handles both simple ``[symbol+disp]`` and mixed forms such as
    ``[rbp+var_8]`` or ``[global_buf+rax*4+8]``.  For x64 simple absolute
    symbol references without registers are converted to RIP-relative form.
    """
    resolutions: List[str] = []
    text = inner.strip()
    if not text:
        return (None, resolutions)

    tokens = re.findall(r'[A-Za-z_$?][A-Za-z0-9_.$?@]*', text)
    if not tokens:
        return (None, resolutions)

    has_register = any(_is_register(t) for t in tokens)
    changed = False

    # Pure symbol expression: [symbol+disp] -> [rip+disp] on x64.
    if not has_register and '*' not in text:
        value = resolve_symbol_expr(text, address, local_symbols=local_symbols)
        if value is not None:
            resolutions.append(f"{text} -> 0x{value:X}")
            if ai.is_x64:
                insn_len = length_hint or 7
                disp = value - (address + insn_len)
                if _in_rel32(disp):
                    return (f"rip + {_rip_disp_str(disp)}", resolutions)
            return (f"0x{value:X}", resolutions)

    def repl(match):
        nonlocal changed
        name = match.group(0)
        low = name.lower()
        if _is_register(name) or _is_keyword(name):
            return name
        if low in X86_EXCLUSIONS:
            return name
        value = resolve_symbol_expr(name, address, local_symbols=local_symbols)
        if value is None:
            return name
        changed = True
        if _STACK_VAR_RE.match(name):
            resolutions.append(f"{name} -> {value:+#x}")
            return _signed_hex(value)
        resolutions.append(f"{name} -> 0x{value:X}")
        return f"0x{value:X}"

    rewritten = re.sub(r'(?<![0-9A-Za-z_.$?@])([A-Za-z_$?][A-Za-z0-9_.$?@]*)(?![0-9A-Za-z_.$?@])',
                       repl, text)
    if not changed:
        return (None, resolutions)
    return (_normalize_memory_arith(rewritten), resolutions)


def _rewrite_ida_bare_memory_operand(op: str, address: int, ai: ArchInfo,
                                     length_hint: Optional[int] = None,
                                     local_symbols: Optional[Dict[str, int]] = None
                                     ) -> Tuple[Optional[str], List[str]]:
    """Rewrite IDA's ``cs:qword_x`` / ``word ptr cs:name`` operands.

    IDA often prints absolute memory operands without brackets.  Keystone
    expects bracketed memory, and on x64 global data references usually need
    RIP-relative addressing.
    """
    original = op.strip()
    if not original or '[' in original:
        return (None, [])

    size = ""
    text = original
    m_size = re.match(
        r'^\s*((?:byte|word|dword|qword|tbyte|fword|oword|xmmword|ymmword|xword)\s+ptr)\s+(.+)$',
        text, flags=re.I)
    if m_size:
        size = m_size.group(1).lower()
        text = m_size.group(2).strip()

    m_seg = re.match(r'^(cs|ds|es|ss|fs|gs):\s*(.+)$', text, flags=re.I)
    seg = ""
    if m_seg:
        seg = m_seg.group(1).lower()
        text = m_seg.group(2).strip()

    # fs:/gs: numeric offsets are real segmented memory, e.g. gs:58h.
    if seg in ("fs", "gs") and _is_hex_number(text):
        value = resolve_symbol_expr(text, address, local_symbols=local_symbols)
        if value is None:
            return (None, [])
        prefix = f"{size} " if size else ""
        return (f"{prefix}{seg}:[0x{value:X}]", [])

    if not seg and not size:
        return (None, [])

    value = resolve_symbol_expr(text, address, local_symbols=local_symbols)
    if value is None:
        return (None, [])

    resolutions = [f"{text} -> 0x{value:X}"]
    if not size:
        size = _infer_ptr_size(text, value)
    prefix = f"{size} " if size else ""
    if ai.is_x64 and seg not in ("fs", "gs"):
        insn_len = length_hint or 7
        disp = value - (address + insn_len)
        if _in_rel32(disp):
            return (f"{prefix}[rip + {_rip_disp_str(disp)}]", resolutions)
    seg_prefix = f"{seg}:" if seg in ("fs", "gs") else ""
    return (f"{prefix}{seg_prefix}[0x{value:X}]", resolutions)


def _infer_ptr_size(name: str, ea: int) -> str:
    low = name.lower()
    for prefix, ptr in _IDA_SIZE_PREFIXES:
        if low.startswith(prefix):
            return ptr
    if ida_bytes is not None:
        try:
            size = ida_bytes.get_item_size(ea)
            return {
                1: "byte ptr",
                2: "word ptr",
                4: "dword ptr",
                8: "qword ptr",
                16: "xmmword ptr",
                32: "ymmword ptr",
            }.get(size, "")
        except Exception:
            pass
    return ""


def _signed_hex(value: int) -> str:
    return f"-0x{-value:X}" if value < 0 else f"0x{value:X}"


def _normalize_memory_arith(text: str) -> str:
    text = re.sub(r'\+\s*-', '- ', text)
    text = re.sub(r'-\s*-', '+ ', text)
    text = re.sub(r'\s+', ' ', text)
    return text.strip()

# ---------------------------------------------------------------------------
# Main resolver: resolve_asm()
# ---------------------------------------------------------------------------

class ResolveResult:
    """Holds the result of symbol resolution."""
    __slots__ = ('text', 'resolutions', 'warnings')

    def __init__(self, text: str):
        self.text = text
        self.resolutions: List[str] = []
        self.warnings: List[str] = []


def resolve_asm(asm_text: str, address: int, arch_info: ArchInfo,
                length_hints: Optional[Dict[int, int]] = None) -> ResolveResult:
    """Resolve all IDA symbols in *asm_text*."""
    result = ResolveResult(asm_text)

    if not asm_text.strip():
        return result

    if not arch_info.is_x86:
        result.text = _resolve_legacy_all(asm_text, address)
        return result

    local_symbols = _collect_local_labels(asm_text, address, length_hints)
    out_lines = []
    current_addr = address
    line_index = 0
    for line in asm_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(';'):
            out_lines.append(line)
            continue

        clean = _strip_comment(stripped)
        if not clean:
            out_lines.append(line)
            continue
        if _is_label_line(clean):
            out_lines.append(line)
            continue

        length_hint = length_hints.get(line_index) if length_hints else None
        resolved_line, resolutions, warnings, est_len = _resolve_x86_line(
            clean, current_addr, arch_info, length_hint=length_hint,
            local_symbols=local_symbols)

        result.resolutions.extend(resolutions)
        result.warnings.extend(warnings)

        if resolved_line != clean:
            out_lines.append(resolved_line)
        else:
            out_lines.append(line)

        current_addr += est_len
        line_index += 1

    result.text = '\n'.join(out_lines)
    return result


def _is_label_line(line: str) -> bool:
    return _LOCAL_LABEL_RE.match(line.strip()) is not None


def _collect_local_labels(asm_text: str, address: int,
                          length_hints: Optional[Dict[int, int]]) -> Dict[str, int]:
    labels: Dict[str, int] = {}
    current = address
    insn_idx = 0
    for raw in asm_text.splitlines():
        clean = _strip_comment(raw.strip())
        if not clean:
            continue
        m = _LOCAL_LABEL_RE.match(clean)
        if m:
            labels[m.group(1)] = current
            continue
        current += (length_hints.get(insn_idx) if length_hints else None) or 5
        insn_idx += 1
    return labels


def _strip_comment(line: str) -> str:
    """Strip `;` trailing comment from a line."""
    in_str = False
    for i, ch in enumerate(line):
        if ch in ('"', "'"):
            in_str = not in_str
        if ch == ';' and not in_str:
            return line[:i].strip()
    return line.strip()

# ---------------------------------------------------------------------------
# x86/x64 per-line resolver
# ---------------------------------------------------------------------------

def _resolve_x86_line(line: str, address: int, ai: ArchInfo,
                      length_hint: Optional[int] = None,
                      local_symbols: Optional[Dict[str, int]] = None
                      ) -> Tuple[str, List[str], List[str], int]:
    """Resolve symbols in a single x86 instruction line."""
    resolutions: List[str] = []
    warnings: List[str] = []

    parts = line.strip().split(None, 1)
    if not parts:
        return (line, resolutions, warnings, 1)

    mnem_raw = parts[0]
    rest = parts[1] if len(parts) > 1 else ""
    mnem = mnem_raw.upper()

    # Handle prefixes (lock, rep, ...)
    prefix = ''
    if mnem in ('LOCK', 'REP', 'REPE', 'REPNE', 'REPZ', 'REPNZ'):
        prefix = mnem_raw + ' '
        inner = rest.split(None, 1)
        if inner:
            mnem_raw = inner[0]
            rest = inner[1] if len(inner) > 1 else ""
            mnem = mnem_raw.upper()
        else:
            return (line, resolutions, warnings, 1)

    if not rest:
        return (line, resolutions, warnings, 1)

    # ---- Category 1: CALL / JMP / Jcc / LOOP ----
    is_branch = (mnem in ('CALL', 'JMP') or mnem.startswith('LOOP') or
                 (mnem.startswith('J') and mnem != 'JMP'))

    if is_branch:
        target = re.sub(r'\b(near|short|far)\s+(ptr\s+)?', '', rest, flags=re.I).strip()
        if not _is_hex_number(target) and not _is_register(target):
            sym_ea = resolve_symbol_expr(target, address, local_symbols=local_symbols)
            if sym_ea is not None:
                resolutions.append(f"{target} -> 0x{sym_ea:X}")
                resolved = f"{prefix}{mnem_raw} 0x{sym_ea:X}"
                est = 5 if mnem in ('CALL', 'JMP') else 6
                return (resolved, resolutions, warnings, est)
            else:
                warnings.append(f"Unresolved symbol: {target}")
        return (line, resolutions, warnings, 5)

    # ---- Category 2: LEA reg, symbol ----
    if mnem == 'LEA':
        opers = rest.split(',', 1)
        if len(opers) == 2:
            dst = opers[0].strip()
            src = opers[1].strip()
            sym_name, sym_ea = _extract_symbol(src, address, local_symbols=local_symbols)
            if sym_name is not None and sym_ea is not None:
                resolutions.append(f"{sym_name} -> 0x{sym_ea:X}")
                if ai.is_x64:
                    insn_len = length_hint or (7 if (_is_gpr64(dst) or dst.lower().startswith('r')) else 6)
                    disp = sym_ea - (address + insn_len)
                    if _in_rel32(disp):
                        resolved = f"{prefix}{mnem_raw} {dst}, [rip + {_rip_disp_str(disp)}]"
                        return (resolved, resolutions, warnings, insn_len)
                    else:
                        warnings.append(f"Symbol '{sym_name}' out of RIP-relative range")
                        return (line, resolutions, warnings, 7)
                else:
                    resolved = f"{prefix}{mnem_raw} {dst}, [0x{sym_ea:X}]"
                    return (resolved, resolutions, warnings, 6)
        return (_resolve_legacy_line(line, address), resolutions, warnings, 7)

    # ---- Category 3: MOV reg, offset symbol ----
    if mnem == 'MOV' and re.search(r'\boffset\b', rest, re.I):
        opers = rest.split(',', 1)
        if len(opers) == 2:
            dst = opers[0].strip()
            src = opers[1].strip()
            m = re.match(r'\boffset\s+(\S+)', src, re.I)
            if m:
                sym_candidate = m.group(1)
                sym_ea = resolve_symbol_expr(sym_candidate, address, local_symbols=local_symbols)
                if sym_ea is not None:
                    resolutions.append(f"{sym_candidate} -> 0x{sym_ea:X}")
                    if ai.is_x64 and (_is_gpr64(dst) or _is_gpr32(dst)):
                        insn_len = length_hint or 7
                        disp = sym_ea - (address + insn_len)
                        if _in_rel32(disp):
                            dst64 = _GPR32_TO_64.get(dst.lower(), dst)
                            resolved = f"{prefix}lea {dst64}, [rip + {_rip_disp_str(disp)}]"
                            return (resolved, resolutions, warnings, insn_len)
                        else:
                            resolved = f"{prefix}mov {dst}, 0x{sym_ea:X}"
                            warnings.append(f"'{sym_candidate}' out of RIP-rel range, using mov imm64")
                            return (resolved, resolutions, warnings, 10)
                    else:
                        resolved = f"{prefix}mov {dst}, 0x{sym_ea:X}"
                        return (resolved, resolutions, warnings, 5)

    # ---- Category 4: Memory access with [symbol] ----
    opers = _split_operands(rest)
    modified = False
    for idx, op in enumerate(opers):
        op_s = op.strip()
        bracket = re.search(r'\[([^\[\]]+)\]', op_s)
        if bracket:
            inner = bracket.group(1).strip()
            rewritten, mem_res = _rewrite_memory_expr(
                inner, address, ai, length_hint=length_hint,
                local_symbols=local_symbols)
            if rewritten is not None:
                resolutions.extend(mem_res)
                new_op = op_s[:bracket.start(1)] + rewritten + op_s[bracket.end(1):]
                opers[idx] = new_op
                modified = True
        else:
            mem_op, mem_res = _rewrite_ida_bare_memory_operand(
                op_s, address, ai, length_hint=length_hint,
                local_symbols=local_symbols)
            if mem_op is not None:
                resolutions.extend(mem_res)
                opers[idx] = mem_op
                modified = True
                continue
            # Category 5: bare symbol as immediate
            sym_name, sym_ea = _extract_symbol(op_s, address, local_symbols=local_symbols)
            if sym_name is not None and sym_ea is not None:
                resolutions.append(f"{sym_name} -> 0x{sym_ea:X}")
                if ai.is_x64 and sym_ea > 0x7FFFFFFF and mnem not in ('MOV', 'MOVABS'):
                    warnings.append(
                        f"'{sym_name}' (0x{sym_ea:X}) may not fit imm32 for '{mnem}'. "
                        f"Consider 'lea reg, {sym_name}' instead.")
                opers[idx] = op_s.replace(sym_name, f'0x{sym_ea:X}')
                modified = True

    if modified:
        resolved = f"{prefix}{mnem_raw} {', '.join(opers)}"
        return (resolved, resolutions, warnings, 7)

    # Fallback
    return (_resolve_legacy_line(line, address), resolutions, warnings, 5)


# ---------------------------------------------------------------------------
# Legacy resolver (non-x86 or fallback)
# ---------------------------------------------------------------------------

def _resolve_legacy_line(line: str, address: int) -> str:
    """Simple token-by-token symbol replacement."""
    parts = line.split(None, 1)
    if len(parts) < 2:
        return line
    mnem = parts[0]
    operands = parts[1].split(',')
    for idx, op in enumerate(operands):
        before, sep, after = op.partition('[')
        if sep:
            before = _resolve_legacy_tokens(before, address, ignore_keywords=True)
            after = _resolve_legacy_tokens(after.rstrip(']'), address, ignore_keywords=False) + ']'
            operands[idx] = before + sep + after
        else:
            operands[idx] = _resolve_legacy_tokens(op, address, ignore_keywords=True)
    return f"{mnem} {','.join(operands)}"


def _resolve_legacy_tokens(text: str, address: int, ignore_keywords: bool) -> str:
    """Replace symbol-like tokens in *text* with absolute addresses."""
    # Include @ to match versioned ELF symbols (e.g. stdin@@GLIBC_2_2_5)
    names = re.findall(r'[\$a-z0-9_:.@]+', text, re.I)
    for name in names:
        if ignore_keywords and name.lower() in X86_KEYWORDS:
            continue
        sym = name
        colon = name.partition(':')
        if colon[2]:
            sym = colon[2]
        ea = resolve_symbol(sym, address)
        if ea is not None:
            text = text.replace(sym, f'0x{ea:X}')
    return text


def _resolve_legacy_all(asm_text: str, address: int) -> str:
    """Apply legacy resolution to all lines."""
    lines = []
    for line in asm_text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith(';'):
            lines.append(_resolve_legacy_line(stripped, address))
        else:
            lines.append(line)
    return '\n'.join(lines)
