# -*- coding: utf-8 -*-
"""
PatchEx - Architecture detection & constants.

Detects the current IDB's processor and bitness, provides Keystone
arch/mode constants, and exposes shared lookup tables (registers,
mnemonics, keywords) used throughout the plugin.
"""

from __future__ import annotations

import re
from typing import Set, Optional, Tuple

import ida_ida

# ---------------------------------------------------------------------------
# Keystone import (graceful fallback)
# ---------------------------------------------------------------------------
try:
    from keystone import (
        Ks, KsError,
        KS_ARCH_X86, KS_MODE_16, KS_MODE_32, KS_MODE_64,
        KS_ARCH_ARM, KS_MODE_ARM, KS_MODE_THUMB,
        KS_ARCH_ARM64,
        KS_ARCH_MIPS, KS_MODE_MIPS32, KS_MODE_MIPS64,
        KS_ARCH_PPC, KS_MODE_PPC32, KS_MODE_PPC64,
        KS_ARCH_SPARC, KS_MODE_SPARC32, KS_MODE_SPARC64,
        KS_ARCH_SYSTEMZ,
        KS_MODE_LITTLE_ENDIAN, KS_MODE_BIG_ENDIAN,
        KS_OPT_SYNTAX, KS_OPT_SYNTAX_INTEL, KS_OPT_SYNTAX_NASM, KS_OPT_SYNTAX_ATT,
    )
    HAS_KEYSTONE = True
except ImportError:
    HAS_KEYSTONE = False
    Ks = KsError = None
    KS_ARCH_X86 = KS_MODE_16 = KS_MODE_32 = KS_MODE_64 = 0
    KS_ARCH_ARM = KS_MODE_ARM = KS_MODE_THUMB = 0
    KS_ARCH_ARM64 = 0
    KS_ARCH_MIPS = KS_MODE_MIPS32 = KS_MODE_MIPS64 = 0
    KS_ARCH_PPC = KS_MODE_PPC32 = KS_MODE_PPC64 = 0
    KS_ARCH_SPARC = KS_MODE_SPARC32 = KS_MODE_SPARC64 = 0
    KS_ARCH_SYSTEMZ = 0
    KS_MODE_LITTLE_ENDIAN = KS_MODE_BIG_ENDIAN = 0
    KS_OPT_SYNTAX = KS_OPT_SYNTAX_INTEL = KS_OPT_SYNTAX_NASM = KS_OPT_SYNTAX_ATT = 0

# ---------------------------------------------------------------------------
# Shared constants
# ---------------------------------------------------------------------------
JMP_REL32_SIZE = 5          # E9 xx xx xx xx
REL32_MIN      = -(1 << 31)
REL32_MAX      = (1 << 31) - 1

X86_NOP = 0x90

FILL_VALUES = {
    "CC (int3)":   {0xCC},
    "00 (zero)":   {0x00},
    "90 (nop)":    {0x90},
    "CC + 00":     {0xCC, 0x00},
    "CC + 90":     {0xCC, 0x90},
    "All three":   {0xCC, 0x00, 0x90},
}

# ---------------------------------------------------------------------------
# x86 register / mnemonic / keyword sets (for symbol resolver)
# ---------------------------------------------------------------------------
X86_REGISTERS: Set[str] = {
    # 64-bit GP
    "rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp",
    "r8","r9","r10","r11","r12","r13","r14","r15",
    # 32-bit GP
    "eax","ebx","ecx","edx","esi","edi","ebp","esp",
    "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d",
    # 16-bit GP
    "ax","bx","cx","dx","si","di","bp","sp",
    "r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w",
    # 8-bit GP
    "al","bl","cl","dl","sil","dil","bpl","spl",
    "ah","bh","ch","dh",
    "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b",
    # segment
    "cs","ds","es","fs","gs","ss",
    # FPU
    "st","st0","st1","st2","st3","st4","st5","st6","st7",
    # MMX
    "mm0","mm1","mm2","mm3","mm4","mm5","mm6","mm7",
    # XMM
    "xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7",
    "xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15",
    # YMM
    "ymm0","ymm1","ymm2","ymm3","ymm4","ymm5","ymm6","ymm7",
    "ymm8","ymm9","ymm10","ymm11","ymm12","ymm13","ymm14","ymm15",
    # ZMM
    "zmm0","zmm1","zmm2","zmm3","zmm4","zmm5","zmm6","zmm7",
    "zmm8","zmm9","zmm10","zmm11","zmm12","zmm13","zmm14","zmm15",
    # control / debug / misc
    "cr0","cr2","cr3","cr4","cr8",
    "dr0","dr1","dr2","dr3","dr6","dr7",
    "rip","eip","rflags","eflags",
}

X86_KEYWORDS: Set[str] = {
    "byte","word","dword","qword","tbyte","fword","oword",
    "xmmword","ymmword","xword","ptr","near","short","far","offset",
}

X86_BRANCH_MNEMONICS: Set[str] = {
    "call","jmp",
    "je","jne","jz","jnz","jl","jge","jle","jg","jb","jnb","jbe","ja",
    "js","jns","jp","jnp","jo","jno","jcxz","jecxz","jrcxz",
    "loop","loope","loopne",
}

X86_ALL_MNEMONICS: Set[str] = {
    "mov","movzx","movsx","movsxd","lea","push","pop","xchg",
    "cmovz","cmovnz","cmove","cmovne","cmovl","cmovge","cmovle","cmovg",
    "cmovb","cmovnb","cmovbe","cmova","cmovs","cmovns","cmovp","cmovnp",
    "add","sub","imul","mul","idiv","div","inc","dec","neg","not",
    "and","or","xor","shl","shr","sar","sal","rol","ror","rcl","rcr",
    "test","cmp","bt","bts","btr","btc","bsf","bsr",
    "adc","sbb",
    "call","ret","retn","jmp",
    "je","jne","jz","jnz","jl","jge","jle","jg","jb","jnb","jbe","ja",
    "js","jns","jp","jnp","jo","jno","jcxz","jecxz","jrcxz",
    "loop","loope","loopne",
    "nop","int3","int","syscall","sysenter","ud2","hlt","cdq","cqo",
    "cbw","cwde","cdqe",
    "pushfq","popfq","pushf","popf",
    "rep","repz","repnz","repe","repne",
    "movsb","movsw","movsd","movsq","stosb","stosw","stosd","stosq",
    "lodsb","lodsw","lodsd","lodsq","scasb","scasw","scasd","scasq",
    "cmpsb","cmpsw","cmpsd","cmpsq",
    "sete","setne","setl","setge","setle","setg","setb","setnb","setbe","seta",
    "sets","setns","setp","setnp","seto","setno",
    "fld","fst","fstp","fild","fist","fistp","fadd","fsub","fmul","fdiv",
    "fcom","fcomp","fcompp","ftst","fxch",
    "lock","wait","fwait",
    "endbr64","endbr32",
    "pxor","movdqu","movdqa","movaps","movups","addss","subss","mulss","divss",
    "addsd","subsd","mulsd","divsd","addps","subps","mulps","divps",
    "addpd","subpd","mulpd","divpd",
    "vaddps","vsubps","vmulps","vdivps","vaddpd","vsubpd","vmulpd","vdivpd",
    "vmovdqu","vmovdqa","vmovaps","vmovups","vpxor",
}

# Combined exclusion set for symbol resolver (things that are NOT symbols)
X86_EXCLUSIONS: Set[str] = X86_REGISTERS | X86_ALL_MNEMONICS | X86_KEYWORDS

# Regex matching a potential symbol name (includes @@ for versioned ELF symbols
# like stdin@@GLIBC_2_2_5)
RE_SYMBOL = re.compile(r'(?<![.\w@])([A-Za-z_$][A-Za-z0-9_$.@]*)(?![.\w@])')

# ---------------------------------------------------------------------------
# Architecture info
# ---------------------------------------------------------------------------

class ArchInfo:
    """Snapshot of the current IDB's architecture settings."""
    __slots__ = ('arch', 'mode', 'is_be', 'bits', 'cpu_name')

    def __init__(self):
        self.arch: int = 0
        self.mode: int = 0
        self.is_be: bool = False
        self.bits: int = 64
        self.cpu_name: str = ""
        self._detect()

    def _detect(self):
        """Detect architecture from the current IDB.

        Uses the modern ``ida_ida.inf_*`` free-function API that exists
        consistently across IDA 7.x, 8.x and 9.x.
        """
        if hasattr(ida_ida, 'inf_get_procname'):
            self.cpu_name = ida_ida.inf_get_procname().lower()
            self.is_be    = ida_ida.inf_is_be()

            if hasattr(ida_ida, 'inf_get_app_bitness'):
                bitness = ida_ida.inf_get_app_bitness()
                is_64 = (bitness == 64)
                is_32 = (bitness >= 32)
            else:
                is_64 = ida_ida.inf_is_64bit()
                is_32 = ida_ida.inf_is_32bit_or_higher() if hasattr(
                    ida_ida, 'inf_is_32bit_or_higher') else not ida_ida.inf_is_16bit()
        else:
            import idaapi
            info = idaapi.get_inf_structure()
            try:
                self.cpu_name = info.procname.lower()
            except Exception:
                self.cpu_name = info.procName.lower()
            is_64 = info.is_64bit()
            is_32 = info.is_32bit()
            try:
                self.is_be = idaapi.cvar.inf.is_be()
            except Exception:
                self.is_be = idaapi.cvar.inf.mf

        if is_64:
            self.bits = 64
        elif is_32:
            self.bits = 32
        else:
            self.bits = 16

        self._map_keystone(is_64, is_32)

    def _map_keystone(self, is_64: bool, is_32: bool):
        """Map IDA CPU info to Keystone arch + mode."""
        if not HAS_KEYSTONE:
            return

        endian = KS_MODE_BIG_ENDIAN if self.is_be else KS_MODE_LITTLE_ENDIAN
        cpu = self.cpu_name

        if cpu == "metapc":
            self.arch = KS_ARCH_X86
            if is_64:
                self.mode = KS_MODE_64
            elif is_32:
                self.mode = KS_MODE_32
            else:
                self.mode = KS_MODE_16
        elif cpu.startswith("arm"):
            if is_64:
                self.arch = KS_ARCH_ARM64
                self.mode = endian
            else:
                self.arch = KS_ARCH_ARM
                self.mode = KS_MODE_ARM | endian
        elif cpu.startswith("sparc"):
            self.arch = KS_ARCH_SPARC
            self.mode = (KS_MODE_SPARC64 if is_64 else KS_MODE_SPARC32) | endian
        elif cpu.startswith("ppc"):
            self.arch = KS_ARCH_PPC
            self.mode = (KS_MODE_PPC64 if is_64 else KS_MODE_PPC32) | KS_MODE_BIG_ENDIAN
        elif cpu.startswith("mips"):
            self.arch = KS_ARCH_MIPS
            self.mode = (KS_MODE_MIPS64 if is_64 else KS_MODE_MIPS32) | endian
        elif cpu.startswith("systemz") or cpu.startswith("s390"):
            self.arch = KS_ARCH_SYSTEMZ
            self.mode = KS_MODE_BIG_ENDIAN

    # -- Convenience queries -----------------------------------------------

    @property
    def is_x86(self) -> bool:
        return self.arch == KS_ARCH_X86

    @property
    def is_x64(self) -> bool:
        return self.arch == KS_ARCH_X86 and self.mode == KS_MODE_64

    @property
    def is_x86_32(self) -> bool:
        return self.arch == KS_ARCH_X86 and self.mode == KS_MODE_32

    @property
    def supported(self) -> bool:
        return self.arch != 0

    @property
    def name(self) -> str:
        names = {
            KS_ARCH_X86:     f"x86-{self.bits}",
            KS_ARCH_ARM:     "ARM",
            KS_ARCH_ARM64:   "ARM64",
            KS_ARCH_MIPS:    f"MIPS{self.bits}",
            KS_ARCH_PPC:     f"PPC{self.bits}",
            KS_ARCH_SPARC:   f"SPARC{self.bits}",
            KS_ARCH_SYSTEMZ: "SystemZ",
        }
        return names.get(self.arch, f"Unknown({self.cpu_name})")
