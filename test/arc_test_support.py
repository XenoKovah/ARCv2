#!/usr/bin/env python3
"""Shared support for semantic regression tests for the ARCv2 SLEIGH module, run in Ghidra's p-code emulator.

Each test loads a few hand-encoded ARCv2 instructions (encodings from GNU binutils
opcodes/arc-tbl.h templates; the disassembly is printed so it can be checked), steps them
with ghidra.pcode.emu.PcodeEmulator and compares registers/memory with the ARCv2 ISA.

Usage (requires pyghidra and a Ghidra install, GHIDRA_INSTALL_DIR set):
    python test_semantics.py                      # use the installed ARCv2:LE:32:default
    python test_semantics.py /path/to/languages   # load ARCv2.ldefs from a directory instead
                                                  # (the directory must contain a compiled ARCv2.sla)
Exit status is the number of failed checks.
"""
import struct, sys
import pyghidra
pyghidra.start(verbose=False)
import jpype
from generic.jar import ResourceFile
from java.io import File
from ghidra.app.plugin.processors.sleigh import SleighLanguageProvider
from ghidra.program.model.lang import LanguageID
from ghidra.program.util import DefaultLanguageService
from ghidra.pcode.emu import DefaultPcodeThread, PcodeEmulator, SleighInstructionDecoder
from ghidra.pcode.exec import PcodeExecutorStatePiece

LANG_ID = LanguageID("ARCv2:LE:32:default")
if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
    ctor = SleighLanguageProvider.class_.getDeclaredConstructor(ResourceFile)
    ctor.setAccessible(True)
    provider = ctor.newInstance(ResourceFile(File(sys.argv.pop(1) + "/ARCv2.ldefs")))
    lang = provider.getLanguage(LANG_ID)
else:
    lang = DefaultLanguageService.getLanguageService().getLanguage(LANG_ID)
ram = lang.getDefaultSpace()
aux = lang.getAddressFactory().getAddressSpace("AUX_REGS_BASE")
JB = jpype.JArray(jpype.JByte)
INSPECT = PcodeExecutorStatePiece.Reason.INSPECT

def h16(v):  # one 16-bit instruction (little endian)
    return struct.pack("<H", v)
def w32(v):  # one 32-bit instruction: high halfword first, each halfword little endian
    return struct.pack("<HH", v >> 16, v & 0xFFFF)

failures = 0

class Machine:
    def __init__(self, code, base=0x1000):
        self.emu = PcodeEmulator(lang)
        self.base = base
        self.write(base, code)
        self.t = self.emu.newThread()
        self.t.overrideCounter(ram.getAddress(base))
        self.st = self.t.getState()
        self.decoder = SleighInstructionDecoder(lang, self.emu.getSharedState())
    def write(self, addr, data):
        self.emu.getSharedState().setVar(ram.getAddress(addr), len(data), True, JB(data))
    def read32(self, addr):
        return struct.unpack("<I", bytes(self.emu.getSharedState().getVar(ram.getAddress(addr), 4, True, INSPECT)))[0]
    def reg(self, name):
        r = lang.getRegister(name)
        return int.from_bytes(bytes(self.st.getVar(r, INSPECT)), "little")
    def set(self, name, v):
        r = lang.getRegister(name)
        self.st.setVar(r, JB(int(v & ((1 << (8 * r.getNumBytes())) - 1)).to_bytes(r.getNumBytes(), "little")))
    def set_aux(self, num, v):
        self.emu.getSharedState().setVar(aux.getAddress(num * 4), 4, True, JB(struct.pack("<I", v)))
    def read_aux(self, num):
        return struct.unpack("<I", bytes(self.emu.getSharedState().getVar(aux.getAddress(num * 4), 4, True, INSPECT)))[0]
    def pc(self):
        return self.t.getCounter().getOffset()
    def disasm(self, addr):
        return str(self.decoder.decodeInstruction(ram.getAddress(addr), self.t.getContext()))
    def step(self, n=1):
        global failures
        for _ in range(n):
            try:
                self.t.stepInstruction()
            except Exception as e:
                failures += 1
                print(f"  [FAIL] could not execute the instruction at {self.pc():#x}: {str(e).splitlines()[0][:120]}")
                return False
        return True

def check(name, got, want):
    global failures
    ok = got == want
    failures += 0 if ok else 1
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}: got {got:#x}, want {want:#x}" if isinstance(got, int) else
          f"  [{'PASS' if ok else 'FAIL'}] {name}: got {got}, want {want}")

def listing(m, addrs):
    for a in addrs:
        try: print(f"    {a:#06x}: {m.disasm(a)}")
        except Exception as e: print(f"    {a:#06x}: <decode error {e}>")

