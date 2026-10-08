#!/usr/bin/env python3
"""Semantic regression tests for the ARCv2 SLEIGH module, run in Ghidra's p-code emulator.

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
if len(sys.argv) > 1:
    ctor = SleighLanguageProvider.class_.getDeclaredConstructor(ResourceFile)
    ctor.setAccessible(True)
    provider = ctor.newInstance(ResourceFile(File(sys.argv[1] + "/ARCv2.ldefs")))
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

print("1. ADD_S/MOV_S/CMP_S h,s3: s3 encodes 0..6, and 0b111 = -1 (binutils extract_simm3s)")
m = Machine(h16(0x740C) + h16(0x7624) + h16(0x774C) + h16(0x7574))
listing(m, [0x1000, 0x1002, 0x1004, 0x1006])
m.set("r1", 10); m.set("r3", 5)
m.step(4)
check("mov_s r0,4", m.reg("r0"), 4)
check("add_s r1,r1,6 (r1=10)", m.reg("r1"), 16)
check("mov_s r2,-1", m.reg("r2"), 0xFFFFFFFF)
check("cmp_s r3,5 (r3=5) sets Z", m.reg("Z"), 1)

print("2. LD_S b,[PCL,u10]: address = (PC & ~3) + u8*4")
m = Machine(h16(0x78E0) + h16(0xD002) + h16(0x78E0) + h16(0x78E0) + struct.pack("<I", 0x11223344))
listing(m, [0x1002])
m.step(2)
check("ld_s r0,[pcl,8] at 0x1002 loads the word at 0x1008", m.reg("r0"), 0x11223344)

print("3. JLI_S u10: PC = JLI_BASE + u10*4, BLINK = next instruction")
m = Machine(h16(0x5803))
listing(m, [0x1000])
m.set_aux(0x290, 0x2000)  # JLI_BASE
m.write(0x200C, h16(0x78E0))
m.step(1)
check("jli_s 3 with JLI_BASE=0x2000 jumps to", m.pc(), 0x200C)
check("jli_s sets blink", m.reg("blink"), 0x1002)

print("4. BRcc.d: the condition is evaluated before the delay-slot instruction runs")
#   0x1000 brne.d r0,r1,0x1008 ; 0x1004 add_s r0,r0,r1 (delay slot) ; 0x1006 mov_s r2,1 ; 0x1008 mov_s r3,1
m = Machine(w32(0x08090061) + h16(0x6038) + h16(0x714C) + h16(0x716C))
listing(m, [0x1000, 0x1004])
m.set("r0", 0); m.set("r1", 2)
m.step(1)
check("brne.d r0,r1 with r0=0,r1=2 is taken even though the slot makes r0 == r1; next pc", m.pc(), 0x1008)
check("delay slot executed (r0 = 0 + 2)", m.reg("r0"), 2)

print("5. BREQ.d executes its delay slot")
#   0x1000 breq.d r0,r0,0x1008 ; 0x1004 mov_s r2,1 (delay slot) ; 0x1006 nop_s ; 0x1008 nop_s
m = Machine(w32(0x08090020) + h16(0x714C) + h16(0x78E0) + h16(0x78E0))
listing(m, [0x1000])
m.step(1)
check("breq.d r0,r0 taken; next pc", m.pc(), 0x1008)
check("delay slot executed (r2 = 1)", m.reg("r2"), 1)

print("6. CLRI c / SETI c (cf. QEMU target/arc semfunc-v2.c)")
#   0x1000 clri r2 ; 0x1004 seti r2
m = Machine(w32(0x272F00BF) + w32(0x262F00BF))
listing(m, [0x1000, 0x1004])
m.set("IE", 1); m.set("E", 5); m.set("r2", 0x3000)
m.write(0x3000, struct.pack("<I", 0xA5A5A5A5))
m.step(1)
check("clri r2: r2 = 0x20 | IE<<4 | E", m.reg("r2"), 0x35)
check("clri r2: IE cleared", m.reg("IE"), 0)
check("clri r2: memory at old r2 untouched", m.read32(0x3000), 0xA5A5A5A5)
m.set("E", 0); m.set("r2", 0x35)
m.step(1)
check("seti r2 (r2=0x35): IE restored", m.reg("IE"), 1)
check("seti r2 (r2=0x35): E restored", m.reg("E"), 5)

print("7. RTIE does not fall through")
m = Machine(w32(0x246F003F))
listing(m, [0x1000])
ins = m.decoder.decodeInstruction(ram.getAddress(0x1000), m.t.getContext())
check("rtie has fall-through", bool(ins.getFlowType().hasFallthrough()), False)

print("8. BTST_S b,u5 tests the bit (Z set when the bit is clear)")
m = Machine(h16(0xB9E4))                       # btst_s r1,0x4
listing(m, [0x1000])
m.set("r1", 0x0F); m.set("Z", 0)
m.step(1)
check("btst_s r1,4 with r1=0x0f sets Z", m.reg("Z"), 1)

print("9. Register 63 (PCL) as a source operand")
m = Machine(h16(0x78E0) + w32(0x2740748A))     # nop_s ; add r10,pcl,0x12  (at 0x1002)
listing(m, [0x1002])
m.step(2)
check("add r10,pcl,0x12 at 0x1002 gives (0x1002 & ~3) + 0x12", m.reg("r10"), 0x1012)

print("10. SETcc a,b,c compares b with c")
m = Machine(w32(0x213A0080))                   # setlt r0,r1,r2
listing(m, [0x1000])
m.set("r1", 1); m.set("r2", 2)
m.step(1)
check("setlt r0,r1,r2 with r1=1,r2=2", m.reg("r0"), 1)

print("11. LD.AS a,[b,c] scales the value of register c")
m = Machine(w32(0x21F00080))                   # ld.as r0,[r1,r2]
listing(m, [0x1000])
m.set("r1", 0x3000); m.set("r2", 3)
m.write(0x3008, struct.pack("<I", 0x11111111)); m.write(0x300C, struct.pack("<I", 0x22222222))
m.step(1)
check("ld.as r0,[r1,r2] with r1=0x3000,r2=3 loads 0x300c", m.reg("r0"), 0x22222222)

print("12. SLEEP c with c[4] set enables interrupts and sets E")
m = Machine(w32(0x212F003F))                   # sleep r0
listing(m, [0x1000])
m.set("r0", 0x15); m.set("IE", 0); m.set("E", 0)
m.step(1)
check("sleep r0 (r0=0x15): IE", m.reg("IE"), 1)
check("sleep r0 (r0=0x15): E", m.reg("E"), 5)

print("13. CMP_S: C is the unsigned borrow of b - c (was the sign of the difference)")
#   0x1000 cmp_s r0,0xc ; 0x1002 cmp_s r1,0x2 ; 0x1004 cmp_s r0,r1
m = Machine(h16(0xE08C) + h16(0xE182) + h16(0x7030))
listing(m, [0x1000, 0x1002, 0x1004])
m.set("r0", 0xFFFFFFFF); m.set("r1", 1)
m.step(1)
check("cmp_s r0,0xc with r0=0xffffffff: C", m.reg("C"), 0)
check("cmp_s r0,0xc with r0=0xffffffff: Z", m.reg("Z"), 0)
check("cmp_s r0,0xc with r0=0xffffffff: N", m.reg("N"), 1)
m.step(1)
check("cmp_s r1,0x2 with r1=1: C", m.reg("C"), 1)
m.set("r1", 0xC)
m.step(1)
check("cmp_s r0,r1 with r0=0xffffffff,r1=0xc: C", m.reg("C"), 0)

print("14. RCMP b,c computes c - b")
m = Machine(w32(0x210D8080))                   # rcmp r1,r2
listing(m, [0x1000])
m.set("r1", 0xFFFFFFFF); m.set("r2", 0x7FFFFFFF)
m.step(1)
check("rcmp r1,r2 with r1=0xffffffff,r2=0x7fffffff: C (r2 < r1)", m.reg("C"), 1)
check("rcmp r1,r2: V (0x7fffffff - -1 overflows)", m.reg("V"), 1)
check("rcmp r1,r2: N", m.reg("N"), 1)

print("15. RSUB a,b,c computes c - b; RSUB a,b,r0 is not NEG")
#   0x1000 rsub.f r0,r1,r2 ; 0x1004 rsub.f r2,r1,r2 ; 0x1008 rsub r0,r1,r0
m = Machine(w32(0x210E8080) + w32(0x210E8082) + w32(0x210E0000))
listing(m, [0x1000, 0x1004, 0x1008])
m.set("r1", 0xFFFFFFFF); m.set("r2", 0x7FFFFFFF)
m.step(1)
check("rsub.f r0,r1,r2 with r1=0xffffffff,r2=0x7fffffff: r0", m.reg("r0"), 0x80000000)
check("rsub.f r0,r1,r2: C (r2 < r1)", m.reg("C"), 1)
check("rsub.f r0,r1,r2: V", m.reg("V"), 1)
m.set("r1", 2); m.set("r2", 3)
m.step(1)
check("rsub.f r2,r1,r2 with r1=2,r2=3: r2", m.reg("r2"), 1)
check("rsub.f r2,r1,r2: C from the original r2", m.reg("C"), 0)
check("0x1008 decodes as rsub", m.disasm(0x1008).split()[0], "rsub")
m.set("r0", 5)
m.step(1)
check("rsub r0,r1,r0 with r0=5,r1=2: r0", m.reg("r0"), 3)

print("16. SBC a,b,c computes b - c - C")
#   0x1000 sbc.f r0,r1,r2 ; 0x1004 sbc.f r2,r1,r2
m = Machine(w32(0x21038080) + w32(0x21038082))
listing(m, [0x1000, 0x1004])
m.set("r1", 10); m.set("r2", 3); m.set("C", 1)
m.step(1)
check("sbc.f r0,r1,r2 with r1=10,r2=3,C=1: r0", m.reg("r0"), 6)
check("sbc.f r0,r1,r2: C", m.reg("C"), 0)
m.set("r1", 0); m.set("r2", 0x7FFFFFFF); m.set("C", 1)
m.step(1)
check("sbc.f r2,r1,r2 with r1=0,r2=0x7fffffff,C=1: r2", m.reg("r2"), 0x80000000)
check("sbc.f r2,r1,r2: C", m.reg("C"), 1)
check("sbc.f r2,r1,r2: V from the original r2", m.reg("V"), 0)
check("sbc.f r2,r1,r2: N", m.reg("N"), 1)

print("17. NEG.F b: C is set when the source is not zero")
m = Machine(w32(0x214E8000) + w32(0x214E8000))  # neg.f r0,r1 (twice)
listing(m, [0x1000])
m.set("r1", 0xFFFFFFFF)
m.step(1)
check("neg.f r0,r1 with r1=-1: r0", m.reg("r0"), 1)
check("neg.f r0,r1 with r1=-1: C", m.reg("C"), 1)
m.set("r1", 0)
m.step(1)
check("neg.f r0,r1 with r1=0: C", m.reg("C"), 0)
check("neg.f r0,r1 with r1=0: Z", m.reg("Z"), 1)

print("18. GEN_OP sub-opcode 11011 is ASL_S b,c (b = c << 1, binutils 0x781B)")
m = Machine(h16(0x783B))                       # asl_s r0,r1
listing(m, [0x1000])
m.set("r0", 0x1234); m.set("r1", 0x40000003)
m.step(1)
check("asl_s r0,r1 with r1=0x40000003", m.reg("r0"), 0x80000006)

print("19. LD_S.AS a,[b,c] scales the index by 4")
m = Machine(h16(0x4940))                       # ld_s.as r0,[r1,r2]
listing(m, [0x1000])
m.set("r1", 0x3000); m.set("r2", 3)
m.write(0x3000, struct.pack("<IIII", 0x11111111, 0x22222222, 0x33333333, 0x44444444))
m.step(1)
check("ld_s.as r0,[r1,r2] with r1=0x3000,r2=3 loads 0x300c", m.reg("r0"), 0x44444444)

print("20. ADC.F with the destination aliasing a source: flags use the original operands")
m = Machine(w32(0x240190C3))                   # adc.f r3,r12,r3
listing(m, [0x1000])
m.set("r12", 0xFFFFFFFF); m.set("r3", 1); m.set("C", 0)
m.step(1)
check("adc.f r3,r12,r3 with r12=0xffffffff,r3=1: r3", m.reg("r3"), 0)
check("adc.f r3,r12,r3: C", m.reg("C"), 1)
check("adc.f r3,r12,r3: Z", m.reg("Z"), 1)

print("21. LPcc u7: target = (PC & ~3) + u7; the loop end tests LP_COUNT (QEMU helper_zol_verify)")
#   0x1000 nop_s ; 0x1002 lpne 0x100a ; 0x1006 add_s r0,r0,1 ; 0x1008 nop_s ; 0x100a add_s r1,r1,1 ; 0x100c nop_s
LOOP = h16(0x78E0) + w32(0x20E80162) + h16(0x6801) + h16(0x78E0) + h16(0x6921) + h16(0x78E0)
m = Machine(LOOP)
listing(m, [0x1002, 0x1006, 0x1008, 0x100A])
check("lpne at 0x1002 targets (0x1002 & ~3) + 0xa", m.disasm(0x1002).split()[-1], "0x0000100a")
m.set("Z", 0)
m.step(2)
check("lpne taken (Z=0): next pc", m.pc(), 0x1006)
check("lpne taken: LP_START", m.read_aux(2), 0x1006)
check("lpne taken: LP_END", m.read_aux(3), 0x100A)
m = Machine(LOOP)
m.set("Z", 1)
m.step(2)
check("lpne not taken (Z=1) skips the body to the loop end", m.pc(), 0x100A)
check("lpne not taken leaves LP_END unchanged", m.read_aux(3), 0)
m.step(1)
check("lpne not taken: the instruction at the loop end runs (r1)", m.reg("r1"), 1)
# LP marks the loop end with globalset(loopEnd=1). PcodeEmulator applies a globalset only to the
# instruction that runs next (DefaultPcodeThread.getContextAfterCommits), so a whole loop does not
# iterate in it. The checks below start at the loop end with the context LP commits there.
lp_ins = m.decoder.decodeInstruction(ram.getAddress(0x1002), m.t.getContext())
LOOP_END_CTX = DefaultPcodeThread.getContextAfterCommits(lp_ins, 0x100A)
for lp_end, count, want_pc, want_count, want_r1 in ((0x100A, 3, 0x1006, 2, 0), (0x100A, 1, 0x100C, 0, 1),
                                                    (0x2000, 3, 0x100C, 3, 1)):
    m = Machine(LOOP)
    m.set_aux(2, 0x1006); m.set_aux(3, lp_end); m.set("r60_lp_count", count)
    m.t.overrideCounter(ram.getAddress(0x100A)); m.t.overrideContext(LOOP_END_CTX)
    if count == 3 and lp_end == 0x100A:
        listing(m, [0x100A])
    m.step(1)
    what = f"at 0x100a with LP_END={lp_end:#x}, LP_COUNT={count}"
    check(f"{what}: next pc", m.pc(), want_pc)
    check(f"{what}: LP_COUNT", m.reg("r60_lp_count"), want_count)
    check(f"{what}: add_s r1,r1,1 executed", m.reg("r1"), want_r1)

print(f"\n{failures} check(s) failed")
sys.exit(failures)
