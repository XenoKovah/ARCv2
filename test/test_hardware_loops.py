#!/usr/bin/env python3
"""Hardware-loop decode, program-backed emulation, and decompiler regressions.

Pass a language directory optionally. Program-backed emulation is intentional:
PcodeEmulator alone does not retain future-address globalset context commits.
All examples are synthetic, independently encoded from the ARCv2 opcode tables.
"""
import struct
import unittest
from arc_test_support import lang, ram, aux, JB, h16, w32
from java.io import ByteArrayInputStream
from java.lang import Object
from java.math import BigInteger
from ghidra.app.decompiler import DecompInterface
from ghidra.app.emulator import EmulatorHelper
from ghidra.program.database import ProgramDB
from ghidra.program.disassemble import Disassembler
from ghidra.program.model.address import AddressSet
from ghidra.program.model.data import UnsignedIntegerDataType
from ghidra.program.model.pcode import PcodeOp
from ghidra.program.model.symbol import SourceType
from ghidra.util.task import ConsoleTaskMonitor

NOP = h16(0x78E0)
RETURN = h16(0x7EE0)
ADD_R0 = h16(0x6801)
ADD_R1 = h16(0x6921)
EXIT = 0x70000000


def lp(address, end, form=1, cc=1):
    delta = ((end - (address & ~3) + 0x80000000) & 0xFFFFFFFF) - 0x80000000
    if form == 2:
        assert delta % 2 == 0 and -4096 <= delta <= 4094
        imm = (delta // 2) & 0xFFF
        return w32(0x20A80000 | (imm & 63) << 6 | imm >> 6)
    assert delta % 2 == 0 and 0 <= delta <= 126
    return w32((0x20680000 if form == 1 else 0x20E80020 | cc) | (delta // 2) << 6)


def sr(b, index, form=1, literal=None):
    word = 0x202B0000 | (b & 7) << 24 | (b >> 3) << 12 | form << 22
    if form == 2:
        word |= (index & 63) << 6 | ((index & 0xFFF) >> 6)
    else:
        word |= index << 6
    return w32(word) + (w32(literal & 0xFFFFFFFF) if literal is not None else b'')


class Fixture:
    def __init__(self, segments, entry):
        self.consumer = Object()
        self.program = ProgramDB('arc_loop_test', lang, lang.getDefaultCompilerSpec(), self.consumer)
        self.monitor = ConsoleTaskMonitor()
        self.entry = entry
        p = self.program
        tx = p.startTransaction('synthetic loop fixture')
        try:
            allowed = AddressSet()
            for i, (address, data) in enumerate(segments):
                block = p.getMemory().createInitializedBlock(
                    f'code{i}', ram.getAddress(address), ByteArrayInputStream(JB(data)),
                    len(data), self.monitor, False)
                block.setExecute(True)
                allowed.add(block.getStart(), block.getEnd())
            dis = Disassembler.getDisassembler(p, self.monitor, None)
            dis.disassemble(ram.getAddress(entry), allowed)
        finally:
            p.endTransaction(tx, True)
        self.emu = EmulatorHelper(p)
        self.emu.getEmulator().setExecuteAddress(entry)
        for name, value in [('blink', EXIT), ('r0', 0), ('r1', 0), ('Z', 0), ('N', 1), ('C', 1), ('V', 0)]:
            self.set(name, value)
        self.emu.writeMemory(aux.getAddress(8), struct.pack('<II', 0, 0))
        self.emu.writeMemory(aux.getAddress(0x28), struct.pack('<I', 0))

    def set(self, name, value):
        self.emu.writeRegister(name, BigInteger(str(value)))

    def reg(self, name):
        return self.emu.readRegister(name).longValue()

    def pc(self):
        return self.emu.getExecutionAddress().getOffset()

    def step(self):
        if not self.emu.step(self.monitor):
            raise AssertionError(str(self.emu.getLastError()))

    def run_to(self, target=EXIT, limit=300):
        for _ in range(limit):
            if self.pc() == target:
                return
            self.step()
        raise AssertionError(f'PC {self.pc():#x} did not reach {target:#x} in {limit} steps')

    def close(self):
        self.emu.dispose()
        self.program.release(self.consumer)


class HardwareLoopTests(unittest.TestCase):
    def fixture(self, segments, entry):
        f = Fixture(segments, entry)
        self.addCleanup(f.close)
        return f

    def simple(self, base=0x1000, form=1):
        end = base + 8
        return self.fixture([(base, lp(base, end, form) + ADD_R0 + NOP + ADD_R1 + RETURN)], base)

    def test_full_width_static_loops(self):
        # Include halfword alignment, high addresses, and a loop crossing a 256MB boundary.
        for base in [0x1000, 0x1002, 0x0FFFFFFA, 0x80001002, 0xFFFFF002]:
            for form in [1, 2]:
                for count in [1, 2, 4]:
                    with self.subTest(base=hex(base), form=form, count=count):
                        f = self.simple(base, form)
                        f.set('r60_lp_count', count)
                        f.run_to()
                        self.assertEqual((f.reg('r0'), f.reg('r1'), f.reg('r60_lp_count')), (count, 1, 0))
                        self.assertEqual([f.reg(x) for x in 'ZNCV'], [0, 1, 1, 0])
                        ins = f.program.getListing().getInstructionAt(ram.getAddress(base + 8))
                        targets = [op.getInput(0).getAddress().getOffset() for op in ins.getPcode()
                                   if op.getOpcode() == PcodeOp.BRANCH and op.getInput(0).getAddress().isMemoryAddress()]
                        self.assertIn(base + 4, targets)

    def test_pc_wraparound(self):
        base, body, end = 0xFFFFFFFA, 0xFFFFFFFE, 2
        f = self.fixture([(base, lp(base, end) + ADD_R0),
                          (0, NOP + ADD_R1 + RETURN)], base)
        f.set('r60_lp_count', 3)
        f.run_to()
        self.assertEqual((f.reg('r0'), f.reg('r1'), f.reg('r60_lp_count')), (3, 1, 0))
        ins = f.program.getListing().getInstructionAt(ram.getAddress(end))
        targets = [op.getInput(0).getAddress().getOffset() for op in ins.getPcode()
                   if op.getOpcode() == PcodeOp.BRANCH and op.getInput(0).getAddress().isMemoryAddress()]
        self.assertIn(body, targets)

    def test_conditional_entry_and_skip(self):
        base = 0x2002
        for taken in [False, True]:
            f = self.simple(base, form=3)  # EQ
            f.emu.writeMemory(aux.getAddress(0x28), struct.pack('<I', 0xA5A51234))
            f.set('Z', int(taken))
            f.set('r60_lp_count', 3)
            f.run_to()
            self.assertEqual(f.reg('r0'), 3 if taken else 0)
            self.assertEqual(f.reg('r1'), 1)
            self.assertEqual(f.reg('r60_lp_count'), 0 if taken else 3)
            status = struct.unpack('<I', bytes(f.emu.readMemory(aux.getAddress(0x28), 4)))[0]
            self.assertEqual(status, 0xA5A50234 if taken else 0xA5A51234)

    def test_zero_count_wraps_at_endpoint(self):
        f = self.simple()
        f.set('r60_lp_count', 0)
        f.run_to(0x1008)
        f.step()
        self.assertEqual(f.pc(), 0x1004)
        self.assertEqual(f.reg('r60_lp_count'), 0xFFFFFFFF)
        self.assertEqual(f.reg('r1'), 0)

    def test_signed_displacement_endpoint(self):
        # Static context must work for both signs and extreme s13 displacements.
        setup = 0x90002002
        for delta in [-4096, -2, 126, 4094]:
            end = (setup & ~3) + delta
            if setup <= end < setup + 6:
                continue
            f = self.fixture([(setup, lp(setup, end, form=2) + RETURN),
                              (end, ADD_R1 + RETURN)], setup)
            f.set('r60_lp_count', 2)
            f.step()  # establish the runtime loop registers
            f.emu.getEmulator().setExecuteAddress(end)
            f.step()
            self.assertEqual(f.pc(), setup + 4)
            self.assertEqual(f.reg('r60_lp_count'), 1)
            self.assertEqual(f.reg('r1'), 0)
            ins = f.program.getListing().getInstructionAt(ram.getAddress(end))
            targets = [op.getInput(0).getAddress().getOffset() for op in ins.getPcode()
                       if op.getOpcode() == PcodeOp.BRANCH and op.getInput(0).getAddress().isMemoryAddress()]
            self.assertIn(setup + 4, targets)

    def test_explicit_start_write_uses_runtime_target(self):
        base = 0x3000
        end = base + 12
        code = lp(base, end) + sr(3, 2) + ADD_R0 + NOP + ADD_R1 + RETURN
        f = self.fixture([(base, code)], base)
        f.set('r3', base + 8)
        f.set('r60_lp_count', 3)
        f.run_to()
        self.assertEqual((f.reg('r0'), f.reg('r1')), (3, 1))

    def test_register_end_write_moves_endpoint(self):
        base = 0x4000
        old_end, new_end = base + 12, base + 16
        for register_index in [False, True]:
            # With register_index=True, r5 contains auxiliary index 3; its encoding is 5.
            store = sr(4, 5, form=0) if register_index else sr(4, 3)
            code = lp(base, old_end) + store + ADD_R0 + NOP + ADD_R1 + NOP + RETURN
            f = self.fixture([(base, code)], base)
            f.set('r4', new_end)
            f.set('r5', 3)
            f.set('r60_lp_count', 3)
            f.run_to()
            self.assertEqual((f.reg('r0'), f.reg('r1'), f.reg('r60_lp_count')), (3, 3, 0))

    def test_loops_configured_only_with_auxiliary_writes(self):
        for form in [1, 2]:
            for literal in [False, True]:
                base = 0x5000
                prefix_size = 16 if literal else 8
                body, end = base + prefix_size, base + prefix_size + 4
                code = (sr(62, 2, form, body) + sr(62, 3, form, end) if literal else
                        sr(3, 2, form) + sr(4, 3, form))
                code += ADD_R0 + NOP + ADD_R1 + RETURN
                f = self.fixture([(base, code)], base)
                f.set('r3', body)
                f.set('r4', end)
                f.set('r60_lp_count', 3)
                f.run_to()
                self.assertEqual((f.reg('r0'), f.reg('r1'), f.reg('r60_lp_count')), (3, 1, 0))

    def test_replaced_loop_register_state(self):
        end = 0x100A
        f = self.fixture([(0x1000, lp(0x1000, end) + ADD_R0 + NOP + NOP + ADD_R1 + RETURN)], 0x1000)
        f.set('r60_lp_count', 2)
        f.run_to(end)
        # Model restored interrupt/outer-loop state at an already marked endpoint.
        f.emu.writeMemory(aux.getAddress(8), struct.pack('<II', 0x1006, end))
        f.step()
        self.assertEqual(f.pc(), 0x1006)
        f.emu.writeMemory(aux.getAddress(12), struct.pack('<I', 0x3000))
        f.emu.getEmulator().setExecuteAddress(end)
        f.step()
        self.assertEqual(f.pc(), end + 2)
        self.assertEqual(f.reg('r1'), 1)

    def test_loop_inhibit_ignores_endpoint(self):
        f = self.simple()
        f.set('r60_lp_count', 3)
        f.run_to(0x1008)
        f.emu.writeMemory(aux.getAddress(0x28), struct.pack('<I', 0x1000))
        f.step()
        self.assertEqual((f.pc(), f.reg('r1'), f.reg('r60_lp_count')), (0x100A, 1, 3))

    def test_auxiliary_loop_shorter_than_minimum_is_ignored(self):
        base, body, end = 0x6000, 0x6008, 0x600A
        code = sr(3, 2) + sr(4, 3) + NOP + ADD_R1 + RETURN
        f = self.fixture([(base, code)], base)
        f.set('r3', body)
        f.set('r4', end)
        f.set('r60_lp_count', 3)
        f.run_to()
        self.assertEqual((f.reg('r1'), f.reg('r60_lp_count')), (1, 3))

    def test_decompiler_recovers_static_loop(self):
        base = 0x0FFFFFF8
        counter = w32(0x244A70C0)  # mov lp_count,3
        setup = base + 6
        end = base + 14
        code = h16(0x700C) + counter + lp(setup, end) + ADD_R0 + NOP + RETURN
        f = self.fixture([(base, code)], base)
        p = f.program
        tx = p.startTransaction('test function')
        try:
            fn = p.getFunctionManager().createFunction('count_three', ram.getAddress(base),
                                                       AddressSet(ram.getAddress(base), ram.getAddress(base + len(code) - 1)),
                                                       SourceType.USER_DEFINED)
            fn.setReturnType(UnsignedIntegerDataType.dataType, SourceType.USER_DEFINED)
        finally:
            p.endTransaction(tx, True)
        dec = DecompInterface()
        try:
            self.assertTrue(dec.openProgram(p))
            result = dec.decompileFunction(fn, 30, f.monitor)
            self.assertTrue(result.decompileCompleted(), result.getErrorMessage())
            c = result.getDecompiledFunction().getC()
            self.assertNotIn('halt_baddata', c)
            # Ghidra may retain an early jumptable warning for the runtime
            # fallback even after proving it unreachable. Check the resulting
            # control flow, including CALLIND, rather than that stale warning.
            self.assertTrue('while' in c or 'for (' in c, c)
            indirect = [op for op in result.getHighFunction().getPcodeOps() if op.getOpcode() in (PcodeOp.BRANCHIND, PcodeOp.CALLIND)]
            self.assertEqual(indirect, [], c)
        finally:
            dec.dispose()


if __name__ == '__main__':
    unittest.main()
