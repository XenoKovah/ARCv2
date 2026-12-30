#!/usr/bin/env python3
"""SETACC and ASLACC state transitions, including 40/72-bit guards and profiles."""
import unittest
from arc_test_support import Machine, lang, ram, w32
from test_dsp_accumulate import op, signed, MASK, MASK64
from ghidra.program.model.lang import RegisterValue
from java.math import BigInteger


class AccumulatorControlTests(unittest.TestCase):
    def machine(self, code, guard=False, pa=False):
        m = Machine(code)
        m.set('acc', 0x89ABCDEF12345678)
        m.set_aux(0x581, 0xA5F0007F)
        m.set_aux(0x583, 0x5AF00080)
        m.set_aux(0x59F, 0x10000 | (4 if guard else 0) | (8 if pa else 0))
        for name, value in zip('ZNCV', (1, 1, 1, 0)):
            m.set(name, value)
        return m

    def test_setacc_all_initialization_modes(self):
        for guard in (False, True):
            for pa in (False, True):
                for formatted in (False, True):
                    for mode in range(16):
                        for value in (0, 0x7FFFFFFF, 0x89ABCDEF):
                            with self.subTest(guard=guard, pa=pa, formatted=formatted,
                                              mode=mode, value=value):
                                control = mode << 8 | int(formatted)
                                m = self.machine(op(0x0D, flags=True), guard, pa)
                                m.set('r2', value)
                                m.set('r3', control)
                                low, high, glo, ghi = 0x12345678, 0x89ABCDEF, 0x7F, 0x80
                                if not formatted:
                                    target = mode & 3
                                    if target == 0:
                                        low = value
                                    elif target == 1:
                                        high = value
                                    elif target == 2:
                                        glo = value & 255
                                    else:
                                        ghi = value & 255
                                elif mode < 12:
                                    sign = 255 if value >> 31 and mode < 8 else 0
                                    lane_mode = mode % 4
                                    fraction = 4 <= mode < 8
                                    if lane_mode == 0:
                                        full = ((value << 32 if pa else signed(value, 32) << 31)
                                                if fraction else value if mode == 8 else signed(value, 32))
                                        low, high = full & MASK, full >> 32 & MASK
                                        if guard:
                                            ghi = sign
                                    else:
                                        lane = (signed(value, 32) >> 1 & MASK) if fraction and not pa else value
                                        if lane_mode in (1, 3):
                                            low = lane
                                            if guard:
                                                glo = sign
                                        if lane_mode in (2, 3):
                                            high = lane
                                            if guard:
                                                ghi = sign
                                self.assertIsNot(m.step(), False)
                                self.assertEqual(m.reg('acc'), high << 32 | low)
                                self.assertEqual(m.reg('r0'), 0)  # ignored destination
                                self.assertEqual(m.read_aux(0x581), 0xA5F00000 | glo)
                                self.assertEqual(m.read_aux(0x583), 0x5AF00000 | ghi)
                                self.assertEqual(m.read_aux(0x580), low)
                                self.assertEqual(m.read_aux(0x582), high)
                                self.assertEqual([m.reg(x) for x in 'ZNCV'], [1, 1, 1, 0])

    def test_aslacc_profiles_modes_and_shift_boundaries(self):
        shifts = [-128, -72, -65, -64, -40, -32, -1, 0, 1, 31, 32, 63, 64, 71, 72, 127]
        for guard in (False, True):
            for limited in (False, True):
                for mode in range(4):
                    for shift in shifts:
                        with self.subTest(guard=guard, limited=limited, mode=mode, shift=shift):
                            m = self.machine(op(0x2F, a=0x3F, b=0, c=3), guard)
                            if limited:
                                override = RegisterValue(lang.getRegister('dspShiftLimited'), BigInteger.ONE)
                                m.t.overrideContext(m.t.getContext().combineValues(override))
                            control = (shift & 255) | mode << 8 | ((-shift & 255) << 16)
                            m.set('r3', control)
                            limit = 8 if limited else 72
                            amount = min(limit, max(-limit, shift))
                            other_amount = min(limit, max(-limit, signed(-shift & 255, 8)))
                            low, high, glo, ghi = 0x12345678, 0x89ABCDEF, 0x7F, 0x80

                            def shifted(value, width, count):
                                value = signed(value, width)
                                return (value << count if count >= 0 else value >> -count) & ((1 << width) - 1)

                            if mode == 0:
                                value = high << 32 | low | ((ghi << 64) if guard else 0)
                                result = shifted(value, 72 if guard else 64, amount)
                                low, high = result & MASK, result >> 32 & MASK
                                if guard:
                                    ghi = result >> 64 & 255
                            else:
                                width = 40 if guard else 32
                                if mode in (1, 3):
                                    result = shifted(low | ((glo << 32) if guard else 0), width, amount)
                                    low = result & MASK
                                    if guard:
                                        glo = result >> 32 & 255
                                if mode in (2, 3):
                                    result = shifted(high | ((ghi << 32) if guard else 0), width,
                                                     other_amount if mode == 3 else amount)
                                    high = result & MASK
                                    if guard:
                                        ghi = result >> 32 & 255
                            self.assertIsNot(m.step(), False)
                            self.assertEqual(m.reg('acc'), high << 32 | low)
                            self.assertEqual(m.read_aux(0x581), 0xA5F00000 | glo)
                            self.assertEqual(m.read_aux(0x583), 0x5AF00000 | ghi)
                            self.assertEqual([m.reg(x) for x in 'ZNCV'], [1, 1, 1, 0])

    def test_immediate_forms_and_false_setacc_condition(self):
        for literal in (False, True):
            code = op(0x2F, a=0x3F, b=0, c=62 if literal else 7,
                      form=0 if literal else 1, literal=0xE1 if literal else None)
            m = self.machine(code)
            self.assertIsNot(m.step(), False)
            expected = signed(0x89ABCDEF12345678, 64) >> 31 if literal else 0x89ABCDEF12345678 << 7
            self.assertEqual(m.reg('acc'), expected & MASK64)
        m = self.machine(op(0x0D, form=3, cc=2, flags=True))  # NE is false
        m.set('r2', 0x12345678)
        m.set('r3', 1)
        self.assertIsNot(m.step(), False)
        self.assertEqual(m.reg('acc'), 0x89ABCDEF12345678)

    def test_fixed_setacc_opcode_bit(self):
        # SETACC's bit 15 is part of the opcode, not a flag-update suffix.
        # Literal encoding from the published opcode table, independent of op().
        m = self.machine(w32(0x2A8D800C))  # setacc r2,r2,0x300
        m.set('r2', 0x11223344)
        self.assertTrue(m.disasm(0x1000).startswith('setacc'))
        self.assertIsNot(m.step(), False)
        self.assertEqual(m.read_aux(0x583), 0x5AF00044)
        self.assertEqual([m.reg(x) for x in 'ZNCV'], [1, 1, 1, 0])

    def test_illegal_operands(self):
        for code in [op(0x0D, a=60, flags=True), op(0x0D, a=63, flags=True),
                     op(0x2F, a=0x3F, b=0, c=60)]:
            m = Machine(code)
            with self.assertRaises(Exception):
                m.decoder.decodeInstruction(ram.getAddress(0x1000), m.t.getContext())


if __name__ == '__main__':
    unittest.main()
