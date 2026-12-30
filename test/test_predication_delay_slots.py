#!/usr/bin/env python3
"""A skipped delay-slot operation must not skip the enclosing jump/call/return."""
import unittest
from arc_test_support import Machine, h16
from test_dsp_accumulate import op

RETURN_DELAY = h16(0x7FE0)


def condition(cc, z, n, c, v):
    return [True, z, not z, not n, n, c, not c, v, not v,
            not z and n == v, n == v, n != v, z or n != v,
            not c and not z, c or z, not n and not z][cc]


class PredicationDelaySlotTests(unittest.TestCase):
    def machine(self, slot, z=0, n=1, c=1, v=0, parent=RETURN_DELAY):
        m = Machine(parent + slot)
        m.set('blink', 0x2000)
        m.set('r0', 5)
        m.set('r1', 3)
        m.set('r2', 0x3000)
        m.set('acc', 9)
        for name, value in zip('ZNCV', (z, n, c, v)):
            m.set(name, int(value))
        return m

    def test_all_conditions_in_return_delay_slot(self):
        for flags in range(16):
            z, n, c, v = [bool(flags >> bit & 1) for bit in range(4)]
            for cc in range(16):
                with self.subTest(flags=flags, cc=cc):
                    m = self.machine(op(0x0A, b=0, c=1, form=3, cc=cc, major=4), z, n, c, v)
                    self.assertIsNot(m.step(), False)
                    self.assertEqual(m.pc(), 0x2000)
                    self.assertEqual(m.reg('r0'), 3 if condition(cc, z, n, c, v) else 5)
                    self.assertEqual([m.reg(x) for x in 'ZNCV'], [int(x) for x in (z, n, c, v)])

    def test_alu_and_dsp_slots(self):
        for opcode, major, result in [(0, 4, 8), (2, 4, 2), (4, 4, 1),
                                       (0, 5, 40), (0x1C, 6, 15), (0x0F, 5, 24)]:
            for flags in (False, True):
                for taken in (False, True):
                    with self.subTest(opcode=opcode, major=major, flags=flags, taken=taken):
                        slot = op(opcode, b=0, c=1, form=3, cc=1, major=major, flags=flags)
                        m = self.machine(slot, z=taken)
                        self.assertIsNot(m.step(), False)
                        self.assertEqual(m.pc(), 0x2000)
                        self.assertEqual(m.reg('r0'), result if taken else 5)
                        if not taken:
                            self.assertEqual(m.reg('acc'), 9)
                            self.assertEqual([m.reg(x) for x in 'ZNCV'], [0, 1, 1, 0])

    def test_unflagged_discard_in_return_slot(self):
        for opcode in (0, 2, 4, 0x1F):
            with self.subTest(opcode=opcode):
                m = self.machine(op(opcode, a=62, b=0, c=1, major=4))
                self.assertIsNot(m.step(), False)
                self.assertEqual(m.pc(), 0x2000)
                self.assertEqual(m.reg('r0'), 5)
                self.assertEqual([m.reg(x) for x in 'ZNCV'], [0, 1, 1, 0])

    def test_compact_ne_slots(self):
        for word, result in [(0x78C0, 0), (0x703C, 3)]:
            for z in (0, 1):
                with self.subTest(word=hex(word), z=z):
                    m = self.machine(h16(word), z=z)
                    self.assertIsNot(m.step(), False)
                    self.assertEqual(m.pc(), 0x2000)
                    self.assertEqual(m.reg('r0'), 5 if z else result)

    def test_long_immediate_slot(self):
        for taken in (False, True):
            m = self.machine(op(0x0A, b=0, c=62, form=3, cc=1, major=4,
                                literal=0x12345678), z=taken)
            self.assertIsNot(m.step(), False)
            self.assertEqual(m.pc(), 0x2000)
            self.assertEqual(m.reg('r0'), 0x12345678 if taken else 5)

    def test_call_target_and_link_are_preserved(self):
        for taken in (False, True):
            slot = op(0x0A, b=0, c=1, form=3, cc=1, major=4)
            m = self.machine(slot, z=taken, parent=h16(0x7A60))  # jl_s.d [r2]
            self.assertIsNot(m.step(), False)
            self.assertEqual(m.pc(), 0x3000)
            self.assertEqual(m.reg('blink'), 0x1006)
            self.assertEqual(m.reg('r0'), 3 if taken else 5)


if __name__ == '__main__':
    unittest.main()
