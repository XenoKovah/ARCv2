#!/usr/bin/env python3
"""Compact multiply regressions, encoded independently of the SLEIGH source.

Encoding: GNU binutils opcodes/arc-tbl.h MPY_S/MPYW_S/MPYUW_S templates.
Semantics: Synopsys ARCv2 PRM 6359-001 pp. 639, 656, 658, 1579, 1604, 1608.
Pass this checkout's language directory as the first argument.
"""
import unittest
from arc_test_support import Machine, h16

MASK = 0xFFFFFFFF
REGISTERS = (0, 1, 2, 3, 12, 13, 14, 15)
OPCODES = {'mpy_s': 0x0C, 'mpyw_s': 0x09, 'mpyuw_s': 0x0A}


def instruction(name, b=1, c=0):
    return h16(0x7800 | REGISTERS.index(b) << 8 |
               REGISTERS.index(c) << 5 | OPCODES[name])


def signed(value, bits):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def product(name, b, c):
    if name == 'mpy_s':
        return signed(b, 32) * signed(c, 32) & MASK
    if name == 'mpyw_s':
        return signed(b, 16) * signed(c, 16) & MASK
    return (b & 0xFFFF) * (c & 0xFFFF)


class CompactMultiplyTests(unittest.TestCase):
    def verify(self, name, bv, cv, b=1, c=0, flags=0, delayed=False):
        code = instruction(name, b, c)
        m = Machine((h16(0x7FE0) if delayed else b'') + code)
        for reg in REGISTERS:
            m.set(f'r{reg}', 0x11223300 + reg)
        m.set(f'r{b}', bv)
        if b != c:
            m.set(f'r{c}', cv)
        else:
            cv = bv
        m.set('blink', 0x2000)
        m.set('acc', 0x123456789ABCDEF0)
        m.set('STATUS32', 0xA5A55A5A)
        expected_flags = [(flags >> bit) & 1 for bit in range(4)]
        for flag, value in zip('ZNCV', expected_flags):
            m.set(flag, value)
        before = {f'r{reg}': m.reg(f'r{reg}') for reg in REGISTERS}
        address = 0x1002 if delayed else 0x1000
        self.assertEqual(m.disasm(address), f'{name} r{b},r{b},r{c}')
        self.assertIsNot(m.step(), False)
        self.assertEqual(m.pc(), 0x2000 if delayed else 0x1002)
        self.assertEqual(m.reg(f'r{b}'), product(name, bv, cv))
        for reg, value in before.items():
            if reg != f'r{b}':
                self.assertEqual(m.reg(reg), value)
        self.assertEqual([m.reg(flag) for flag in 'ZNCV'], expected_flags)
        self.assertEqual(m.reg('STATUS32'), 0xA5A55A5A)
        self.assertEqual(m.reg('acc'), 0x123456789ABCDEF0)
        self.assertEqual(m.reg('blink'), 0x2000)

    def test_before_regression_examples(self):
        for name in OPCODES:
            with self.subTest(name=name):
                self.verify(name, 3, 5)

    def test_signed_unsigned_boundaries_and_upper_halfwords(self):
        values = [(0, 0), (0, MASK), (1, MASK), (MASK, MASK),
                  (0x7FFFFFFF, 2), (0x80000000, 2),
                  (0x80000000, 0x80000000), (0x00007FFF, 0x00007FFF),
                  (0x00008000, 0x00008000), (0x00008000, 0x0000FFFF),
                  (0x0000FFFF, 0x0000FFFF), (0xFFFF0001, 0xABCD0002),
                  (0x12348000, 0x56787FFF), (0xFFFF0000, 0xFFFF0001)]
        for name in OPCODES:
            for bv, cv in values:
                for flags in range(16):
                    with self.subTest(name=name, b=hex(bv), c=hex(cv), flags=flags):
                        self.verify(name, bv, cv, flags=flags)

    def test_every_compact_register_and_alias(self):
        for name in OPCODES:
            for b in REGISTERS:
                for c in REGISTERS:
                    with self.subTest(name=name, b=b, c=c):
                        self.verify(name, 0x98768001, 0xABCDFFFF, b, c, flags=15)

    def test_return_delay_slot(self):
        for name in OPCODES:
            for b, c in [(0, 1), (12, 15), (15, 15)]:
                for flags in range(16):
                    with self.subTest(name=name, b=b, c=c, flags=flags):
                        self.verify(name, 0x56788000, 0xABCDFFFF, b, c,
                                    flags=flags, delayed=True)


if __name__ == '__main__':
    unittest.main()
