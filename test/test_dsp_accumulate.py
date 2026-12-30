#!/usr/bin/env python3
"""Wide multiply, integer MAC, accumulator aliases and compact DSP regressions.

Independently encoded from GNU binutils arc-tbl.h. Arithmetic follows Synopsys
ARCv2 PRM 6359-001 pp. 125, 1358, 1525-1526, 1543-1544, 1567-1568,
1552, 1581-1582, 1587-1588 and 1834. Pass a language directory optionally.
"""
import unittest
from arc_test_support import Machine, w32, h16, ram

MASK = 0xFFFFFFFF
MASK64 = (1 << 64) - 1


def signed(value, bits):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def op(opcode, a=0, b=2, c=3, form=0, flags=False, cc=1,
       immediate=False, literal=None, major=5):
    word = major << 27 | (b & 7) << 24 | (b >> 3) << 12 | opcode << 16
    word |= form << 22 | int(flags) << 15
    if form == 2:
        value = c & 0xFFF
        word |= (value & 63) << 6 | value >> 6
    elif form == 3:
        word |= c << 6 | cc | (0x20 if immediate else 0)
    else:
        word |= c << 6 | a
    return w32(word) + (w32(literal & MASK) if literal is not None else b'')


class DspAccumulateTests(unittest.TestCase):
    def setup_machine(self, code, prior=0, guard=0, enabled=False, old_v=0):
        m = Machine(code)
        m.set('acc', prior)
        for name, value in zip('ZNCV', (1, 1, 1, old_v)):
            m.set(name, value)
        m.set_aux(0x583, 0xA5F00000 | guard)
        m.set_aux(0x581, 0x12345678)
        m.set_aux(0x59F, 0x10000 | (4 if enabled else 0))
        return m

    def test_wide_products_and_writeback_pairs(self):
        values = [(0, 0), (0xFFFFFFFF, 0xFFFFFFFF), (0x80000000, 2),
                  (0x80000000, 0x80000000), (0x7FFFFFFF, 0xFFFFFFFF)]
        for unsigned in (False, True):
            for flags in (False, True):
                for guard in (False, True):
                    for dest in (0, 2, 58, 62):
                        for b, c in values:
                            with self.subTest(unsigned=unsigned, flags=flags, guard=guard,
                                              dest=dest, b=b, c=c):
                                code = op(0x19 if unsigned else 0x18, a=dest, flags=flags)
                                m = self.setup_machine(code, enabled=guard, guard=0x55, old_v=1)
                                m.set('r2', b)
                                m.set('r3', c)
                                product = (b * c if unsigned else signed(b, 32) * signed(c, 32))
                                self.assertIsNot(m.step(), False)
                                self.assertEqual(m.pc(), 0x1004)
                                self.assertEqual(m.reg('acc'), product & MASK64)
                                if dest not in (58, 62):
                                    self.assertEqual(m.reg(f'r{dest}'), product & MASK)
                                    self.assertEqual(m.reg(f'r{dest + 1}'), product >> 32 & MASK)
                                self.assertEqual(m.read_aux(0x580), product & MASK)
                                self.assertEqual(m.read_aux(0x582), product >> 32 & MASK)
                                self.assertEqual(m.read_aux(0x583), 0xA5F00000 |
                                                 ((0xFF if product < 0 else 0) if guard else 0x55))
                                self.assertEqual([m.reg(x) for x in 'ZNCV'],
                                                 [1, (1 if unsigned else int(product < 0)) if flags else 1,
                                                  1, 0 if flags else 1])

    def test_mac_overflow_and_guard_width(self):
        cases = [(0, 0, 0, 0), (MASK64, 0xFF, 1, 1),
                 ((1 << 63) - 1, 0x7F, 1, 1), (1 << 63, 0x80, MASK, 1),
                 (MASK64 - 7, 0xFE, 0xFFFFFFFF, 0xFFFFFFFF),
                 (1 << 63, 0x80, 1, 0x8000), (0, 0, MASK, 0xFFFF)]
        for name, opcode, unsigned, half in [('mac', 0x0E, False, False),
                                             ('macu', 0x0F, True, False),
                                             ('macwhul', 0x1F, True, True),
                                             ('macwhl', 0x1D, False, True),
                                             ('macd', 0x1A, False, False), ('macdu', 0x1B, True, False)]:
            for enabled in (False, True):
                for flags in (False, True):
                    for old_v in (0, 1):
                        for prior, guard, b, c in cases:
                            with self.subTest(name=name, enabled=enabled, flags=flags,
                                              prior=prior, guard=guard, old_v=old_v):
                                code = op(opcode, flags=flags, major=6 if half else 5)
                                m = self.setup_machine(code, prior, guard, enabled, old_v)
                                m.set('r2', b)
                                m.set('r3', c)
                                width = 72 if enabled else 64
                                initial = prior | ((guard << 64) if enabled else 0)
                                initial = initial if unsigned else signed(initial, width)
                                product = ((b & MASK) * (c & (0xFFFF if half else MASK)) if unsigned else
                                           signed(b, 32) * signed(c, 16 if half else 32))
                                result = initial + product
                                overflow = (result >> width != 0) if unsigned else not -(1 << (width - 1)) <= result < (1 << (width - 1))
                                self.assertIsNot(m.step(), False)
                                self.assertEqual(m.pc(), 0x1004)
                                self.assertEqual(m.reg('r0'), result & MASK)
                                self.assertEqual(m.reg('acc'), result & MASK64)
                                if name in ('macd', 'macdu'):
                                    self.assertEqual(m.reg('r1'), result >> 32 & MASK)
                                self.assertEqual(m.read_aux(0x583), 0xA5F00000 |
                                                 ((result >> 64 & 0xFF) if enabled else guard))
                                self.assertEqual(m.read_aux(0x581), 0x12345678)
                                self.assertEqual(m.read_aux(0x59F), 0x10000 | (4 if enabled else 0))
                                expected_n = (result >> (width - 1) & 1) if flags and not unsigned else 1
                                self.assertEqual([m.reg(x) for x in 'ZNCV'],
                                                 [1, expected_n, 1, old_v | int(flags and overflow)])

    def test_immediates_limm_aliases_and_predicates(self):
        for opcode, wide, major in [(0x18, True, 5), (0x19, True, 5),
                                    (0x0E, False, 5), (0x0F, False, 5),
                                    (0x1D, False, 6), (0x1F, False, 6),
                                    (0x1A, True, 5), (0x1B, True, 5)]:
            for form, c, immediate, literal in [(1, 63, False, None),
                                                 (2, -1, False, None),
                                                 (0, 62, False, 0x87654321),
                                                 (3, 3, False, None),
                                                 (3, 7, True, None)]:
                for taken in (False, True):
                    if form != 3 and not taken:
                        continue
                    for dest in (2, 62) if form < 2 else (2,):
                        with self.subTest(opcode=opcode, form=form, taken=taken, dest=dest):
                            code = op(opcode, a=dest, b=2, c=c, form=form, flags=True,
                                      cc=1 if taken else 2, immediate=immediate,
                                      literal=literal, major=major)
                            m = self.setup_machine(code, prior=9)
                            m.set('r2', 5)
                            m.set('r3', 11)
                            cv = c if form in (1, 2) or immediate else literal if c == 62 else 11
                            unsigned = opcode in (0x19, 0x0F, 0x1B, 0x1F)
                            cv = cv & (0xFFFF if major == 6 else MASK) if unsigned else signed(cv, 16 if major == 6 else 32)
                            result = 5 * cv + (0 if opcode in (0x18, 0x19) else 9)
                            self.assertIsNot(m.step(), False)
                            self.assertEqual(m.pc(), 0x1000 + len(code))
                            self.assertEqual(m.reg('acc'), (result & MASK64) if taken else 9)
                            if taken and (dest != 62 or form >= 2):
                                self.assertEqual(m.reg('r2'), result & MASK)
                            if not taken:
                                self.assertEqual([m.reg(x) for x in 'ZNCV'], [1, 1, 1, 0])

    def test_accumulator_update_wins_over_scalar_destination(self):
        for dest in (58, 59):
            m = self.setup_machine(op(0x0F, a=dest), prior=0x1234567800000000)
            m.set('r2', 2)
            m.set('r3', 3)
            self.assertIsNot(m.step(), False)
            self.assertEqual(m.reg('acc'), 0x1234567800000006)

    def test_signed_word_halfword_mac_in_return_delay_slot(self):
        # Distinct high register fields and the signed low halfword matter.
        for word, dest, breg, creg in [(0x301D3495, 21, 24, 18),
                                      (0x341D1083, 3, 12, 2)]:
            with self.subTest(word=hex(word)):
                m = self.setup_machine(h16(0x7FE0) + w32(word), prior=17)
                m.set('blink', 0x2000)
                m.set(f'r{breg}', 0xFFFFFFFE)
                m.set(f'r{creg}', 0x12348000)
                self.assertIn('macwhl', m.disasm(0x1002))
                self.assertIsNot(m.step(), False)
                self.assertEqual(m.pc(), 0x2000)
                self.assertEqual(m.reg('acc'), 17 + 65536)
                self.assertEqual(m.reg(f'r{dest}'), 17 + 65536)

    def test_accumulator_auxiliary_mirrors(self):
        for index, core in ((0x580, 'accl'), (0x582, 'acch')):
            core_number = 58 if core == 'accl' else 59
            mov = op(0x0A, b=core_number, c=3, major=4)
            lr = op(0x2A, b=0, c=62, literal=index, major=4)
            m = self.setup_machine(mov + lr)
            m.set('r3', 0x89ABCDEF)
            self.assertIsNot(m.step(2), False)
            self.assertEqual(m.reg('r0'), 0x89ABCDEF)
            sr = op(0x2B, b=3, c=62, literal=index, major=4)
            m = self.setup_machine(sr)
            m.set('r3', 0xFEDCBA98)
            self.assertIsNot(m.step(), False)
            self.assertEqual(m.reg(core), 0xFEDCBA98)
            self.assertEqual(m.read_aux(index), 0xFEDCBA98)

    def test_compact_halfword_extension_and_replication(self):
        for value in (0, 0x7FFF, 0x8000, 0xFFFF, 0x12348000):
            m = self.setup_machine(h16(0x780E | 1 << 5))
            m.set('r1', value)
            self.assertIsNot(m.step(), False)
            self.assertEqual(m.reg('r0'), signed(value, 16) & MASK)
            self.assertEqual([m.reg(x) for x in 'ZNCV'], [1, 1, 1, 0])
            for immediate in (False, True):
                c = 37 if immediate else 1
                code = op(0x2F, a=0x22, b=0, c=c, form=int(immediate))
                m = self.setup_machine(code)
                m.set('r1', value)
                self.assertIsNot(m.step(), False)
                low = c if immediate else value & 0xFFFF
                self.assertEqual(m.reg('r0'), low << 16 | low)
                self.assertEqual([m.reg(x) for x in 'ZNCV'], [1, 1, 1, 0])

    def test_illegal_wide_destinations(self):
        for opcode in (0x18, 0x19, 0x1A, 0x1B):
            for form in range(4):
                for dest in (1, 3, 59, 60):
                    with self.subTest(opcode=opcode, form=form, dest=dest):
                        m = Machine(op(opcode, a=dest, b=dest if form >= 2 else 2, form=form))
                        with self.assertRaises(Exception):
                            m.decoder.decodeInstruction(ram.getAddress(0x1000), m.t.getContext())


if __name__ == '__main__':
    unittest.main()
