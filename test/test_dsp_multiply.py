#!/usr/bin/env python3
"""MPYWHL/MPYWHUL decoding and execution tests; pass a language directory optionally.

Encodings: GNU binutils opcodes/arc-tbl.h. Semantics: Synopsys ARCv2 PRM
6359-001 pp. 1622-1626 and DSP_CTRL.GE at p. 1370. MPYWHUL N follows its
STATUS32 table (cleared); the manual's pseudo-code inconsistently tests a<0.
"""
import unittest
from arc_test_support import Machine, w32, lang, ram

MASK = 0xFFFFFFFF


def instruction(unsigned=False, form=0, a=0, b=1, c=2, flags=False, cc=1,
                immediate=False, limm=None):
    opcode = 0x1E if unsigned else 0x1C
    word = 0x30000000 | opcode << 16 | (b & 7) << 24 | (b >> 3) << 12
    word |= form << 22 | int(flags) << 15
    if form == 2:
        imm = c & 0xFFF
        word |= (imm & 63) << 6 | imm >> 6
    elif form == 3:
        word |= c << 6 | cc | (0x20 if immediate else 0)
    else:
        word |= c << 6 | a
    return w32(word) + (w32(limm & MASK) if limm is not None else b'')


def signed(value, bits):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


class DspMultiplyTests(unittest.TestCase):
    def verify(self, code, bval, cval, unsigned=False, flags=False, guard=False,
               destination='r0', initial=None, taken=True, old_v=0):
        m = Machine(code)
        for name, value in (initial or {'r1': bval, 'r2': cval}).items():
            m.set(name, value)
        for name, value in zip('ZNCV', (1, 1, 1, old_v)):
            m.set(name, value)
        m.set_aux(0x580, 0x11111111)
        m.set_aux(0x581, 0x22222222)
        m.set_aux(0x582, 0x33333333)
        m.set_aux(0x583, 0xA5A5A55A)
        m.set_aux(0x59F, 0x10000 | (4 if guard else 0))
        before = m.reg(destination) if destination else None
        mnemonic = 'mpywhul' if unsigned else 'mpywhl'
        self.assertTrue(m.disasm(0x1000).startswith(mnemonic), m.disasm(0x1000))
        self.assertIsNot(m.step(), False)
        self.assertEqual(m.pc(), 0x1000 + len(code))
        if not taken:
            if destination:
                self.assertEqual(m.reg(destination), before)
            self.assertEqual([m.read_aux(x) for x in (0x580, 0x582, 0x583)],
                             [0x11111111, 0x33333333, 0xA5A5A55A])
            self.assertEqual([m.reg(x) for x in 'ZNCV'], [1, 1, 1, old_v])
            return
        product = ((bval & MASK) * (cval & 0xFFFF) if unsigned else
                   signed(bval, 32) * signed(cval, 16))
        low = product & MASK
        if destination:
            self.assertEqual(m.reg(destination), low)
        self.assertEqual(m.reg('acc'), product & ((1 << 64) - 1))
        self.assertEqual(m.read_aux(0x580), low)
        self.assertEqual(m.read_aux(0x582), product >> 32 & MASK)
        self.assertEqual(m.read_aux(0x581), 0x22222222)
        self.assertEqual(m.read_aux(0x583),
                         (0xA5A5A500 | (0xFF if product < 0 else 0)) if guard else 0xA5A5A55A)
        self.assertEqual(m.read_aux(0x59F), 0x10000 | (4 if guard else 0))
        if flags:
            overflow = product > MASK if unsigned else not -(1 << 31) <= product < (1 << 31)
            self.assertEqual([m.reg(x) for x in 'ZNCV'],
                             [int(low == 0), 0 if unsigned else int(product < 0),
                              1, old_v | int(overflow)])
        else:
            self.assertEqual([m.reg(x) for x in 'ZNCV'], [1, 1, 1, old_v])

    def test_products_flags_and_guards(self):
        values = [(0, 0), (1, 0xFFFF), (0xFFFFFFFF, 0xFFFF), (0x80000000, 0x8000),
                  (0x7FFFFFFF, 2), (0x80000000, 2), (0xFFFF0000, 0x12348000),
                  (0xFFFFFFFF, 0x12340002)]
        for unsigned in (False, True):
            for flags in (False, True):
                for guard in (False, True):
                    for old_v in (0, 1):
                        for bval, cval in values:
                            with self.subTest(unsigned=unsigned, flags=flags, guard=guard,
                                              old_v=old_v, b=bval, c=cval):
                                self.verify(instruction(unsigned, flags=flags), bval, cval,
                                            unsigned, flags, guard, old_v=old_v)

    def test_immediate_and_limm_forms(self):
        for unsigned in (False, True):
            for flags in (False, True):
                for form, value in [(1, 63), (2, -1), (2, -2048), (2, 2047)]:
                    with self.subTest(unsigned=unsigned, flags=flags, form=form, value=value):
                        self.verify(instruction(unsigned, form=form, b=1, c=value, flags=flags),
                                    0x87654321, value, unsigned, flags, True,
                                    destination='r1' if form == 2 else 'r0',
                                    initial={'r1': 0x87654321})
                for side in ('b', 'c', 'both'):
                    bv = 0x87654321 if side == 'c' else 0xFFFF8001
                    cv = 0x12348000 if side == 'b' else 0xFFFF8001
                    self.verify(instruction(unsigned, b=62 if side != 'c' else 1,
                                            c=62 if side != 'b' else 2,
                                            flags=flags, limm=0xFFFF8001),
                                bv, cv, unsigned, flags, True,
                                initial={'r1': bv, 'r2': cv})

    def test_aliases_and_null_destination(self):
        for unsigned in (False, True):
            for dest in (1, 2, 58, 59, 62):
                with self.subTest(unsigned=unsigned, dest=dest):
                    self.verify(instruction(unsigned, a=dest, flags=True),
                                0x80000000, 3, unsigned, True, True,
                                destination=None if dest >= 58 else f'r{dest}')

    def test_predicates(self):
        for unsigned in (False, True):
            for immediate in (False, True):
                for taken in (False, True):
                    # Z is initially set: EQ executes; NE skips every side effect.
                    with self.subTest(unsigned=unsigned, immediate=immediate, taken=taken):
                        c = 9 if immediate else 2
                        self.verify(instruction(unsigned, form=3, b=1, c=c, flags=True,
                                                cc=1 if taken else 2, immediate=immediate),
                                    0xFFFFFFFD, 9, unsigned, True, True, destination='r1',
                                    initial={'r1': 0xFFFFFFFD, 'r2': 9}, taken=taken)

    def test_illegal_loop_count_destination(self):
        for unsigned in (False, True):
            for form in (0, 1, 2, 3):
                with self.subTest(unsigned=unsigned, form=form):
                    m = Machine(instruction(unsigned, form=form, a=60,
                                            b=60 if form >= 2 else 1, c=2))
                    with self.assertRaises(Exception):
                        m.decoder.decodeInstruction(ram.getAddress(0x1000), m.t.getContext())


if __name__ == '__main__':
    unittest.main()
