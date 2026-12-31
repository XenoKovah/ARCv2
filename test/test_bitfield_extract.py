#!/usr/bin/env python3
"""XBFU arithmetic, control, operand-form and delay-slot regressions.

Encoding: GNU binutils opcodes/arc-tbl.h XBFU templates. Semantics: Synopsys
ARCv2 ISA PRM 6359-001 pp. 827-828. C[4:0] is the first bit; C[9:5]+1
is the width. Bits above C[9] are ignored. Only Z may change with .F.
"""
import unittest
from arc_test_support import Machine, h16, w32

MASK = 0xFFFFFFFF


def instruction(a=0, b=1, c=2, form=0, flags=False, cc=1,
                immediate=False, literal=None):
    word = 0x202D0000 | (b & 7) << 24 | (b >> 3) << 12
    word |= form << 22 | int(flags) << 15
    if form == 2:
        value = c & 0xFFF
        word |= (value & 63) << 6 | value >> 6
    elif form == 3:
        word |= c << 6 | cc | (0x20 if immediate else 0)
    else:
        word |= c << 6 | a
    return w32(word) + (w32(literal & MASK) if literal is not None else b'')


def extract(value, control):
    first = control & 31
    width = (control >> 5 & 31) + 1
    return (value & MASK) >> first & ((1 << width) - 1)


class BitfieldExtractTests(unittest.TestCase):
    def verify(self, code, source, control, dest='r0', initial=None,
               flags=False, old_flags=(1, 1, 1, 1), taken=True, delayed=False):
        m = Machine((h16(0x7FE0) if delayed else b'') + code)
        for reg in range(16):
            m.set(f'r{reg}', 0x12340000 + reg)
        for reg, value in (initial if initial is not None else
                           {'r1': source, 'r2': control}).items():
            m.set(reg, value)
        m.set('blink', 0x2000)
        m.set('acc', 0x123456789ABCDEF0)
        m.set('STATUS32', 0xA5A55A5A)
        for flag, value in zip('ZNCV', old_flags):
            m.set(flag, value)
        before = {f'r{reg}': m.reg(f'r{reg}') for reg in range(16)}
        address = 0x1002 if delayed else 0x1000
        self.assertTrue(m.disasm(address).startswith('xbfu'), m.disasm(address))
        self.assertIsNot(m.step(), False)
        self.assertEqual(m.pc(), 0x2000 if delayed else 0x1000 + len(code))
        result = extract(source, control)
        for reg, value in before.items():
            expected = result if taken and reg == dest else value
            self.assertEqual(m.reg(reg), expected, reg)
        want_flags = list(old_flags)
        if taken and flags:
            want_flags[0] = int(result == 0)
        self.assertEqual([m.reg(flag) for flag in 'ZNCV'], want_flags)
        self.assertEqual(m.reg('STATUS32'), 0xA5A55A5A)
        self.assertEqual(m.reg('acc'), 0x123456789ABCDEF0)
        self.assertEqual(m.reg('blink'), 0x2000)

    def test_before_regression_examples(self):
        # Separate arithmetic and destination regressions; opcode bits[5:0]=62
        # are part of the s12 literal and do not select a null destination.
        for code, control, dest in [(instruction(), 6, 'r0'),
                                    (instruction(form=2, c=0xBA), 0xBA, 'r1'),
                                    (instruction(form=2, c=0xF80), 0xF80, 'r1'),
                                    (instruction(form=2, c=0xFBE), 0xFBE, 'r1'),
                                    (instruction(form=3, cc=1), 0x60, 'r1')]:
            with self.subTest(code=code.hex()):
                self.verify(code, 0x87654321, control, dest=dest)

    def test_all_control_fields(self):
        for source in (0, MASK, 0x80000001, 0x87654321):
            for first in range(32):
                for width in range(1, 33):
                    control = first | (width - 1) << 5
                    with self.subTest(source=hex(source), first=first, width=width):
                        self.verify(instruction(), source, control)

    def test_flags_and_ignored_control_bits(self):
        for old in range(16):
            old_flags = tuple(old >> bit & 1 for bit in range(4))
            for flags in (False, True):
                for source in (0, MASK, 0x80000000):
                    for control in (0, 31, 32, 0x3E0, 0x3FF, 0xFFFFFCE6):
                        with self.subTest(old=old, flags=flags, source=source, control=control):
                            self.verify(instruction(flags=flags), source, control,
                                        flags=flags, old_flags=old_flags)

    def test_u6_and_s12_forms(self):
        for flags in (False, True):
            for control in range(64):
                self.verify(instruction(c=control, form=1, flags=flags),
                            0x87654321, control, flags=flags,
                            initial={'r1': 0x87654321})
            for control in (0, 1, 31, 32, 63, 0xBA, 0x3E0, 0x3FF,
                            0x7FF, -2048, -66, -65, -64, -63, -2, -1):
                self.verify(instruction(b=7, c=control, form=2, flags=flags),
                            0x87654321, control, flags=flags, dest='r7',
                            initial={'r7': 0x87654321})

    def test_conditional_register_and_immediate_forms(self):
        for flags in (False, True):
            for taken in (False, True):
                for immediate in (False, True):
                    control = 0x26 if immediate else 0xBA
                    code = instruction(b=7, c=control if immediate else 2, form=3,
                                       flags=flags, cc=1, immediate=immediate)
                    self.verify(code, 0x87654321, control, dest='r7', flags=flags,
                                taken=taken, old_flags=(int(taken), 1, 1, 1),
                                initial={'r7': 0x87654321, 'r2': control})

    def test_limm_and_null_destination_forms(self):
        for flags in (False, True):
            for a in (0, 62):
                dest = 'r0' if a == 0 else None
                for source, control in [(0x87654321, 0xBA), (0, 0x3E0),
                                        (MASK, 0x3FF), (0x80000001, 0xFFFFFC00)]:
                    self.verify(instruction(a=a, c=62, flags=flags, literal=control),
                                source, control, dest, flags=flags,
                                initial={'r1': source})
                    self.verify(instruction(a=a, b=62, flags=flags, literal=source),
                                source, control, dest, flags=flags,
                                initial={'r2': control})
                    self.verify(instruction(a=a, b=62, c=62, flags=flags, literal=source),
                                source, source, dest, flags=flags, initial={})
                self.verify(instruction(a=a, b=62, c=63, form=1, flags=flags,
                                        literal=0x87654321),
                            0x87654321, 63, dest, flags=flags, initial={})
            for taken in (False, True):
                self.verify(instruction(b=7, c=62, form=3, flags=flags, literal=0xBA),
                            0x87654321, 0xBA, 'r7', flags=flags, taken=taken,
                            old_flags=(int(taken), 1, 1, 1), initial={'r7': 0x87654321})
                self.verify(instruction(b=62, c=2, form=3, flags=flags, literal=0),
                            0, 0xBA, None, flags=flags, taken=taken,
                            old_flags=(int(taken), 1, 1, 1), initial={'r2': 0xBA})
                self.verify(instruction(b=62, c=63, form=3, flags=flags,
                                        immediate=True, literal=0x87654321),
                            0x87654321, 63, None, flags=flags, taken=taken,
                            old_flags=(int(taken), 1, 1, 1), initial={})
                self.verify(instruction(b=62, c=62, form=3, flags=flags,
                                        literal=0x87654321),
                            0x87654321, 0x87654321, None, flags=flags, taken=taken,
                            old_flags=(int(taken), 1, 1, 1), initial={})
            self.verify(instruction(b=62, c=-1, form=2, flags=flags, literal=MASK),
                        MASK, -1, None, flags=flags, initial={})

    def test_operand_aliases(self):
        for a, b, c in ((1, 1, 2), (2, 1, 2), (0, 1, 1), (1, 1, 1)):
            source = 0x87654321
            control = source if b == c else 0xBA
            self.verify(instruction(a=a, b=b, c=c, flags=True), source, control,
                        f'r{a}', flags=True, initial={f'r{b}': source, f'r{c}': control})

    def test_return_delay_slots(self):
        for flags in (False, True):
            for taken in (False, True):
                self.verify(instruction(b=7, c=2, form=3, flags=flags),
                            0x87654321, 0xBA, 'r7', flags=flags, taken=taken,
                            old_flags=(int(taken), 1, 1, 1), delayed=True,
                            initial={'r7': 0x87654321, 'r2': 0xBA})
                self.verify(instruction(c=62, flags=flags, literal=0xBA),
                            0x87654321, 0xBA, flags=flags, delayed=True,
                            initial={'r1': 0x87654321})
                self.verify(instruction(a=62, flags=flags), 0x87654321, 0xBA,
                            None, flags=flags, delayed=True)


if __name__ == '__main__':
    unittest.main()
