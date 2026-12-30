#!/usr/bin/env python3
"""BBIT source values, long-immediate length and pre-delay-slot predicates."""
import unittest
from arc_test_support import Machine, h16, w32


def branch(set_bit, b=1, c=2, immediate=False, delay=False, prediction=False,
           delta=64, literal=None):
    word = (0x08010000 | int(set_bit) | 6 | (b & 7) << 24 | (b >> 3) << 12 |
            (delta & 0xFE) << 16 | (delta & 0x100) << 7 | c << 6 |
            int(immediate) << 4 | int(delay) << 5 | int(prediction) << 3)
    return w32(word) + (w32(literal) if literal is not None else b'')


class BitBranchTests(unittest.TestCase):
    def test_register_immediate_and_literal_sources(self):
        for set_bit in (False, True):
            for b, c, immediate, literal in [(1, 2, False, None), (1, 33, True, None),
                                              (62, 2, False, 2), (62, 1, True, 2),
                                              (1, 62, False, 33)]:
                for taken in (False, True):
                    for base in (0x1000, 0x1002):
                        with self.subTest(set_bit=set_bit, b=b, c=c, taken=taken, base=base):
                            # Source B's fixed literal is 2; change bit C to select
                            # a zero/set bit when that source cannot be changed.
                            selected = 1 if taken == set_bit else 0
                            actual_c = selected if b == 62 and immediate else c
                            code = branch(set_bit, b, actual_c, immediate, literal=literal)
                            m = Machine(code, base)
                            m.set('r1', 2 if taken == set_bit else 0)
                            m.set('r2', selected if b == 62 else 1)
                            for flag in 'ZNCV':
                                m.set(flag, 1)
                            self.assertTrue(m.disasm(base).startswith('bbit'))
                            self.assertIsNot(m.step(), False)
                            self.assertEqual(m.pc(), (base & ~3) + 64 if taken else base + len(code))
                            self.assertEqual([m.reg(x) for x in 'ZNCV'], [1, 1, 1, 1])

    def test_delay_predicate_is_captured_before_slot(self):
        for set_bit in (False, True):
            for initial in (0, 1):
                with self.subTest(set_bit=set_bit, initial=initial):
                    code = branch(set_bit, b=0, c=0, immediate=True, delay=True) + h16(0x6801)
                    m = Machine(code)
                    m.set('r0', initial)
                    self.assertIsNot(m.step(), False)
                    self.assertEqual(m.reg('r0'), initial + 1)
                    self.assertEqual(m.pc(), 0x1040 if bool(initial) == set_bit else 0x1006)


if __name__ == '__main__':
    unittest.main()
