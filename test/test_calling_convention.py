#!/usr/bin/env python3
"""Synthetic base-case ARCv2 ABI storage regressions; no firmware fixtures.

References: ARCv2 System V ABI, Registers / Argument Passing / Return Values;
GCC config/arc/arc.h ARC_FUNCTION_ARG_BOUNDARY and config/arc/arc.cc
arc_arg_partial_bytes. Pass this checkout's language directory optionally.
"""
import unittest
import jpype
from arc_test_support import lang
from java.lang import Object
from ghidra.program.database import ProgramDB
from ghidra.program.model.data import (BooleanDataType, CategoryPath, DataType,
    DoubleDataType, FloatDataType, FunctionDefinitionDataType,
    LongLongDataType, ParameterDefinition, ParameterDefinitionImpl,
    PointerDataType, StructureDataType, TypedefDataType, UnsignedCharDataType,
    UnsignedIntegerDataType, UnsignedLongLongDataType, UnsignedShortDataType,
    VoidDataType)


class CallingConventionTests(unittest.TestCase):
    def setUp(self):
        self.consumer = Object()
        self.program = ProgramDB('arc_abi_synthetic', lang,
                                 lang.getDefaultCompilerSpec(), self.consumer)
        self.addCleanup(self.program.release, self.consumer)
        self.dm = self.program.getDataTypeManager()
        self.model = self.program.getCompilerSpec().getDefaultCallingConvention()
        self.u8 = UnsignedCharDataType.dataType.clone(self.dm)
        self.u16 = UnsignedShortDataType.dataType.clone(self.dm)
        self.u32 = UnsignedIntegerDataType.dataType.clone(self.dm)
        self.u64 = UnsignedLongLongDataType.dataType.clone(self.dm)
        self.i64 = LongLongDataType.dataType.clone(self.dm)
        self.void = VoidDataType.dataType.clone(self.dm)
        self.pointer = PointerDataType(self.u8, 4, self.dm)

    @staticmethod
    def bytes_in_value_order(storage):
        # Ghidra joins list the most-significant piece first. Compare physical
        # little-endian bytes so a join and a contiguous register view agree.
        return [(str(v.getAddress().getAddressSpace().getName()),
                 int(v.getOffset()) + i)
                for v in reversed(list(storage.getVarnodes()))
                for i in range(v.getSize())]

    def expected(self, args):
        # Independent ABI oracle: successive 32-bit words, with narrow values
        # in each word's low bytes. Word 8 is entry SP+0, including split args.
        cursor = 0
        result = []
        for dt in args:
            size = dt.getLength()
            value = []
            for i in range(size):
                word, byte = cursor + i // 4, i % 4
                if word < 8:
                    value.append(('register',
                                  int(lang.getRegister(f'r{word}').getOffset()) + byte))
                else:
                    value.append(('stack', (word - 8) * 4 + byte))
            result.append(value)
            cursor += (size + 3) // 4
        return result

    def verify(self, args, result=None):
        # Resolve types in the fixture data organization, just as real
        # program parameters are; global builtins have a different default.
        args = [dt.clone(self.dm) for dt in args]
        result = (result if result is not None else self.void).clone(self.dm)
        locations = list(self.model.getStorageLocations(
            self.program, jpype.JArray(DataType)([result] + args), False))
        self.assertEqual(len(locations), len(args) + 1)
        actual = [self.bytes_in_value_order(x) for x in locations[1:]]
        self.assertEqual(actual, self.expected(args),
                         [str(x) for x in locations])
        return locations[0]

    def test_narrow_and_pointer_arguments(self):
        self.verify([self.u8, self.u16, self.pointer, self.u32,
                     BooleanDataType.dataType, self.u8, self.u16, self.u32,
                     self.u8, self.u16, self.pointer])

    def test_multiword_at_every_register_position(self):
        for prefix in range(7):
            for wide in (self.u64, self.i64, DoubleDataType.dataType):
                with self.subTest(prefix=prefix, wide=str(wide)):
                    self.verify([self.u32] * prefix + [wide])

    def test_later_narrow_and_pointer_arguments(self):
        for prefix in range(7):
            with self.subTest(prefix=prefix):
                self.verify([self.u8] * prefix +
                            [self.u64, self.u16, self.pointer, self.u8])

    def test_several_multiword_values(self):
        self.verify([self.u64, self.u64, self.u64, self.u64,
                     self.u64, self.u32])
        self.verify([self.u8, self.u64, self.u16, self.u64,
                     self.pointer, self.u64, self.u8])

    def test_register_stack_split_boundary(self):
        # GCC arc_arg_partial_bytes explicitly permits straddling: with only
        # r7 left, the low word is r7 and the high word is entry SP+0.
        self.verify([self.u32] * 7 + [self.u64, self.u8, self.u64])

    def test_fully_spilled_multiword_arguments(self):
        for prefix in (8, 10):
            with self.subTest(prefix=prefix):
                self.verify([self.u32] * prefix +
                            [self.u64, self.u64, self.u8, self.pointer])

    def test_fully_spilled_word_alignment(self):
        # Base-case ARCv2 alignment stays four bytes after register exhaustion.
        self.verify([self.u32] * 9 + [self.u64])

    def test_fully_spilled_alignment_after_narrow(self):
        self.verify([self.u32] * 8 + [self.u64, self.u8, self.u64])

    def test_scalar_memory_alignment(self):
        self.assertEqual(self.u64.clone(self.dm).getAlignment(), 4)
        self.assertEqual(DoubleDataType.dataType.clone(self.dm).getAlignment(), 4)
        pair = StructureDataType("synthetic_memory_pair", 0, self.dm)
        pair.setPackingEnabled(True)
        pair.add(self.u8, "tag", None)
        pair.add(self.u64, "value", None)
        self.assertEqual(pair.getComponent(1).getOffset(), 4)
        self.assertEqual(pair.getLength(), 12)

    def test_typedefs_preserve_layout(self):
        alias = TypedefDataType(CategoryPath.ROOT, 'synthetic_word_pair', self.u64, self.dm)
        alias2 = TypedefDataType(CategoryPath.ROOT, 'synthetic_nested_pair', alias, self.dm)
        self.verify([self.u8, alias, self.pointer, alias2, self.u16])

    def test_return_storage(self):
        for dt in (self.void, self.u8, self.u16, self.u32, self.pointer,
                   self.u64, self.i64, FloatDataType.dataType,
                   DoubleDataType.dataType):
            with self.subTest(result=str(dt)):
                storage = self.verify([], dt)
                expected = [('register', i) for i in range(dt.getLength())]
                self.assertEqual(self.bytes_in_value_order(storage), expected)

    def test_callback_function_definitions(self):
        shapes = [(self.u8, [self.u64]), (self.void, [self.u64]),
                  (self.void, [self.u64, BooleanDataType.dataType,
                               self.u8, self.u64])]
        for i, (result, args) in enumerate(shapes):
            with self.subTest(shape=i):
                signature = FunctionDefinitionDataType(f'synthetic_callback_{i}',
                                                       self.dm)
                signature.setReturnType(result)
                signature.setArguments(jpype.JArray(ParameterDefinition)([
                    ParameterDefinitionImpl(f'a{j}', dt, None)
                    for j, dt in enumerate(args)]))
                pointer = PointerDataType(signature, 4, self.dm)
                self.assertEqual(pointer.getDataType(), signature)
                self.verify([x.getDataType() for x in
                             signature.getArguments()], signature.getReturnType())


if __name__ == '__main__':
    unittest.main()
