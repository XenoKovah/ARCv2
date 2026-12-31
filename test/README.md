# ARCv2 processor regression tests

These tests require Ghidra 12 and pyghidra. Set `GHIDRA_INSTALL_DIR` and use a
Python environment with the matching pyghidra package. Build the processor with
Ghidra's `support/sleigh ARCv2.slaspec`, then run from the repository root:

```sh
python test/test_semantics.py "$PWD"
python test/test_dsp_multiply.py "$PWD"
python test/test_hardware_loops.py "$PWD"
python test/test_dsp_accumulate.py "$PWD"
python test/test_accumulator_control.py "$PWD"
python test/test_bit_branches.py "$PWD"
python test/test_predication_delay_slots.py "$PWD"
python test/test_compact_multiply.py "$PWD"
python test/test_bitfield_extract.py "$PWD"
python test/test_calling_convention.py "$PWD"
```

The optional language-directory argument loads this checkout directly, so the
installed processor module does not need to be replaced. The scripts return a
nonzero exit code on a failed check.

`test_dsp_multiply.py` checks MPYWHL and MPYWHUL register, u6, s12, long-immediate,
conditional, null-destination and aliasing forms, signed/unsigned edge cases,
STATUS32 flags, the wide accumulator, and DSP_CTRL.GE guard-byte updates. Illegal
LP_COUNT destinations must fail decoding. The reference is the Synopsys ARCv2
ISA Programmer's Reference v6359-001, pp. 1622-1626 and 1370. For MPYWHUL.N the
tests follow the explicit STATUS32 table (N cleared); that entry's pseudocode
inconsistently shows a signed-result test.

`test_hardware_loops.py` uses disposable synthetic programs with Ghidra's
program-backed emulator, disassembler and decompiler. It checks LP u7/s13 and
conditional entry/skip, halfword-aligned setup, high addresses, crossing a 256 MB
boundary, 32-bit PC wraparound, signed displacement limits, counts 0/1/N, and
unchanged arithmetic flags, STATUS32.L loop inhibit and the minimum loop size.
It also checks SR-programmed loops, register-valued auxiliary indices, changed
LP_START/LP_END and restored runtime loop state. The
reference is the same ARCv2 ISA manual, pp. 597-603 (LP_END is the first
instruction after the body; a zero count wraps rather than terminating).

The LP context stores a signed relative displacement, so the endpoint can emit
a direct back edge without truncating the setup address. A runtime fallback
preserves explicitly changed loop state. The decompiler regression requires a
structured loop with no surviving indirect branch or indirect call. Ghidra 12
may still retain an early jumptable warning for the fallback after eliminating
it; this test checks the final control flow instead of diagnostic text.

Plain `PcodeEmulator` does not retain context commits at future addresses, which
is why whole-loop tests use `EmulatorHelper` with a `ProgramDB`. No firmware,
SDK, project-specific addresses or proprietary fixtures are required.

`test_dsp_accumulate.py` checks MPYD/MPYDU register-pair writeback, MAC/MACU,
MACD/MACDU and MACWHL/MACWHUL accumulation, signed/unsigned overflow, sticky flags,
64/72-bit guard behavior, immediate and predicate forms, aliases and illegal
register pairs. Core r58/r59 are the canonical little-endian accumulator;
LR/SR at auxiliary 0x580/0x582 access the same values. Accumulator updates take
precedence over destination writeback. The tests also cover SEXH_S and VREP2HL.
The previous MPYDU-only RR register declarations used an incorrect stride and
are replaced by correctly overlapping register-pair views.
MACWHL also has raw high-register encodings in a return delay slot and signed
halfword boundary cases (PRM p. 1552).

`test_accumulator_control.py` checks SETACC raw writes and all signed, unsigned
and fractional initialization modes; ASLACC wide, single-lane and dual-lane
shifts; both guard settings; preserved flags/status; shift boundaries and illegal
operands. The `dspShiftLimited` context field selects the hardware build option:
0 (default) models DSP_ACCSHIFT=full, with shifts clamped to +/-72; 1 models the
limited +/-8 configuration. SETACC's fixed opcode bit 15 is checked separately
from flag-update encodings. References: PRM pp. 1358, 1370, 1401-1404, 1525-1526,
1534-1535, 1543-1544, 1567-1568, 1581-1588, 1695-1699 and 1834.

`test_bit_branches.py` verifies that BBIT0/BBIT1 read their B operand, including
a long immediate, rather than treating it as a writable destination. It checks
register and immediate bit indices, instruction length, halfword alignment,
preserved flags, and predicates captured before a delay slot changes the source.

`test_predication_delay_slots.py` checks all 16 predicates and flag combinations
inside a return delay slot, representative scalar/DSP operations, unflagged
null destinations, compact NE instructions, long immediates, and delayed calls.
A false predicate exits only that instruction's p-code; it must not jump past
the enclosing transfer. The suite fails against the preceding implementation
and verifies that both call targets and post-slot link addresses are retained.

`test_compact_multiply.py` checks MPY_S, MPYW_S and MPYUW_S low-word results,
signed and unsigned boundaries, ignored upper halfwords, every legal compact
register combination and aliases, all arithmetic flag combinations, unchanged
accumulator state, and return delay slots. References: PRM pp. 639, 656, 658,
1579, 1604 and 1608.

`test_bitfield_extract.py` checks every XBFU starting bit and width, ignored upper
control bits, register/u6/s12/long-immediate forms, conditional execution, null
destinations, operand aliases, arithmetic flags, and return delay slots.
References: PRM pp. 827-828. C[4:0] selects the first bit; C[9:5]+1 selects the
width. The s12 and conditional forms write B, including when their low opcode
bits resemble a different destination or a null destination.

`test_calling_convention.py` checks the base-case eight-register ABI using
synthetic type lists and callback FunctionDefinitions: odd/even 64-bit starts,
mixed narrow values and pointers, later parameters, typedefs, stack spills,
return storage, and three callback shapes. The byte-level oracle is independent
of the compiler-spec resource entries. It follows the
[ARCv2 System V ABI](https://github.com/foss-for-mips-arc-processors/arc-ABI-manual/blob/master/ARCv2_rst/source/low_lvl.rst#argument-passing).
The low word of an argument straddling register exhaustion belongs in r7 and
the high word at entry SP+0; GCC's
[`arc_arg_partial_bytes`](https://github.com/gcc-mirror/gcc/blob/master/gcc/config/arc/arc.cc)
confirms partial-register arguments.

The same ABI's scalar-type table requires four-byte alignment for 64-bit
integers and doubles. The compiler spec uses that alignment, including when an
argument is fully on the stack at SP+4 and when a narrow stack argument precedes
it. The suite checks a synthetic struct containing a byte followed by a 64-bit
integer, which places the integer at offset four and has size twelve. All
boundary checks are required passing tests. The even/odd-pair compatibility
convention and reduced-register builds are separate ABI variants; this change
targets the default base-case convention. These tests cover scalar types up to
eight bytes and pointers; they do not claim complete aggregate or varargs ABI
coverage.
