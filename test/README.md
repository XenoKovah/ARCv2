# ARCv2 processor regression tests

These tests require Ghidra 12 and pyghidra. Set `GHIDRA_INSTALL_DIR` and use a
Python environment with the matching pyghidra package. Build the processor with
Ghidra's `support/sleigh ARCv2.slaspec`, then run from the repository root:

```sh
python test/test_semantics.py "$PWD"
python test/test_dsp_multiply.py "$PWD"
python test/test_hardware_loops.py "$PWD"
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
