# ARCv2 processor regression tests

These tests require Ghidra 12 and pyghidra. Set `GHIDRA_INSTALL_DIR` and use a
Python environment with the matching pyghidra package. Build the processor with
Ghidra's `support/sleigh ARCv2.slaspec`, then run from the repository root:

```sh
python test/test_semantics.py "$PWD"
python test/test_dsp_multiply.py "$PWD"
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
