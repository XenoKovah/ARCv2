# Ghidra 12.0.4 ARCv2 discarded-destination repair

This branch carries a patch for the locally modified ARCv2 processor shipped in the Ghidra 12.0.4 DEV installation. Its `.slaspec` differs from the upstream processor, so the patch is kept separately from the upstream source change.

Expected SHA-256 of the unpatched `Ghidra/Processors/ARCv2/data/languages/ARCv2.slaspec`:

`3210e9e5f2e264bdc6333c63e9c91313192aa51c76d294c507e7546b881c3481`

From the Ghidra installation, back up `ARCv2.slaspec` and `ARCv2.sla`, then apply the patch in the `data/languages` directory with `patch -p1 < /path/to/patches/ghidra-12.0.4-arcv2-zero-destination.patch`. Recompile the patched source with `support/sleigh data/languages/ARCv2.slaspec data/languages/ARCv2.sla` (using JDK 21). Verify the source SHA-256 becomes:

`ca190cdc7a0a2fdffee53f5508d5d0561a3a102bdc78a22c4a553dd64ff7be52`

The patch redirects four destination-code-62 constructors from the constant zero to a synthetic writable sink. The Ghidra 12.0.4 DEV installation passed five isolated decompiler reproductions after recompilation; the broader local project passed ten of ten previously failing functions.
