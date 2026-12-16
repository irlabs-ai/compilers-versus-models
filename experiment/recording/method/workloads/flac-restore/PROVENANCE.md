# Xiph libFLAC fixed-predictor restoration

`target.c` extracts `FLAC__fixed_restore_signal` from `src/libFLAC/fixed.c` in libFLAC 1.4.3, retaining its license and verbatim function. A preamble provides the integer typedef and the release-build no-op assertion. Source archive `https://downloads.xiph.org/releases/flac/flac-1.4.3.tar.xz` has SHA-256 `6c58e69cd22348f441b861092b825e591d0b822e106de6eb0ee4d05d27205b70`. Upstream `fixed.c` has SHA-256 `55e296598fba0f4fa1da01f6c48c43dca8c75f44488a96badbadb367b60a8e1f`.

The oracle generates 6–24 bit signed PCM, including noise, steps, triangular/ramp segments, constants and random walks. Forward finite differencing produces encoded residuals independently of the decoder; original PCM supplies expected samples. Input ranges keep every intermediate in the upstream narrow decoder within signed 32 bits. Raw checks compare every output sample, retain input residuals and check unchanged warm-ups. Timings include a fixed driver that consumes all samples using a weighted sum; all variants pay that cost.

A GCC-only calibration before any model answer was read set the three timing repeat counts. The calibration changed only the repetition counts; the seeded predictors, signed sample distributions and correctness inputs were already frozen.
