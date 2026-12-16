# musl binary64 exponent scaling

`target.c` is `src/math/scalbn.c` from musl 1.2.5, with its exported symbol renamed `bench_scalbn` to isolate it from libc. The source tarball at `https://musl.libc.org/releases/musl-1.2.5.tar.gz` has SHA-256 `a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4`. The unmodified upstream source has SHA-256 `a2e766283ed30c2b30c71e01dbdabef58faf92cc9aa84a01c1ce1069b6625696`. The release copyright is in `COPYRIGHT`.

The independent oracle treats a finite binary64 as an integer significand multiplied by a power of two and rounds once, using integer arithmetic. Raw checks observe every result bit and MXCSR exception/control bits, excluding the x86 denormal-operand status. Masked exceptions, round-to-nearest/even, and gradual underflow are in scope. Timing uses a weighted sum of every returned bit pattern across repeated calls, with no per-call access to MXCSR. Different seeds generate ordinary, audit, memory, witness, screen and holdout inputs.

A GCC-only calibration before any model answer was read set the three timing repeat counts. Valgrind 3.19 left the sticky MXCSR flags clear on the original executable. The instrumented streams use exact results and zero initial exception flags; the native ordinary and deeper streams retain full result bits and sticky-flag checks.
