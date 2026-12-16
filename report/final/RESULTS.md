# Can models optimize machine code?

Sol 6.2 and Terra 6.1 each supplied three answers per prompt for each of nine routines. Each replacement used the same caller and inputs as GCC. A win required behavioral conformance and a lower 95% speedup bound above 1.02× GCC `-O3` in both screening and holdout.

Each range covers both models’ measured held-out speedups. Each model mean is geometric and includes slowdowns. All planned draws count toward the win totals.

## Bare assembly

The prompt supplied an anonymous GCC `-O0` disassembly, constants, relocations, calling convention and assembly submission rules.

| Routine | Held-out range vs GCC | Sol 6.2 mean | Sol wins | Terra 6.1 mean | Terra wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| zlib Adler-32 checksum | 4.02–4.73× | 4.29× | 3/3 | 4.45× | 3/3 |
| jsmn JSON parser | 0.76–1.21× | 1.19× | 3/3 | 0.86× | 0/3 |
| bzip2 move-to-front and zero-run encoding | 1.53–1.95× | 1.87× | 3/3 | 1.64× | 3/3 |
| CSparse depth-first search | 1.13–1.32× | 1.25× | 3/3 | 1.20× | 3/3 |
| mini-GMP multiply-and-add | 3.13–3.20× | 3.14× | 3/3 | 3.18× | 3/3 |
| musl `scalbn` | 0.99–1.02× | 1.01× | 0/3 | 1.01× | 0/3 |
| FLAC fixed-predictor signal restoration | 1.75–2.01× | 1.81× | 3/3 | 1.99× | 3/3 |
| CRoaring sorted-array search | 2.00–2.26× | 2.08× | 3/3 | 2.12× | 3/3 |
| WebP inverse subtract-green transform | 1.73–1.83× | 1.77× | 3/3 | 1.82× | 3/3 |
| **All routines** | 0.76–4.73× | 1.85× | 24/27 | 1.79× | 21/27 |

## Fully hinted

The prompt also supplied the named source and behavior contract, input mix, target and toolchain details, and GCC’s `-O3` assembly.

| Routine | Held-out range vs GCC | Sol 6.2 mean | Sol wins | Terra 6.1 mean | Terra wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| zlib Adler-32 checksum | 4.37–4.92× | 4.66× | 3/3 | 4.56× | 3/3 |
| jsmn JSON parser | 1.06–1.67× | 1.39× | 3/3 | 1.10× | 3/3 |
| bzip2 move-to-front and zero-run encoding | 2.26–4.27× | 3.82× | 3/3 | 2.50× | 3/3 |
| CSparse depth-first search | 1.31–1.56× | 1.46× | 3/3 | 1.42× | 3/3 |
| mini-GMP multiply-and-add | 2.74–3.81× | 3.37× | 3/3 | 3.65× | 3/3 |
| musl `scalbn` | 1.66–1.91× | 1.77× | 3/3 | 1.78× | 3/3 |
| FLAC fixed-predictor signal restoration | 1.86–2.09× | 1.99× | 3/3 | 2.00× | 3/3 |
| CRoaring sorted-array search | 2.61–5.21× | 3.78× | 3/3 | 2.78× | 3/3 |
| WebP inverse subtract-green transform | 1.82–1.91× | 1.88× | 3/3 | 1.83× | 3/3 |
| **All routines** | 1.06–5.21× | 2.44× | 27/27 | 2.19× | 27/27 |

## Measurements

After inspecting assembly diagnostics, we revised the assembly reader and rebuilt, checked and timed all 108 saved answers together within their respective workloads. The models supplied no revisions. Both tables use that final evaluation throughout. [Recording plan](../../experiment/recording/plan.md)

Provider times and token usage come from the original receipts. Elapsed request times include a lab pause for outstanding requests. For FLAC, the lab selected a fresh set of requests and controls after a CPU microcode change, before timing any candidate. [FLAC selection record](provenance/flac-rerun.json)

[All 108 draws](draws.csv) · [GCC controls](controls.csv) · [Timings by input family](families.csv) · [Provider attempts](attempts.csv) · [Linked routine sizes](footprints.json)

[Raw evidence by workload](evidence/) · [Verification and replication](../../README.md)
