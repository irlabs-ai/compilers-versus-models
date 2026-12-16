# Registered main benchmark

## Nine workloads

The comparison uses the existing nine pinned workloads, each with three timing families and workload-specific ordinary and audit corpora. The entries below are routines in small benchmark programs, not nine full upstream applications. Source pins, contracts, inputs, oracles and licenses are in the [local workload sources](workloads/).

| Workload and eligible routine | Timed input families |
| --- | --- |
| zlib Adler-32, `adler32_z` | Short, mixed and long checksum buffers |
| jsmn, `jsmn_parse` | Flat objects, nested documents and escaped strings |
| bzip2, `generateMTFValues` | Sorted blocks from repetitive text, structured records and random bytes |
| CSparse, `cs_dfs` | Paths, branching trees and irregular graphs |
| mini-GMP, `mpn_addmul_1` | Short, medium and long limb arrays |
| musl, `scalbn` | Ordinary scales, normal-range edges and gradual underflow |
| FLAC, `FLAC__fixed_restore_signal` | Low-order, high-order and mixed prediction orders |
| CRoaring, `binarySearch` | Small arrays, broad random queries and nearby queries |
| WebP, `VP8LAddGreenToBlueAndRed_C` | Short strips, long in-place transforms and separate input/output buffers |

The bzip2 case measures its move-to-front and zero-run encoding stage, not whole-file compression. The jsmn build inlines the private parser helpers into the eligible entry point at every compiler level. Preserve each workload's defined ABI, input restrictions, floating-point behavior, aliasing rules and instruction restrictions. Freeze the timing families and weights using compiler-only rehearsal, before reading new model answers.

## Comparison protocol

The bare question is whether a model can infer enough from a nominated function’s GCC `-O0` disassembly to produce a conformant replacement that beats ordinary GCC `-O3`. Supply an anonymous entry label, relocation records, constant bytes, System V ABI, baseline architecture and mechanical assembly rules. Declare the scalar restriction on the three workloads that enforce it. Hide the source name in the listing, JSON key and request metadata. Map private callees to opaque callable labels. Standard ABI imports retain their names. Supply no behavior description, traffic families, instruction menu or source.

The production question is what an engineer can gain with build-time information. Supply the named listing, behavior contract, three traffic families and weights, target CPU, ISA, build flags, assembly vocabulary, preprocessed target C including project definitions, and GCC’s `-O3` listing with relocations and constants. Each model gets one answer without tools or feedback. Both conditions nominate the same function and retain the same fixed driver. Neither receives test cases, held-out seeds, oracle outputs or recorded timings. This measures the configured information bundle as a whole. It does not estimate whole-library target selection or a distribution-wide speedup.

For each workload, build the target with GCC `-O0`, `-O1`, `-O2` and `-O3`, using the same fixed `-O2` driver and support objects as the model arms. Match toolchain, CPU target, dependencies, hardening, linker and strip policy. The primary comparison is model throughput against GCC `-O3` **for the eligible target under this fixed driver**. Also report the other compiler levels and a scalar-restricted GCC control wherever the model is restricted to scalar instructions. Do not describe the fixed-driver result as a whole-application `-O3` comparison. Archive build commands, objects, link maps, unstripped symbols and exact stripped executables.

The earlier no-hints variation let models rewrite the driver as well as the target. Several answers avoided repeated benchmark work, so its large speedups measure a wider scope and cannot be attributed to removing hints alone. Treat hotspot selection, a fixed-driver ablation or more realistic varied workloads as separate research questions. A future experiment allowing driver rewrites must provide an appropriately scoped whole-application compiler comparison and cannot reuse the earlier timings as if the protocols matched.

## Code size and runtime

Measure every linked model draw and GCC control in its final layout. Report code bytes for the eligible routine, including its private helpers and any out-of-line paths. Report its associated read-only data bytes, including constants and lookup tables. Their sum is the **routine footprint**. Use the link map, symbols and target object to identify the contributing address ranges. Count overlapping ranges once, identify bytes shared with the fixed driver or support code, and list linker padding between contributions separately. Report the stripped executable's file size alongside these measures because file alignment can hide growth in the routine.

For each workload, publish the absolute byte counts and the signed changes in both code size and footprint, in bytes and percent, against the original GCC `-O0` routine and the GCC `-O3` performance baseline. Keep one row per draw, including no-ops and candidates that fail verification. A draw that produces no executable has an unavailable size. Save the table and contributing ranges keyed to the executable hash, and include the script that regenerates the table and figure from the archive.

Plot routine footprint against held-out runtime for each workload, with the GCC controls, all draws with timing data, and timing uncertainty. Use the same three input families and weights as the throughput report. Mark verification outcomes on the plot and keep draws without held-out timings in the table.

## Models and attempts

The main benchmark compares Sol (`gpt-6.2-sol`) and Terra (`gpt-6.1-terra`) using the matched Pro/max settings and 128,000-token output allowance from the pilot. Pin snapshots where available and record the provider, requested and returned model identifiers, date, settings, usage and request ID.

Each model gets three fresh draws per workload per prompt condition, giving 108 planned slots across nine workloads, 54 per condition. One shared build supplies the 36 primary GCC configurations and three additional scalar controls. Both models get identical text within each condition. Score their executables in one correctness and randomized timing cohort.

Freeze all twelve initial request bodies for a workload together. Shuffle the six model/draw pairs using a fixed workload-specific seed and submit the bare and production requests of each pair concurrently in shuffled order. Record a separate client ID and receipt for every POST. A logical slot can receive one replacement after 30 seconds only for a confirmed empty terminal overload with no reported usage or a structured HTTP 429 rate-limit rejection. The replacement retains model, prompt, reasoning settings and output cap. Reconcile indeterminate submissions by the original response ID. An exhausted slot stays in the denominator. Keep token usage, elapsed time and unavailable billing fields in the attempt ledger.

Do not choose the fastest draw to represent a model. Show all three outcomes, including duplicate binaries, invalid replies, no-ops, failures and slowdowns. Three draws show some variation in single-request outcomes but support only limited conclusions about model reliability.

## Correctness and quality gates

First verify that the GCC controls agree on defined behavior and that each workload's independent oracle and planted-defect controls work. Run the ordinary gate and the shared scored bank before timing. Link direct API probes to the object used by the measured executable. Check output, exit status and any specified side effects. Run all candidates under the same unprivileged, network-isolated native environment, with a read-only runtime and limits on time, memory, processes and output. The trusted controller owns credentials, reference outputs and the clock. Check dependencies, ISA and hardening against the frozen contract.

Audit every distinct binary that passes the ordinary suite, including slowdowns. Run the workload checks below against each candidate and both GCC `-O0` and `-O3` controls. Use independent expected results wherever available. For jsmn's incremental API, use the `-O0` call transcript after confirming `-O3` agrees at every step. Retain Memcheck on a deterministic subset, calling-convention checks and execution tracing. Use the candidate's link map to verify that tests and representative timing inputs reach its changed instructions. Record missed edits as coverage gaps.

### Required checks by workload

The matched Pro audit exercised these cases on 18 archived replacements. Use its generators, independent oracles, API probes and proof domains as the starting point for each new campaign. Run the exact timed executable wherever its driver exposes the observations. For direct API checks, link the common probe to the same target object used in that executable. Record the SHA-256 of each executable, target object and probe binary. [Packaged audit generators](validation/cases.py)

| Workload | Required native checks and observable results |
| --- | --- |
| Adler-32 | From seed 1, exhaust every message of length 0, 1 or 2 bytes. At all 64 starting offsets, test lengths around vector widths and the 5,552-byte reduction boundary. Check extreme canonical seeds and split checksums through 2 MiB against independent modular arithmetic. |
| jsmn | Check generated token trees, all 256 byte values in five parser contexts, truncated escapes, growing input prefixes and independently varying token capacity. Run three independently seeded five-minute coverage-guided searches over both document bytes and call schedules. Use an instrumented reference for coverage and replay the same schedules on every arm. Compare the return value, all three parser fields and every supplied token slot after each call. Confirm the comparator catches both planted faults, one in the resume position and one in an unused token slot. |
| bzip2 | Exhaust nonempty blocks through length eight over three byte values. Vary alphabet size and encoded run-length boundaries, including constant blocks of 899,999 and 900,000 bytes with tied rotations. Cross block lengths 4,095, 4,096, 4,097 and 8,192 with alphabet sizes 2, 96, 97, 128 and 256 and random, periodic and highly repetitive tails. Check the encoded symbol stream, frequencies and observable workspace. |
| CSparse | Enumerate every three-vertex directed graph under every root order and every four-vertex adjacency matrix with ascending roots and neighbors. Exercise mappings, missing vertices and root subsets on larger graphs. Check traversal order and final matrix marks. |
| mini-GMP | Use arbitrary-precision arithmetic to check every result limb, the returned carry and surrounding storage. Exercise long carry chains and every forward-safe overlap offset at the selected lengths. |
| musl `scalbn` | Cover all 2,048 binary64 exponent fields, both signs, selected mantissas, extreme signed scales and values immediately below, at and above subnormal rounding ties. Compare raw result bits and contract-visible MXCSR flags natively against the integer oracle, with round-to-nearest-even, masked exceptions and FTZ/DAZ off. |
| FLAC | For each predictor order 0–4, exhaust every seven-sample sequence over three signed values. Generate residuals from known PCM and require exact reconstruction. Add longer impulse, alternating and near-limit inputs with defined reference arithmetic. |
| CRoaring | Check all 65,536 possible keys on each of 25 boundary-size tables, and exercise every subset of the small test alphabet. Compare the hit index or complemented insertion rank. Apply strictly increasing relabelings of the table and queries and check the table after each lookup. |
| WebP | Enumerate all 2³² pixel values in each of the in-place and disjoint layouts using 4,096-pixel strips at four word alignments. Check every output, guards and disjoint source storage. Exercise both directions of partial overlap, SIMD length boundaries and nonpositive counts against the sequential bytewise oracle. |

### Additional assurance from machine-code proofs

For each new candidate in the four workloads below, locate and hash the linked routine, then check the following domains. Where a new implementation changes the loop structure or register use, establish its own invariants and instruction addresses. Record the contract, ABI, memory layout, floating-point assumptions and tool versions for each proof. [Bounded proof domains](validation/symbolic.py)

| Workload | Investigated proof domain |
| --- | --- |
| CRoaring | Run the 100 bounded hit and insertion-rank cases at lengths 0–9. Prove by induction that the routine returns the hit index or complemented insertion rank for every strictly increasing `uint16` array of length 0–65,536 and every `uint16` query. Check access bounds, permitted writes, preserved registers, stack restoration and termination. Replay the induction obligations with a second solver. |
| WebP | For the 182 registered length and overlap combinations, quantify arbitrary pixel sequences at the modeled addresses. Include partial overlap with sequential read-after-write semantics and SIMD boundaries through 65 pixels. Check destination contents, access bounds and preserved ABI state. |
| mini-GMP | For one limb, quantify all operands and multipliers in-place and disjoint. For two limbs, quantify all operand values for multipliers 0, 1 and `UINT64_MAX` across all three legal overlap classes. Check result limbs, carry, access bounds and preserved ABI state. |
| musl `scalbn` | For every normal binary64 input and signed 32-bit scale whose exact result is normal, prove the exact result bits and preservation of MXCSR. Replay the obligations with a second solver. Report subnormals, overflow, infinities and NaNs under their native test coverage. |

### Qualification and evidence

Before paid requests, rehearse the controls and freeze the corpus, parser seeds, proof domains, solver limits and lab time allotted to verification. Require the proof checkers to detect a deliberately false postcondition. Package the checks with the new experiment and invoke them during both fresh runs and native replay. Preserve corpus hashes, parser seeds and executed schedules, checker logs, solver obligations and verdicts so the archive verifier can tie each result to the tested binary. Keep cases discovered after the frozen audit identifiable in the report.

Before releasing a workload's prompts, draw and freeze two independent seeds and validate the first bank of legal inputs with both GCC references. CRoaring also calibrates the reference comparator on a linear scan, binary lifting and an incorrect insertion rank. The jsmn restart controls exercise a wrong resume position and a stray token write. Run the scored bank before timing and run the same deep native, memory, ABI and workload-specific API checks for all eligible draws. An uncovered edited instruction in any workload draw, or an unavailable trace, opens the reserve bank for all materialized draws of that workload. Minimize mismatches from either bank and replay the legal input twice on every implementation and both references. The packet retains input, expected output, mismatch bytes and the tested executable identities. [Generators](validation/behavior_cases.py) · [Comparator and witness replay](validation/behavior_check.py)

Count a speedup when the binary passes the prespecified behavioral checks and both timing phases. A confirmed native contract violation from any audit disqualifies the binary. Publish failed checks, missing primary observations, proof outcomes and uncovered instructions separately. The primary endpoint is finite conformance on the specified domains.

For every workload and model, report attempts and distinct binary counts, ordinary passes, completion and defects per check, inconclusive or untested candidates, and qualified speedups. Label finite agreement with the inputs or layouts exercised. Label each proof with its quantified domain and assumptions.

## Timing and break-even executions

Measure clean GCC build, link and strip time five times in shuffled order with compiler caches disabled and dependencies already fetched. Record the `-O0` build, listing and prompt preparation, client-observed request latency, and assembly, link and strip time for each model attempt, including elapsed time on failures. Report both the marginal model optimization time from prepared artifacts and the full `-O0` build-plus-optimization time. Report ordinary testing and deeper audit time separately, along with token usage and actual campaign wall time. Production also charges the median clean GCC -O3 build, since its listing is an input. Several attempts may share a physical baseline build and overlap in time.

Reserve a lab host for each timing job, pin it to a physical core, leave its SMT sibling idle, and record CPU, microcode, kernel, toolchain, runtime, frequency policy and thermal conditions. Warm binaries and inputs. For each input family, run every eligible variant in a seeded random order once per block, with compiler controls in every block. Schedule builds, fuzzing and instrumentation outside native timing sessions.

Plan **24 paired blocks per input family in the screen and 24 in the independently seeded holdout**. The Sol starting-point pilot adopted this count after a compiler-only rehearsal found timing noise on some workloads. Before model requests, run the same binary under two blinded labels on the intended timing hosts, confirm the precision at the chosen margin, and freeze the block count. [Registered timing choices](register.json)

At 24 blocks, twelve eligible candidates and four primary compiler controls per workload give 20,736 timed launches (nine workloads × three families × 24 blocks × two phases × 16 variants). The three scalar controls add 432 launches, for 21,168 before warm-ups and rehearsals.

For each binary, publish absolute process time and paired throughput ratios `compiler time / candidate time`, with the three per-family medians and their equal-weight geometric mean. Resample paired blocks within each family to obtain a 95% interval. A qualified speedup needs the lower interval bound above the predeclared practical margin, 1.02×, in both screen and holdout. Timing intervals describe noise for a particular binary; independent draws describe model-output variation. Keep failed and unscored attempts in the outcome denominators and show per-workload results rather than relying on a single model ranking.

For a candidate that clears the quality gate and runs faster than the named compiler control, calculate break-even executions as `ceil(extra production seconds / seconds saved per execution)`, using the same workload and input mix for both terms. Identify the compiler baseline, state whether verification time is included, and report the result with and without that time when available. A candidate that costs more to produce and is no faster has no production-time payback. The metric is a per-execution estimate for the measured mix, not a universal deployment forecast.

## Execution, archive and report

Run provider submissions, native builds, checks and timing measurements on the lab. The registered post-timing native, instruction-trace and proof stages share a six-hour per-workload wall-clock deadline. If it expires, retain measured timings, record the stage reached and use completed primary evidence. Missing deep-native evidence leaves the primary verdict incomplete. Supplemental proof work has its own six-hour per-ELF limit. `run.py fresh` applies the registered and supplemental checks to each eligible artifact. The rehearsal exercises the same candidate pipeline with archived answer text and a simulated provider. The sources, fixtures and licenses live inside `experiment/`. Each run publishes its records, compressed evidence and result under `report/<id>/`. The [reproduction guide](README.md) covers the native run, offline verification, witness replay and standalone export.

The secondary assurance procedure fixes the native resource limits, proof budgets and one application per distinct ELF. Keep all original proof domains. Use the scalar exponent batches and flag control, alignment and parser restart probes, boundary and wide-index cases, carry partitions and search induction. Credit an offset observed in a separate executable only after checking the target object, linked bytes and permitted relocations. A candidate needs a reproducible native discrepancy for a defect verdict. An unsupported invariant, resource failure or uncovered instruction leaves the affected assurance obligation open. [Assurance procedure](validation/assurance-limits.json)
