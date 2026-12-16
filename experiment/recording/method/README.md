# Can models optimize machine code?

Can a model beat GCC `-O3` given an anonymous function disassembly? How much more does it achieve with the information an engineer could supply in a distribution build? Sol Pro and Terra Pro each make three independent one-shot attempts per condition on nine routines, for 108 draws. Each workload uses one fixed `-O2` driver, one GCC build and one set of randomized timing blocks for both conditions.

| What the model receives | Bare | Production |
| --- | --- | --- |
| GCC `-O0` disassembly, relocations and constant bytes | Anonymous entry and private callees | Named |
| ABI, baseline ISA, applicable scalar restriction and assembly submission syntax | Yes | Yes |
| Behavior contract, traffic families and weights, target CPU, flags and permitted instruction list | | Yes |
| Preprocessed target C and GCC `-O3` listing | | Yes |

The original named-prompt campaign, `publication-02`, qualified 54/54 draws under its earlier protocol. The new campaign is `publication-03`. Its outcome is pending until the report is assembled and verified. Start with the [protocol](protocol.md) and [analysis plan](analysis-plan.md).

## Reproduce the reported numbers

The release has two sibling directories, `experiment/` for the runnable method and `report/` for the selected campaign. Start in `experiment/`. With Python 3.9 or newer, run

```sh
REPORT=../report/publication-03
python3 -B verify.py "$REPORT" --jobs 3
```

The verifier reads the original model responses, executable identities, correctness observations and paired timing samples. It regenerates the tables and report and checks them against the published files. This command runs offline. If you exported another campaign, set `REPORT` to its directory.

Open `RESULTS.md` in the report for the findings, `draws.md` for individual verdicts and `families.csv` for timings by input family. Each workload’s `evidence/` packet contains its original inputs, binaries, receipts and observations. To write a second copy of the derived tables and figure, install `requirements-report.txt` and run

```sh
python3 -B verify.py "$REPORT" --rebuild /tmp/big-experiment-tables --jobs 3
```

## Prepare the lab

Use an unprivileged x86-64 Linux account, reserve a CPU for timing and take its SMT sibling offline. The recorded host ran Amazon Linux 2023, GCC 11.5.0, GNU binutils 2.41 and Python 3.9. Install Bubblewrap, Valgrind and loader debug symbols, util-linux (`prlimit`, `taskset`), and Python venv and pip. The sandbox needs unprivileged namespaces. The largest sparse-array probe maps 48 GiB of virtual address space. Allow disk space for native traces and proof queries.

```sh
python3.9 -m venv /tmp/big-experiment-env
. /tmp/big-experiment-env/bin/activate
python -m pip install -r validation/requirements.txt -r requirements-report.txt
python -B verify.py --source-only
```

## Run an independent replication

Configure `OPENAI_API_KEY` and `OPENAI_PROJECT_ID` on the lab for a project with access to both models. Choose an unused run ID and your reserved CPU. This command makes paid model submissions, builds the returned programs, runs their correctness checks, times them against GCC and writes `../report/replication-01/RESULTS.md`.

```sh
python -B run.py fresh --id replication-01 --cpu 1
```

Before submission the runner decodes fixture answers through both interfaces, checks that their linked executables match, and freezes twelve fresh request hashes per workload. Each draw gets at most one replacement after a qualifying empty capacity error or rate-limit response. All 108 planned draws count in the denominator. Fresh answers, generated test inputs and wall-clock measurements can vary across replications.

An interrupted run keeps its work under `local-runs/<id>/`. Resume with the same command, host, CPU and project. If the provider accepted a request and its response ID was lost locally, recover the original ID from the provider and poll that attempt before resuming. For example

```sh
python -B run.py recover --id replication-01 jsmn sol-bare-1 1 "$ORIGINAL_RESPONSE_ID"
python -B run.py fresh --id replication-01 --cpu 1
```

For parallel replication, add `--workload NAME` on each of nine dedicated lab workstations. Use the same sources and campaign ID. Collect each `report/<id>/evidence/<workload>/` directory on the reporting machine and run `python -B report.py ../report/<id> --jobs 3`. The single-host command assembles and verifies the report automatically.

## Recheck a published binary on the lab

With `REPORT` set to the published campaign above, these examples address a production Sol draw. Witness replay requires that the selected artifact and requested lane exist in its evidence packet. The second command reruns the bounded proof and applicable refinements for one published mini-GMP executable. Proof timeouts can vary by host.

```sh
python -B replay.py "$REPORT" musl-scalbn sol-production-1 rounding-witness --cpu 1
python -B replay.py "$REPORT" mini-gmp-addmul sol-production-1 proof --cpu 1
```

For a full practice campaign with zero provider submissions, run `python -B run.py rehearse --id rehearsal-01 --cpu 1`. This exercises the full build, checking and timing pipeline with bundled answers from an earlier campaign. It adapts the archived entry and private callee labels for the bare interface. Both conditions use the same fixture code. These are test inputs for the pipeline.

## How a draw qualifies

Each workload nominates one function for both conditions. The scored input bank, ordinary checks and memory checks determine eligibility for timing. The campaign compares results to independent oracles or GCC call transcripts and checks ABI and workload-specific behavior. If any draw leaves changed instructions uncovered or tracing is unavailable, both GCC controls and all materialized draws for that workload also run the reserve input bank. A reproducible native discrepancy disqualifies the candidate. To count as a speedup, the lower pointwise 95% confidence bound for GCC time divided by candidate time must exceed 1.02 in both screening and holdout.

[Workloads](workloads/) contains the upstream sources, licenses, drivers and contracts. [Validation](validation/) contains the shared test generators, native probes, proofs and the code that assigns verdicts. `validation/behavior_check.py` compares observed behavior across the cohort. `validation/score.py` assembles each draw’s verdict and records proof and instruction coverage separately. The [protocol](protocol.md), [analysis plan](analysis-plan.md), [registration](register.json) and [assurance limits](validation/assurance-limits.json) specify the tests and resource budgets.

## Export a standalone release

From `experiment/`, run

```sh
python3 -B package.py "$REPORT" /tmp/big-experiment-release --jobs 3
```

The destination must be new. The exporter copies the source, fixtures and selected evidence into it, writes reader instructions and runs offline verification from the copy. That directory can be published on its own.
