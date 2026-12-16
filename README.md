# Can models optimize machine code?

Sol 6.2 and Terra 6.1 optimized nine C routines from GCC `-O0` assembly. Each model supplied three independent answers per routine and prompt. With an anonymous disassembly, 45 of 54 rewrites passed the behavioral checks and beat GCC `-O3` by the registered margin. With source code and build context, all 54 did. [Results for both prompts](report/final/RESULTS.md) · [All 108 draws](report/final/draws.csv)

Each row of the draw ledger links the model request and response IDs to the executable hash, behavioral verdict, screen and holdout measurements, and production cost. The evidence includes the original answer text, GCC controls, candidate binaries, behavioral observations and paired raw timing samples. The report describes how the final measurements were selected. [Measurement details](report/final/RESULTS.md#measurements) · [Workload sources and licenses](experiment/recording/method/workloads/)

## Verify the published results

From the root of this package, run the following command with Python 3.9 or later. It works offline, verifies all nine evidence packets, reconstructs all 108 draw records and checks both tables against the report. It needs temporary disk space to unpack lab records. Use `--jobs 1` to process one workload at a time.

```sh
python3 -B experiment/verify.py --jobs 3
```

To also write the regenerated report and ledgers to a new directory, append `--rebuild /tmp/compilers-vs-models-tables`.

## Reproduce the experiment on the lab

The recorded lab used x86-64 Linux, an Intel Xeon Platinum 8488C and GCC 11.5.0. The fixed driver, pinned C sources, fixture answers and assembly reader are bundled with the method. Reserve a physical core, take its SMT sibling offline and install the native tools and Python dependencies described in the lab setup guide. [Lab setup](experiment/recording/method/README.md#prepare-the-lab) · [Protocol](experiment/recording/method/protocol.md) · [Analysis plan](experiment/recording/method/analysis-plan.md)

To rerun a native observation on a published binary, activate the lab environment and run this command from the package root. This uses the saved binary and requires no provider requests.

```sh
python -B experiment/recording/method/replay.py report/final musl-scalbn sol-production-1 rounding-witness --cpu 1
```

For a **fresh, paid replication**, configure the provider credentials in the lab environment and choose an unused campaign ID and reserved CPU. This command collects new model answers and uses the final assembly reader throughout. It writes its own evidence and results under `report/replication-01/`.

```sh
python -B experiment/recording/method/run.py fresh --id replication-01 --cpu 1 --report-root report
```
