# Does the assembly reader account for the missed one-shot speedups?

The inputs are all 108 registered answers from publication-03. They cover nine routines, two models, two prompts, and three draws per model and prompt. We selected the replay after seeing the original assembly diagnostics. The models receive no feedback or additional attempts.

The revised reader accepts the empty GNU stack note already emitted by the wrapper, numeric expressions in read-only tables, and recognized repeat-prefixed integer string instructions. GNU as evaluates the constants. The candidate code, caller, inputs, GCC binaries, host configuration, behavioral checks, and performance threshold come from the original comparison. Rebuild and time every arm, including every previously accepted answer. Check that its executable is byte-identical whenever it built originally.

For each draw, report the original and replay behavioral verdicts, qualification, and held-out performance. Count how many original build rejections yield a conformant speedup. Remeasured timing outcomes can change for previously accepted binaries. Show those changes separately in the paired data. This study measures the effect of the reader on these fixed answers. A contemporaneous independent replication of the original named prompt would address whether its one-shot success rate recurs with fresh answers.
