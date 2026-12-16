"""Report both questions with all draws counted and GCC as the deployment fallback."""

import math
import random
import statistics


def comparison(cells, draws, names):
    text = []
    held = {}
    for row in draws:
        # Selection uses only screening and conformance. Holdout performance is untouched.
        deploy = (row["status"] == "conformant" and row.get("screen_lo95_vs_O3", 0) > 1.02)
        held[row["workload"], row["variant"]] = (row["holdout_vs_O3"] if deploy else 1.0)
    by_cell = {}
    observed = {}
    for kind, title in [("bare", "Can a model beat GCC from an anonymous disassembly?"),
                        ("production", "What does build-time context add?")]:
        group = [c for c in cells if c["condition"] == kind]
        count = sum(c["slots"] for c in group)
        wins = sum(c["qualified"] for c in group)
        text += ["", "## " + title, "",
                 f"{wins} of {count} {kind} draws passed the behavioral checks and beat GCC "
                 "`-O3` by the registered margin in both timing phases.", "",
                 "| Routine | Model | Binaries | Conformant | Qualified / 3 | Held-out speedups of conformant rewrites vs GCC |",
                 "| --- | --- | ---: | ---: | ---: | ---: |"]
        for c in group:
            w, m = c["workload"], c["model"]
            gain = statistics.geometric_mean(held[w, f"{m}-{kind}-{i}"] for i in (1, 2, 3))
            by_cell[w, m, kind] = gain
            ratios = [r["holdout_vs_O3"] for r in draws if r["workload"] == w and
                      r["variant"].startswith(m + "-") and r["condition"] == kind and
                      r["status"] == "conformant" and r.get("holdout_vs_O3")]
            observed[w, m, kind] = statistics.median(ratios) if ratios else None
            values = ", ".join(f"{v:.3f}×" for v in ratios) or "—"
            text.append(f"| {w} | {m.title()} | {c['binaries']} | {c['conformant']} | {c['qualified']} | {values} |")
    text += ["", "### How much did the extra information change measured speed?", "",
             "Each entry divides the median conformant production draw’s held-out speedup by the "
             "median conformant bare draw’s speedup. A dash indicates an empty cell. The tables above "
             "give all conformant draws and the qualification counts out of three.", "",
             "| Routine | Sol production / bare | Terra production / bare |", "| --- | ---: | ---: |"]
    for w in names:
        cells_text = []
        for m in ("sol", "terra"):
            a, b = observed[w, m, "production"], observed[w, m, "bare"]
            cells_text.append(f"{a / b:.3f}×" if a and b else "—")
        text.append(f"| {w} | {cells_text[0]} | {cells_text[1]} |")
    text += ["", "### Secondary estimate with a GCC fallback", "",
             "A distribution builder could ship a conformant rewrite when its screening lower bound "
             "exceeds 1.02 and ship GCC otherwise. Score the selected binary on holdout. A fallback "
             "contributes 1.00× and a selected rewrite that slows down keeps its measured slowdown. "
             "Ratios below include every planned draw.",
             "", "| Routine | Sol bare vs GCC | Sol production vs GCC | Terra bare vs GCC | Terra production vs GCC |",
             "| --- | ---: | ---: | ---: | ---: |"]
    for w in names:
        gains = [f"{by_cell[w, m, k]:.3f}×" for m in ("sol", "terra") for k in ("bare", "production")]
        text.append("| " + " | ".join([w, *gains]) + " |")
    for m in ("sol", "terra"):
        gain = statistics.geometric_mean(by_cell[w, m, "production"] / by_cell[w, m, "bare"] for w in names)
        paired = [[math.log(held[w, f"{m}-production-{i}"] / held[w, f"{m}-bare-{i}"])
                   for i in (1, 2, 3)] for w in names]
        rng = random.Random(120515)
        boot = sorted(math.exp(statistics.mean(statistics.mean(rng.choices(cell, k=3))
                      for cell in paired)) for _ in range(10000))
        text += ["", f"{m.title()} production/bare across these {len(names)} equally weighted routines "
                 f"was {gain:.3f}× (paired draw-bootstrap 95% interval {boot[249]:.3f}–{boot[9749]:.3f}×)."]
    text += ["", "The interval resamples the three concurrent draw pairs within each routine. "
             "It describes draw variation on the fixed benchmark panel. Production changes several inputs together."]
    return text
