"""Export per-draw CSVs and article tables from the verified replay ledger."""
import argparse
import csv
import io
import json
from pathlib import Path
from statistics import geometric_mean


ROUTINES = {
    "adler32": "zlib Adler-32 checksum",
    "jsmn": "jsmn JSON parser",
    "bzip2": "bzip2 move-to-front and zero-run encoding",
    "csparse-dfs": "CSparse depth-first search",
    "mini-gmp-addmul": "mini-GMP multiply-and-add",
    "musl-scalbn": "musl `scalbn`",
    "flac-restore": "FLAC fixed-predictor signal restoration",
    "croaring-search": "CRoaring sorted-array search",
    "webp-green": "WebP inverse subtract-green transform",
}


def throughputs(rows):
    return [float(row["replay_holdout"]) for row in rows
            if row["replay_status"] == "conformant" and row["replay_holdout"]]


def mean_ratio(values):
    return f"{geometric_mean(values):.2f}×" if values else "—"


def wins(rows):
    return sum(row["replay_qualified"] == "True" for row in rows)


def article_row(label, rows):
    values = throughputs(rows)
    span = f"{min(values):.2f}–{max(values):.2f}×" if values else "—"
    cells = [label, span]
    for model in ("sol", "terra"):
        draws = [row for row in rows if row["draw"].startswith(model + "-")]
        cells.extend((mean_ratio(throughputs(draws)), f"{wins(draws)}/{len(draws)}"))
    return "| " + " | ".join(cells) + " |"


def article_table(condition, rows, workloads):
    if condition == "bare":
        title = "Bare assembly"
        prompt = "The models received the nominated function’s anonymous GCC `-O0` assembly listing and the assembly submission requirements."
    else:
        title = "Fully hinted"
        prompt = "The models received the nominated function’s GCC `-O0` listing, its name and behavior contract, the workload mix, target CPU and toolchain details, C source, and GCC `-O3` assembly."
    values = throughputs(rows)
    passed = sum(row["replay_status"] == "conformant" for row in rows)
    lines = [
        f"# {title} results",
        "",
        prompt,
        "",
        f"{passed} of {len(rows)} first attempts passed the behavioral checks. "
        f"{wins(rows)} qualified as wins. The geometric mean of the {len(values)} measured "
        f"held-out throughput ratios was **{mean_ratio(values)}** relative to GCC `-O3`.",
        "",
        "| Routine | Held-out range vs GCC | Sol 6.2 mean | Sol wins | Terra 6.1 mean | Terra wins |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for workload in workloads:
        draws = [row for row in rows if row["workload"] == workload]
        lines.append(article_row(ROUTINES[workload], draws))
    lines.extend([
        article_row("**All routines**", rows),
        "",
        "Throughput is relative to GCC `-O3` on held-out inputs. Each routine had three first attempts per model. "
        "The range runs from the slowest to the fastest conformant attempt across both models. "
        "Each model column gives its geometric mean, including slowdowns.",
        "",
        "A win required passing the behavioral checks and a lower 95% throughput bound above 1.02× GCC "
        "in both screening and held-out measurements.",
        "",
        f"[Per-draw measurements]({condition}-draws.csv) · [Replay report](RESULTS.md)",
        "",
    ])
    return "\n".join(lines).encode()


def save_table(path, content, check):
    if check:
        if path.read_bytes() != content:
            raise ValueError(f"{path} differs from the verified draw ledger")
    else:
        path.write_bytes(content)


def export_tables(folder, check):
    registration = Path(__file__).resolve().parent / "method" / "register.json"
    plan = json.loads(registration.read_text())
    with (folder / "draws.csv").open(newline="") as stream:
        reader = csv.DictReader(stream)
        fields = reader.fieldnames
        rows = list(reader)
    if len(rows) != plan["total_planned_draws"]:
        raise ValueError("Incomplete replay ledger")

    for condition in plan["prompt_conditions"]:
        selected = [row for row in rows if row["condition"] == condition]
        expected = {
            (workload, f"{model.rsplit('-', 1)[-1]}-{condition}-{draw}")
            for workload in plan["workloads"]
            for model in plan["model_ids"]
            for draw in range(1, plan["draws_per_model_workload_condition"] + 1)
        }
        observed = {(row["workload"], row["draw"]) for row in selected}
        if observed != expected or len(selected) != len(expected):
            raise ValueError(f"Draws differ from the registration for {condition}")

        data = io.StringIO(newline="")
        writer = csv.DictWriter(data, fieldnames=fields)
        writer.writeheader()
        writer.writerows(selected)
        save_table(folder / f"{condition}-draws.csv", data.getvalue().encode(), check)
        article = article_table(condition, selected, plan["workloads"])
        save_table(folder / f"{condition}-table.md", article, check)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", type=Path)
    parser.add_argument("--check", action="store_true", help="verify the published CSVs and Markdown tables")
    args = parser.parse_args()
    export_tables(args.result, args.check)
