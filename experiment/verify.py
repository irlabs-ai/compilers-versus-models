"""Verify the selected provider answers and final lab measurements, then reproduce the article."""

import argparse
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
REPORT = ROOT.parent / "report" / "final"
sys.path.insert(0, str(ROOT / "recording"))
from study import ORIGINAL, WORKLOADS, bench, digest, extract, method_id, native, records, require
from export_tables import ROUTINES, article_row
from publication import table
from source_inventory import inventory


def verify_packet(folder):
    name = folder.name
    source = REPORT / "provenance" / name
    with extract(folder) as (run, manifest):
        original = native.load(source / "manifest.json")
        require(
            manifest["id"] == "reader-replay-01" and manifest["mode"] == "replay"
            and manifest["reader_method_sha256"] == method_id()
            and manifest["original_manifest_sha256"] == digest(source / "manifest.json")
            and original["id"] == "publication-03" and original["mode"] == "fresh"
            and original["workload"] == name and original["cpu"] == manifest["cpu"]
            and original["rules_sha256"] == manifest["rules_sha256"] == ORIGINAL
            and original["records_sha256"] == digest(source / "records.json"),
            f"{name}: collection or measurement identity differs",
        )
        # The packets carry the actual provider receipts and the final native observations.
        actual = records(run, name, original["mode"], ORIGINAL)
        saved = native.load(folder / "records.json")
        require(actual == saved, f"{name}: final evidence differs")
        prior = native.load(source / "records.json")
        require(actual["attempts"] == prior["attempts"], f"{name}: provider attempts differ")
        current = {r["variant"]: r for r in actual["arms"]}
        for row in prior["arms"]:
            if row.get("elf_sha256"):
                require(current[row["variant"]]["elf_sha256"] == row["elf_sha256"],
                        f"{name}/{row['variant']}: a previously built executable changed")
        if name == "flac-restore":
            selection = native.load(REPORT / "provenance" / "flac-rerun.json")
            requests = {r["draw"]: r["request_sha256"] for r in actual["attempts"] if r["attempt"] == 1}
            require(requests == selection["selected_request_hashes"], "FLAC collection differs")
    print(f"Verified {name}", flush=True)
    return saved


def write_outputs(dest, packets):
    arms = [row for packet in packets for row in packet["arms"]]
    draws = [r for r in arms if r.get("condition")]
    attempts = [r for p in packets for r in p["attempts"]]
    require(len({r["client_id"] for r in attempts}) == len(attempts), "duplicate provider attempt")
    roster = {(w, slot) for w in WORKLOADS for slot in bench.prompts.SLOTS}
    require(len(draws) == len(roster) and {(r["workload"], r["variant"]) for r in draws} == roster,
            "final draw roster differs from registration")
    table(dest / "draws.csv", draws)
    table(dest / "controls.csv", [r for r in arms if not r.get("condition")])
    table(dest / "attempts.csv", attempts)
    table(dest / "families.csv", [r for p in packets for r in p["families"]])
    native.dump(dest / "footprints.json", {p["workload"]: p["ranges"] for p in packets})
    lines = ["# Can models optimize machine code?", "",
             "Sol 6.2 and Terra 6.1 each supplied three answers per prompt for each of nine routines. "
             "Each replacement used the same caller and inputs as GCC. A win required behavioral "
             "conformance and a lower 95% speedup bound above 1.02× GCC `-O3` in both screening and holdout.", "",
             "Each range covers both models’ measured held-out speedups. Each model mean is geometric "
             "and includes slowdowns. All planned draws count toward the win totals."]
    for kind, title, description in (
        ("bare", "Bare assembly", "The prompt supplied an anonymous GCC `-O0` disassembly, constants, "
         "relocations, calling convention and assembly submission rules."),
        ("production", "Fully hinted", "The prompt also supplied the named source and behavior contract, "
         "input mix, target and toolchain details, and GCC’s `-O3` assembly."),
    ):
        # Feed the published article formatter only the final verdict and holdout for each draw.
        rows = [dict(workload=r["workload"], draw=r["variant"], replay_status=r["status"],
                     replay_holdout=r.get("holdout_vs_O3"), replay_qualified=str(r["qualified"]))
                for r in draws if r["condition"] == kind]
        lines.extend(["", f"## {title}", "", description, "",
                      "| Routine | Held-out range vs GCC | Sol 6.2 mean | Sol wins | Terra 6.1 mean | Terra wins |",
                      "| --- | ---: | ---: | ---: | ---: | ---: |"])
        for workload in WORKLOADS:
            lines.append(article_row(ROUTINES[workload], [r for r in rows if r["workload"] == workload]))
        lines.append(article_row("**All routines**", rows))
    lines.extend(["", "## Measurements", "",
                  "After inspecting assembly diagnostics, we revised the assembly reader and rebuilt, "
                  "checked and timed all 108 saved answers together within their respective workloads. "
                  "The models supplied no revisions. Both tables use that final evaluation throughout. "
                  "[Recording plan](../../experiment/recording/plan.md)", "",
                  "Provider times and token usage come from the original receipts. Elapsed request times "
                  "include a lab pause for outstanding requests. For FLAC, the lab selected a fresh set of "
                  "requests and controls after a CPU microcode change, before timing any candidate. "
                  "[FLAC selection record](provenance/flac-rerun.json)", "",
                  "[All 108 draws](draws.csv) · [GCC controls](controls.csv) · [Timings by input family](families.csv) "
                  "· [Provider attempts](attempts.csv) · [Linked routine sizes](footprints.json)", "",
                  "[Raw evidence by workload](evidence/) · [Verification and replication](../../README.md)", ""])
    (dest / "RESULTS.md").write_text("\n".join(lines), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, nargs="?", default=REPORT, help="defaults to the published final report")
    parser.add_argument("--jobs", type=int, default=1, choices=range(1, len(WORKLOADS) + 1))
    parser.add_argument("--rebuild", type=Path, help="also write the verified report and data tables to a new directory")
    args = parser.parse_args()
    if args.report.resolve() != REPORT:
        command = [sys.executable, "-B", ROOT / "recording/method/verify.py", args.report,
                   "--jobs", str(args.jobs)]
        if args.rebuild:
            command.extend(["--rebuild", args.rebuild])
        subprocess.run(command, check=True)
        return
    inventory()
    campaign = native.load(REPORT / "manifest.json")
    folders = [REPORT / "evidence" / name for name in WORKLOADS]
    require(set(WORKLOADS) == {p.name for p in (REPORT / "evidence").iterdir()}, "workload roster")
    require(campaign["evidence"] == {p.name: digest(p / "manifest.json") for p in folders}
            and campaign["flac_selection_sha256"] == digest(REPORT / "provenance/flac-rerun.json"),
            "release inventory")
    with ProcessPoolExecutor(max_workers=args.jobs) as pool:
        packets = list(pool.map(verify_packet, folders))
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp)
        write_outputs(dest, packets)
        for generated in dest.iterdir():
            require(generated.read_bytes() == (REPORT / generated.name).read_bytes(),
                    "published result differs: " + generated.name)
        if args.rebuild:
            shutil.copytree(dest, args.rebuild)
    print("Verified 108 draws and both article tables.", flush=True)


if __name__ == "__main__":
    main()
