"""Verify a campaign without an API key, lab access, or execution of archived machine code."""

import argparse
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import tempfile
from archive import digest, require
from recorded_method import registration, verify_recovery
from source_inventory import inventory
from publication import assemble, extract, records
from suite_worker import WORKLOADS, native


def verify_one(folder):
    with extract(folder) as (run, meta):
        verify_recovery(run, meta)
        actual = records(run, meta["workload"], meta["mode"], meta["rules_sha256"])
        require(
            actual == native.load(folder / "records.json"),
            f"{folder.name} tables differ from raw evidence",
        )
    print("Verified", folder.name, flush=True)


def verify(report, jobs, rebuild=None):
    campaign = native.load(report / "campaign.json")
    names = campaign["workloads"]
    inventory(names)
    require(
        names == [w for w in WORKLOADS if w in names]
        and len(names) > 0
        and 1 <= jobs <= len(WORKLOADS),
        "invalid workload roster or job count",
    )
    require(
        campaign.get("registration_source", {})
        == registration(report, campaign["mode"], campaign["rules_sha256"])
        and set(campaign["packets"])
        == set(names)
        == {p.name for p in (report / "evidence").iterdir() if p.is_dir()},
        "source or evidence inventory",
    )
    folders = [report / "evidence" / n for n in names]
    for f in folders:
        require(digest(f / "manifest.json") == campaign["packets"][f.name], "manifest digest")
    if jobs == 1:
        for f in folders:
            verify_one(f)
    else:
        with ProcessPoolExecutor(max_workers=jobs) as pool:
            list(pool.map(verify_one, folders))
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp)
        assemble(report, names, dest, render_figure=False)
        require(native.load(dest / "campaign.json") == campaign, "derived manifest differs")
        for name, h in campaign["files"].items():
            require(
                digest(dest / name) == digest(report / name) == h,
                "derived publication differs: " + name,
            )
    if campaign["complete_matrix"]:
        image = report / "footprint-runtime.png"
        require(
            image.is_file() and digest(image) == (report / "figure.sha256").read_text().strip(),
            "publication figure hash",
        )
    if rebuild:
        require(not rebuild.exists(), "choose a new directory for regenerated tables and figure")
        assemble(report, names, rebuild)
    print(
        f"Verified {campaign['slots']} slots, {campaign['binaries']} binaries, {campaign['qualified']} qualified. Mode {campaign['mode']}."
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("report", type=Path, nargs="?")
    cli.add_argument(
        "--source-only",
        action="store_true",
        help="verify the release inventory and pinned answer fixtures",
    )
    cli.add_argument("--jobs", type=int, default=1)
    cli.add_argument(
        "--rebuild", type=Path, help="write derived publication files again to a new directory"
    )
    args = cli.parse_args()
    if args.source_only:
        if args.report or args.rebuild:
            cli.error("--source-only takes no report or rebuild destination")
        print("Verified", len(inventory()), "source files and fixtures")
    elif args.report:
        verify(args.report.resolve(), args.jobs, args.rebuild)
    else:
        cli.error("supply a report directory or --source-only")
