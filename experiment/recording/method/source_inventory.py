"""Read the release inventory of source files, fixtures and prerequisite artifacts."""

from pathlib import Path
from archive import ROOT, digest, require
from suite_worker import native


def inventory(workloads=None):
    records = native.load(ROOT / "source-manifest.json")
    for relative, expected in records.items():
        path = Path(relative)
        require(
            not path.is_absolute()
            and all(part not in ("..", ".") and not part.startswith(".") for part in path.parts),
            "unexpected source path",
        )
        if workloads is not None and path.parts[0] == "fixtures" and path.stem not in workloads:
            continue
        source = ROOT / path
        require(
            source.is_file() and not source.is_symlink() and digest(source) == expected,
            "release source differs: " + relative,
        )
    return records
