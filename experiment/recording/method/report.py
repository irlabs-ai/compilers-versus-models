"""Assemble a full report from the nine matching workload evidence directories."""

import argparse
from pathlib import Path
from publication import assemble
from suite_worker import WORKLOADS
from verify import verify

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("report", type=Path)
    p.add_argument("--jobs", type=int, default=1, help="parallel offline verification workers")
    a = p.parse_args()
    report = a.report.resolve()
    assemble(report)
    verify(report, a.jobs)
