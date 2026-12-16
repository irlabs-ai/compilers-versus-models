"""Verify the saved raw evidence and the paired comparison without running the archived programs."""
import argparse
from pathlib import Path
from study import write_report

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('result', type=Path)
    p.add_argument('--assemble', action='store_true', help='write the tables from all nine verified packets')
    p.add_argument('--jobs', type=int, default=1)
    a = p.parse_args()
    write_report(a.result, check=not a.assemble, jobs=a.jobs)
