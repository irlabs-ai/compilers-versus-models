"""Paired native execution timings for this experiment. Standard library only."""

import contextlib
import hashlib
import json
import math
import os
import random
import select
import shutil
import signal
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


def _hash_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@contextlib.contextmanager
def _pinned(cpu):
    if cpu is None:
        yield
        return
    if not hasattr(os, "sched_setaffinity"):
        raise ValueError("CPU affinity requires a Linux host")
    previous = os.sched_getaffinity(0)
    if cpu not in previous:
        raise ValueError(f"CPU {cpu} is outside the available affinity mask {sorted(previous)}")
    os.sched_setaffinity(0, {cpu})
    try:
        yield
    finally:
        os.sched_setaffinity(0, previous)


def _wait(process, timeout_s):
    """Wait for exit without the polling backoff of Popen.wait(timeout) on older Linux."""
    if not hasattr(os, "pidfd_open"):
        return process.wait(timeout=timeout_s)
    fd = os.pidfd_open(process.pid)
    try:
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        if not poller.poll(math.ceil(timeout_s * 1000)):
            raise subprocess.TimeoutExpired(process.args, timeout_s)
        return process.wait()
    finally:
        os.close(fd)


def _invoke(command, input_path, expected_size, expected_hash, scratch, timeout_s, marker):
    # The command supplies the same isolation wrapper for all variants. Trusted
    # expected outputs and sample logs stay outside the working directory.
    with tempfile.TemporaryDirectory(dir=scratch) as child_dir, \
            input_path.open("rb") as stdin, \
            tempfile.TemporaryFile(dir=scratch) as stdout, \
            tempfile.TemporaryFile(dir=scratch) as stderr:
        start = time.monotonic_ns()
        try:
            process = subprocess.Popen(
                command, stdin=stdin, stdout=stdout, stderr=stderr, cwd=child_dir,
                start_new_session=True, env={"PATH": os.defpath, "LC_ALL": "C"},
            )
        except OSError as error:
            return {**marker, "elapsed_ns": time.monotonic_ns() - start,
                    "status": "launch_error", "error": str(error)}
        try:
            code = _wait(process, timeout_s)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            if process.returncode is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                code = process.wait()
        elapsed = time.monotonic_ns() - start

        # Validation, hashing, and log writes are outside the timed interval.
        size = os.fstat(stdout.fileno()).st_size
        error_size = os.fstat(stderr.fileno()).st_size
        stderr.seek(0)
        result = {**marker, "elapsed_ns": elapsed, "returncode": code,
                  "stdout_bytes": size, "stderr_bytes": error_size}
        if timed_out:
            result["status"] = "timeout"
        elif code:
            result["status"] = "process_failure"
        elif error_size:
            result["status"] = "unexpected_stderr"
        elif size != expected_size:
            result["status"] = "wrong_output_size"
        else:
            stdout.seek(0)
            digest = hashlib.sha256()
            for chunk in iter(lambda: stdout.read(1024 * 1024), b""):
                digest.update(chunk)
            result["stdout_sha256"] = digest.hexdigest()
            result["status"] = "pass" if result["stdout_sha256"] == expected_hash else "wrong_output"
        if error_size:
            result["stderr_preview"] = stderr.read(1024).decode("utf-8", errors="replace")
        return result


def _percentile(ordered, fraction):
    position = (len(ordered) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def _speedup(times, variant, reference, seed, draws):
    # A sample is a paired block for one input. Resampling the ratio keeps both
    # candidate and reference in that same block throughout the bootstrap.
    ratios = {
        name: [ref / candidate for ref, candidate in zip(times[reference][name], values)]
        for name, values in times[variant].items()
    }
    medians = {name: statistics.median(values) for name, values in ratios.items()}
    rng = random.Random(seed)
    estimates = []
    for _ in range(draws):
        sampled = (statistics.median(rng.choices(values, k=len(values))) for values in ratios.values())
        estimates.append(statistics.geometric_mean(sampled))
    estimates.sort()
    return {"by_input": medians, "ratio": statistics.geometric_mean(medians.values()),
            "ci95": [_percentile(estimates, 0.025), _percentile(estimates, 0.975)]}


def run_timing(commands, inputs, out_dir, *, blocks=12, seed=81302, timeout_s=60,
               reference_labels=("O0", "O1", "O2", "O3"), bootstrap_draws=2000,
               cpu=None, scratch_parent=None):
    """Time label -> absolute argv with named (input, expected stdout) pairs.

    The caller supplies an isolated, resource-limited launch command for every
    variant. Each observation starts a fresh process. A timeout or invalid output
    disqualifies the variant and the raw log preserves its previous samples.
    Output paths are exclusive so a replay cannot mix measurements from two runs.
    """
    if not inputs or not commands or blocks < 1 or bootstrap_draws < 2 or timeout_s <= 0:
        raise ValueError("supply variants, inputs, positive blocks and timeout, and >=2 bootstrap draws")
    if any(not argv or isinstance(argv, str) for argv in commands.values()):
        raise ValueError("each variant needs a nonempty argument list")
    commands = {label: [os.fspath(arg) for arg in argv] for label, argv in commands.items()}
    out_dir = Path(out_dir)
    out_dir.mkdir(exist_ok=True, parents=True)
    if scratch_parent is None and Path("/dev/shm").is_dir():
        scratch_parent = "/dev/shm"
    rng = random.Random(seed)
    failures = {}
    times = {label: {name: [] for name in inputs} for label in commands}
    manifest = {}
    reports = {}
    # Opening the result log first ensures an interrupted run cannot be overwritten.
    with (out_dir / "samples.jsonl").open("x") as log, \
            tempfile.TemporaryDirectory(dir=scratch_parent) as temp_name, _pinned(cpu):
        scratch = Path(temp_name)
        for index, (name, (source, expected)) in enumerate(inputs.items()):
            source, expected = Path(source), Path(expected)
            # A corpus already staged in the memory filesystem can be reused.
            if scratch_parent and source.resolve().is_relative_to(Path(scratch_parent).resolve()):
                staged = source.resolve()
            else:
                staged = scratch / f"in-{index:02}"
                shutil.copyfile(source, staged)
            manifest[name] = {"input_bytes": staged.stat().st_size, "input_sha256": _hash_file(staged),
                              "output_bytes": expected.stat().st_size, "output_sha256": _hash_file(expected)}
            reports[name] = (staged, manifest[name]["output_bytes"], manifest[name]["output_sha256"])
        for number in range(-1, blocks):
            names = list(inputs)
            rng.shuffle(names)
            for name in names:
                order = list(commands)
                rng.shuffle(order)
                for position, label in enumerate(order):
                    if label in failures:
                        continue
                    marker = {"phase": "warmup" if number == -1 else "timed", "block": number,
                              "input": name, "position": position, "variant": label}
                    row = _invoke(commands[label], *reports[name], scratch, timeout_s, marker)
                    log.write(json.dumps(row, sort_keys=True) + "\n")
                    log.flush()
                    if row["status"] != "pass":
                        failures[label] = row
                    elif number >= 0:
                        times[label][name].append(row["elapsed_ns"])
    complete = [label for label in commands if label not in failures]
    summary = {
        "seed": seed, "blocks": blocks, "bootstrap_draws": bootstrap_draws,
        "timeout_s": timeout_s, "cpu": cpu, "scratch_parent": str(scratch_parent or tempfile.gettempdir()),
        "commands": commands, "inputs": manifest, "failures": failures,
        "median_ms": {label: {name: statistics.median(values) / 1e6
                              for name, values in times[label].items()} for label in complete},
        "speedups": {label: {ref: _speedup(times, label, ref, seed + 1, bootstrap_draws)
                             for ref in reference_labels if ref in complete} for label in complete},
    }
    with (out_dir / "timing.json").open("x") as output:
        json.dump(summary, output, sort_keys=True, indent=2)
        output.write("\n")
    return summary
