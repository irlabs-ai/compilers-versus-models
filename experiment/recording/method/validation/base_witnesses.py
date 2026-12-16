"""Confirm minimized deep-native witnesses on their timed ELF or byte-bound linked probe."""

import gzip
from binding import checked_offsets
from campaign import launch
from common import REG, digest, read, require, sha, target, native


def cases(run, work, arm):
    audit = run / "candidate-audit"
    summary = read(audit / "native-summary.json")
    for name in summary["fixed"]:
        folder = audit / work / name
        suite = read(folder / "audit.json")
        witness = suite["witnesses"].get(arm)
        if witness is None:
            continue
        key = "deep-" + name
        prefix = folder / ("witness-" + arm)
        yield key, suite, witness, prefix


def streams(witness, prefix):
    data = []
    for key in ("input", "expected"):
        meta = witness[key]
        stream = gzip.decompress((prefix / meta["file"]).read_bytes())
        require(
            sha(stream) == meta["sha256"] and len(stream) == meta["bytes"],
            "minimized input/output digest",
        )
        data.append(stream)
    return data


def subject(run, work, label, suite):
    exe, full, obj = target(run, label)
    if suite["kind"] in ("probe", "color"):
        exe = run / "candidate-audit" / work / "probes" / label
        checked_offsets(obj, full, exe, read(REG / "workloads" / work / "spec.json")["symbol"])
    require(digest(exe) == suite["executables"][label], "deep native witness target")
    return exe


def confirm(run, work, arm, out):
    records = {}
    for key, suite, witness, prefix in cases(run, work, arm):
        data, gold = streams(witness, prefix)
        row = {}
        records[key] = row
        for label in ("O0", "O3", arm):
            exe = subject(run, work, label, suite)
            trials = []
            for _ in range(2 if label == arm else 1):
                actual, obs = launch(exe, data)
                (out / ("output-" + sha(actual))).write_bytes(actual)
                trials.append(obs)
            row[label] = trials
    native.dump(out / "deep-repeats.json", records)


def confirmed(run, work, arm, out):
    path = out / "deep-repeats.json"
    rows = read(path) if path.exists() else {}
    keys = []
    for key, suite, witness, prefix in cases(run, work, arm):
        if key not in rows:
            continue
        data, gold = streams(witness, prefix)
        trials = rows[key]
        require(set(trials) == {"O0", "O3", arm}, "witness controls")
        for label, records in trials.items():
            subject(run, work, label, suite)
            require(len(records) == (2 if label == arm else 1), "witness repetitions")
            for obs in records:
                require(
                    digest(out / ("output-" + obs["stdout_sha256"])) == obs["stdout_sha256"],
                    "changed witness output",
                )
        clean = all(r["exit"] == 0 and not r["stderr"] for group in trials.values() for r in group)
        ref = sha(gold)
        x, y = trials[arm]
        if (
            clean
            and trials["O0"][0]["stdout_sha256"] == trials["O3"][0]["stdout_sha256"] == ref
            and x["stdout_sha256"] == y["stdout_sha256"] != ref
        ):
            keys.append(key)
    return keys
