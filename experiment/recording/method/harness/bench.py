"""Build the fixed driver and target at each optimization level, and freeze one model prompt."""
import json
from pathlib import Path
import random
import re
import statistics
import tempfile
import time

import native
import assembly as gas
import prompts
FLAGS = ["-std=gnu11", "-march=x86-64", "-mtune=generic", "-fPIE", "-fno-lto",
         "-fstack-protector-strong", "-fasynchronous-unwind-tables"]
LEVELS = ("O0", "O1", "O2", "O3")
MODELS = prompts.HISTORICAL
BLOCKS = 24
SEEDS = {"screen": 0x635041, "holdout": 0x635042}
INTEGER = gas.SCALAR_OPS | set("cdqe cdq cqo cwde cwd clc stc cmc btr btc bts cbw".split())
FLOAT = set("""movss movsd movapd movupd movaps movups movlpd movhpd movhlps movlhps
    addss addsd addps addpd subss subsd subps subpd mulss mulsd mulps mulpd
    divss divsd divps divpd minss minsd maxss maxsd sqrtss sqrtsd
    comiss comisd ucomiss ucomisd andnps andnpd stmxcsr ldmxcsr
    cvtsi2ss cvtsi2sd cvttss2si cvttsd2si cvtss2sd cvtsd2ss
    movmskpd movmskps pxor pand pandn por pmovmskb movq movd""".split())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def save(path, data):
    native.dump(path, data)


def source_hashes(folder):
    hashes = {}
    for path in sorted(folder.rglob("*")):
        relative = path.relative_to(folder)
        if (path.is_file() and relative.parts[0] != "controls" and path.suffix != ".pyc"
                and "__pycache__" not in relative.parts and not any(p.startswith(".") for p in relative.parts)):
            hashes[relative.as_posix()] = native.digest(path)
    return hashes


def permitted(spec):
    return INTEGER if spec.get("isa") == "scalar" else INTEGER | gas.OPS_ALLOWED | FLOAT


def compile_one(src, dest, level, spec, restricted=False):
    flags = gas.SCALAR_FLAGS if restricted and spec.get("isa") == "scalar" else []
    gas.run(["gcc", *FLAGS, *spec.get("cflags", []), *flags, "-" + level, "-c", src, "-o", dest])


def link(objects, out, spec):
    gas.run(["gcc", *gas.LDFLAGS, "-Wl,-Map," + str(out) + ".map", *objects, *spec.get("ldflags", []), "-o", str(out) + ".full"])
    gas.run(["strip", "--strip-all", "-o", out, str(out) + ".full"])


def clean_build(folder, out, level, spec, restricted=False):
    start = time.monotonic()
    fixed = []
    for name in ("driver", "support"):
        src = folder / (name + ".c")
        if name == "driver" or src.exists():
            obj = out.parent / (name + ".o")
            compile_one(src, obj, "O2", spec)
            fixed.append(obj)
    compile_one(folder / "target.c", out.parent / "target.o", level, spec, restricted)
    link([*fixed, out.parent / "target.o"], out, spec)
    return time.monotonic() - start


def build(folder, run, spec, cpu):
    dest = run / "build"
    gas.fresh(dest)
    rows = {name: [] for name in LEVELS}
    roster = list(LEVELS) * 5
    if spec.get("isa") == "scalar":
        roster.extend(["O3.scoped"] * 5)
    random.Random(16721).shuffle(roster)
    fixed = [n + ".o" for n in ("driver", "support") if (folder / (n + ".c")).exists()]
    for label in roster:
        level = label.split(".")[0]
        with tempfile.TemporaryDirectory(dir=dest) as tmp:
            out = Path(tmp) / label
            elapsed = clean_build(folder, out, level, spec, restricted=label == "O3.scoped")
            same = dest / label
            if same.exists():
                require(native.digest(same) == native.digest(out), "clean build produced a different ELF")
            else:
                for suffix in ("", ".full", ".map"):
                    Path(str(out) + suffix).replace(dest / (label + suffix))
                (out.parent / "target.o").replace(dest / (label + ".target.o"))
            for name in fixed:
                obj = out.parent / name
                if (dest / name).exists():
                    require(native.digest(obj) == native.digest(dest / name), "immutable object changed")
                else:
                    obj.replace(dest / name)
            rows.setdefault(label, []).append(elapsed)
    symbol = spec["symbol"]
    start = time.monotonic()
    flags = [*FLAGS, *spec.get("cflags", [])]
    machine = prompts.listing(dest, "O0", symbol)
    bare = prompts.render("bare", spec, machine)
    (dest / "bare-input.txt").write_text(bare)
    bare_seconds = time.monotonic() - start
    production_start = time.monotonic()
    production = prompts.render("production", spec, machine, instructions=permitted(spec),
                               source=prompts.project_source(folder, flags),
                               optimized=prompts.listing(dest, "O3", symbol),
                               cpu=native.host(cpu)["cpu"], flags=flags)
    (dest / "production-input.txt").write_text(production)
    (dest / "instructions.txt").write_text(prompts.SYSTEM)
    listing_seconds = bare_seconds + time.monotonic() - production_start
    hashes = {p.name: native.digest(p) for p in dest.iterdir() if p.is_file()}
    report = {"workload": spec["name"], "symbol": symbol, "cpu": cpu, "flags": FLAGS,
              "ldflags": gas.LDFLAGS + spec.get("ldflags", []), "spec": spec, "fixed": fixed,
              "gcc": gas.run(["gcc", "--version"]).splitlines()[0], "seconds": rows,
              "median_seconds": {k: statistics.median(v) for k, v in rows.items()},
              "listing_seconds": listing_seconds, "prompt_seconds": {"bare": bare_seconds, "production": listing_seconds}, "sha256": hashes, "sources": source_hashes(folder)}
    save(dest / "manifest.json", report)
    return {"workload": spec["name"], "built": list(rows), "gcc_O3_seconds": report["median_seconds"]["O3"]}
