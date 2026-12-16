"""Render the two registered inputs and bind each draw to its public interface."""

import re
from pathlib import Path

import assembly
import native

CONDITIONS = ("bare", "production")
HISTORICAL = tuple(f"{model}-{draw}" for draw in (1, 2, 3) for model in ("terra", "sol"))
SLOTS = tuple(f"{model}-{condition}-{draw}" for draw in (1, 2, 3)
              for condition in CONDITIONS for model in ("terra", "sol"))
SYSTEM = ('Return exactly one JSON object with a nonempty string "reason" and a "functions" '
          'object mapping the entry label to its complete GNU Intel assembly. Return the JSON '
          'directly, without code fences.\n')


def slots(run):
    return SLOTS if (run / "build/bare-input.txt").is_file() else HISTORICAL


def condition(arm):
    return arm.split("-")[1] if arm in SLOTS else None


def fixture_slot(arm):
    return "-".join((arm.split("-")[0], arm.split("-")[-1]))


def aliases(spec):
    # Preserve library ABI imports. Give workload-private callees opaque linkable labels.
    names = [n for n in spec.get("model_symbols", []) if n != "memcpy"]
    return {spec["symbol"]: "fn", **{n: f"ext{i}" for i, n in enumerate(names)}}


def interface(run, spec, arm):
    kind = condition(arm)
    short = kind == "bare"
    return (run / "build/instructions.txt",
            run / "build" / (f"{kind}-input.txt" if kind else "model-input.txt"),
            "fn" if short else spec["symbol"], "routine" if short else spec["name"])


def listing(build, level, symbol):
    elf, obj = build / (level + ".full"), build / (level + ".target.o")
    addr, size = assembly.symbols(elf)[symbol]
    code = assembly.run(["objdump", "-dw", "-M", "intel", "--no-show-raw-insn",
                         "--start-address=" + str(addr), "--stop-address=" + str(addr + size), elf])
    relocs = assembly.run(["objdump", "-r", obj]).split("file format elf64-x86-64", 1)[1]
    sections = assembly.run(["objdump", "-h", obj])
    data = []
    for name in re.findall(r"^\s*\d+\s+(\.rodata[\w.]*)\s", sections, re.M):
        data.append(assembly.run(["objdump", "-s", "-j", name, obj]).split("file format elf64-x86-64", 1)[1].strip())
    return "\n\n".join([code.split("Disassembly of section .text:", 1)[1].strip(), relocs.strip(), *data]).strip()


def project_source(folder, flags):
    # Retain the preprocessed project definitions even when target.c wraps an upstream include.
    text = assembly.run(["gcc", *flags, "-O0", "-E", folder / "target.c"])
    selected, output = False, []
    for line in text.splitlines():
        marker = re.match(r'^# \d+ "([^"]+)"', line)
        if marker:
            path = Path(marker[1])
            selected = folder in path.parents
        elif selected and line.strip():
            output.append(line)
    if not output:
        raise ValueError("missing preprocessed target source")
    return "\n".join(output)


def render(kind, spec, machine, *, instructions=(), source=None, optimized=None, cpu=None, flags=()):
    bare = kind == "bare"
    name = "fn" if bare else spec["symbol"]
    grammar = (
        "Optimize this routine for speed while preserving its observable behavior. "
        "System V AMD64 Linux, generic x86-64 baseline. "
        + ("Scalar integer instructions only. " if spec.get("isa") == "scalar" else "")
        + f"Use {name} as the entry label. Use GNU Intel syntax, one instruction per line and .Lname local labels. "
        "Use direct named branches or calls. Numeric read-only tables may use .section .rodata, "
        ".byte/.word/.short/.long/.quad and .p2align 0..6. Switch back with .text. "
        "Use # for comments. No macros or file inclusion. Optional standard .cfi_ directives."
    )
    if bare:
        return grammar + "\n\n" + assembly.neutralize(machine, aliases(spec)) + "\n"
    if kind != "production":
        raise ValueError(kind)
    return "\n\n".join([
        grammar, spec["contract"],
        f"Optimize elapsed time with the fixed -O2 driver. The three traffic families "
        f"({', '.join(spec['mixes'])}) carry equal weight. Deployment CPU: {cpu}. "
        f"Preserve generic x86-64 compatibility. Target compilation flags: {' '.join(flags)}.",
        "Permitted external symbols: " + ", ".join(spec.get("model_symbols", []) + ["__stack_chk_fail"]),
        "Permitted instruction spellings: " + " ".join(sorted(instructions)),
        "Starting GCC -O0 listing, object relocations and constants:\n" + machine,
        "Preprocessed target C, including project definitions:\n" + source,
        "GCC -O3 comparison listing, object relocations and constants:\n" + optimized,
    ]) + "\n"
