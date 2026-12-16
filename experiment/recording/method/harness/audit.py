"""Run native output checks, validate Memcheck XML and locate executed changes with Callgrind."""
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import xml.etree.ElementTree as ET

import native as runtime
from timing import _invoke


def native(exe, pair, scratch):
    with tempfile.TemporaryDirectory(dir=scratch) as temp:
        row = _invoke(runtime.launch(exe), pair[0], pair[1].stat().st_size, runtime.digest(pair[1]),
                      Path(temp), 50, {})
    return {**row, "passed": row["status"] == "pass"}


def trace_points(path, guest="/workload"):
    """Return executed instruction starts, excluding callee/branch association costs."""
    points = set()
    obj, pos, association = None, None, False
    headers = {}
    for line in path.read_text().splitlines():
        if line.startswith(("creator:", "cmd:", "positions:", "events:", "summary:", "totals:")):
            key, value = line.split(":", 1)
            headers[key] = value.strip()
        elif line.startswith("ob="):
            obj = line[3:]
        elif line.startswith(("calls=", "jump=", "jcnd=")):
            association = True
        elif line and line[0] in "*+-0123456789":
            position, _, count = line.split()
            if position[0] in "+-":
                if pos is None:
                    raise ValueError("Callgrind position has no base")
                pos += int(position, 0)
            elif position != "*":
                pos = int(position, 0)
            if not association and obj == guest and int(count) > 0:
                points.add(pos)
            association = False
    if (not headers.get("creator", "").startswith("callgrind-") or headers.get("cmd") != guest
            or headers.get("positions") != "instr line" or headers.get("events") != "Ir"
            or int(headers.get("totals", "0")) <= 0 or headers.get("summary") != headers["totals"]
            or not points):
        raise ValueError("incomplete or unexpected Callgrind profile")
    return points


def memcheck_report(path, guest="/workload"):
    root = ET.parse(path).getroot()
    if (root.tag != "valgrindoutput" or root.findtext("tool") != "memcheck"
            or root.findtext("args/argv/exe") != guest
            or [s.text for s in root.findall("status/state")] != ["RUNNING", "FINISHED"]
            or root.find("errorcounts") is None):
        raise ValueError("incomplete or unexpected Memcheck report")
    return [e.findtext("kind") for e in root.findall("error")]


def instrument(exe, pair, mode, trial):
    """Only the two pre-created report files are guest-writable on the host."""
    vg = Path(shutil.which("valgrind")).resolve()
    lib = next(p for p in (Path("/usr/libexec/valgrind"), Path("/usr/lib64/valgrind"),
                           Path("/usr/lib/x86_64-linux-gnu/valgrind"))
               if (p / "memcheck-amd64-linux").is_file())
    command = [
        "prlimit", "--as=8589934592", "--cpu=150", "--fsize=33554432", "--core=0", "--nproc=32",
        "--nofile=64", "--", "bwrap", "--unshare-all", "--die-with-parent", "--new-session",
        "--cap-drop", "ALL", "--clearenv", "--setenv", "LC_ALL", "C", "--setenv", "VALGRIND_LIB", str(lib),
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/work", "--chdir", "/work",
        *runtime.runtime_mounts(), "--ro-bind", str(vg), str(vg),
        "--ro-bind", str(lib), str(lib), "--ro-bind", str(exe.resolve()), "/workload", "--dir", "/evidence",
    ]
    for dest in ("/usr/lib/debug", "/usr/lib64/libgcc_s.so.1", "/usr/lib64/libc.so.6",
                 "/usr/lib64/ld-linux-x86-64.so.2", "/etc/ld.so.cache", "/usr/share/valgrind"):
        if Path(dest).exists():
            command += ["--ro-bind", str(Path(dest).resolve()), dest]
    if mode == "memcheck":
        name = "check.xml"
        options = ["--leak-check=no", "--error-exitcode=87", "--xml=yes", "--xml-file=/evidence/check.xml"]
    elif mode == "callgrind":
        name = "profile.callgrind"
        options = ["--dump-instr=yes", "--compress-strings=no", "--compress-pos=no", "--cache-sim=no",
                   "--branch-sim=no", "--callgrind-out-file=/evidence/profile.callgrind"]
    else:
        raise ValueError("unknown instrumentation tool")
    for output in ("valgrind.log", name):
        path = trial / output
        path.touch(exist_ok=False)
        command += ["--bind", str(path.resolve()), "/evidence/" + output]
    command += ["--remount-ro", "/", "--", str(vg), "--tool=" + mode, *options,
                "--log-file=/evidence/valgrind.log", "/workload"]
    row = _invoke(command, pair[0], pair[1].stat().st_size, runtime.digest(pair[1]), trial, 160, {})
    report = trial / name
    try:
        st = report.lstat()
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= 33554432:
            raise ValueError("missing or oversized instrumentation report")
        if mode == "memcheck":
            row["errors"] = memcheck_report(report)
        else:
            row["executed_instructions"] = len(trace_points(report))
        row["passed"] = row["status"] == "pass" and not row.get("errors")
    except (ValueError, OSError, ET.ParseError) as error:
        row.update(passed=False, diagnostic=str(error))
    runtime.dump(trial / "result.json", row)
    return row


def symbol(exe, name):
    listing = runtime.output("nm", "-S", "--defined-only", str(exe))
    matches = re.findall(r"^([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+[Tt]\s+" + re.escape(name) + "$",
                         listing, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError("missing or ambiguous text symbol: " + name)
    return tuple(int(value, 16) for value in matches[0])
ENV = {'PATH': os.defpath, 'LC_ALL': 'C'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def tool(*args):
    return subprocess.run(args, check=True, env=ENV, capture_output=True, timeout=45,
                          text=True).stdout


def layout(full, name):
    address, size = symbol(full, name)
    listing = tool('objdump', '-dzw', '-M', 'intel', '--no-show-raw-insn',
                   '--start-address='+str(address), '--stop-address='+str(address+size), full)
    offsets, signatures = [], []
    for line in listing.splitlines():
        match = re.fullmatch(r'\s*([a-f0-9]+):\s+(\S.*)', line)
        if match:
            pc, text = int(match[1], 16), match[2].lower()
            # Linked addresses/displacements can shift when an unrelated routine changes. Match
            # external named targets, erase absolute destinations of direct local branches, and
            # leave changed mnemonics/operands as conservative positive evidence. A target-only
            # local branch edit may therefore be inconclusive, never a correctness failure.
            text = re.sub(r'\b[0-9a-f]+\s+<([^>]+)>',
                          lambda m: '<local>' if m[1].split('+')[0] == name else '<'+m[1]+'>', text)
            if 'rip' in text:
                text = re.sub(r'\[rip(?:[+-]0x[0-9a-f]+)?\]', '[rip-relative]', text.partition('#')[0])
            offsets.append(pc-address)
            signatures.append(' '.join(text.split()))
    require(offsets and offsets[0] == 0 and len(offsets) == len(set(offsets)), f'cannot decode {name}')
    return address, offsets, signatures


def checked_execution(exe, pair, scratch):
    row = native(exe, pair, scratch)
    if row['status'] == 'launch_error' or row.get('stderr_preview', '').startswith(('bwrap:', 'prlimit:')):
        raise RuntimeError('sandbox launch failed: '+str(row))
    return row
