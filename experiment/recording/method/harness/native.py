"""Linux runtime identity, sandbox launcher and immutable artifact I/O."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys


def dump(path, value):
    pending = path.with_suffix(path.suffix + ".tmp")
    pending.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    pending.replace(path)


def load(path):
    return json.loads(path.read_text())


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for buf in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(buf)
    return h.hexdigest()


def output(*args):
    return subprocess.check_output(args, text=True, env={**os.environ, "LC_ALL": "C"})


def runtime_files():
    # Both paths are part of the frozen x86-64 glibc Linux ABI on the lab image.
    libc = next(p for p in (Path("/lib64/libc.so.6"), Path("/lib/x86_64-linux-gnu/libc.so.6"))
                if p.is_file())
    return [str(libc), "/lib64/ld-linux-x86-64.so.2"]


def runtime_mounts():
    libc, loader = runtime_files()
    # Keep the host loader's libc search path as well as the recorded Amazon Linux path.
    bindings = ["--ro-bind", libc, libc, "--ro-bind", loader, loader]
    if libc != "/lib64/libc.so.6":
        bindings.extend(["--ro-bind", libc, "/lib64/libc.so.6"])
    return bindings


def host(cpu):
    cpuinfo = Path("/proc/cpuinfo").read_text()
    syscpu = Path("/sys/devices/system/cpu")
    def read(path):
        return path.read_text().strip() if path.is_file() else None
    return {
        "cpu": re.search(r"^model name\s*: (.*)", cpuinfo, re.M)[1],
        "microcode": re.search(r"^microcode\s*: (.*)", cpuinfo, re.M)[1],
        "affinity_cpu": cpu, "online": read(syscpu / "online"),
        "siblings": read(syscpu / f"cpu{cpu}/topology/thread_siblings_list"),
        "governor": read(syscpu / f"cpu{cpu}/cpufreq/scaling_governor"),
        "turbo_disabled": read(syscpu / "intel_pstate/no_turbo"),
        "thermal_zones": sorted(str(p) for p in Path("/sys/class/thermal").glob("thermal_zone*")),
        "kernel": platform.release(), "os": Path("/etc/os-release").read_text(),
        "python": sys.version, "gcc": output("gcc", "--version").splitlines()[0],
        "binutils": output("strip", "--version").splitlines()[0],
        "valgrind": output("valgrind", "--version").strip(),
        "bwrap": output("bwrap", "--version").strip(), "libc": list(platform.libc_ver()),
        "runtime_sha256": {name: digest(Path(name)) for name in runtime_files()},
    }


def launch(binary):
    if os.geteuid() == 0:
        raise ValueError("use a regular lab account for the benchmark")
    return ["prlimit", "--as=268435456", "--cpu=45", "--fsize=67108864", "--core=0",
            "--nproc=32", "--nofile=32", "--", "bwrap", "--unshare-all", "--die-with-parent",
            "--new-session", "--cap-drop", "ALL", "--clearenv", "--setenv", "LC_ALL", "C",
            *runtime_mounts(),
            "--ro-bind", str(binary.resolve()), "/workload", "--remount-ro", "/",
            "--", "/workload"]


def elf_contract(binary):
    data = output("readelf", "-h", "-lW", "-dW", str(binary))
    needed = re.findall(r"\(NEEDED\).*\[(.*?)\]", data)
    stack = next((line for line in data.splitlines() if "GNU_STACK" in line), "")
    return {"elf64_pie": all(x in data for x in ("ELF64", "DYN", "X86-64")),
            "interpreter": "[Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]" in data,
            "only_libc": needed == ["libc.so.6"],
            "relro_now": "GNU_RELRO" in data and "BIND_NOW" in data,
            "nx_stack": bool(re.search(r"\sRW\s", stack)),
            "load_permissions": not any("W" in "".join(line.split()[6:-1]) and
                                        "E" in "".join(line.split()[6:-1]) for line in
                                        data.splitlines() if line.strip().startswith("LOAD")),
            "search_path": all(x not in data for x in ("(RPATH)", "(RUNPATH)", "(AUDIT)", "(FILTER)"))}


def paths(directory, name):
    return directory / (name + ".in"), directory / (name + ".out")
