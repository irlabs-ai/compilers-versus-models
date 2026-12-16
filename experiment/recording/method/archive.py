"""Read the campaign's original lab packets without running any archived executable."""

from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import shutil
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(str(message))


def unpack(packet, dest, name):
    with tarfile.open(packet) as tar:
        for entry in tar:
            path = Path(entry.name)
            require(
                path.parts
                and path.parts[0] == name
                and ".." not in path.parts
                and not path.is_absolute(),
                "unexpected archive path",
            )
            out = dest / path
            if entry.isdir():
                out.mkdir(exist_ok=True, parents=True)
                continue
            require(
                entry.isfile() and not out.exists(), f"duplicate or nonregular archive entry {path}"
            )
            out.parent.mkdir(exist_ok=True, parents=True)
            with out.open("xb") as target, tar.extractfile(entry) as source:
                shutil.copyfileobj(source, target)
            out.chmod(0o700 if entry.mode & 0o111 else 0o600)
