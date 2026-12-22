#!/usr/bin/env python3

import argparse
import gzip
import stat
import tempfile
from pathlib import Path


def write_archive(output, entries):
    for inode, (name, mode, data, rmajor, rminor) in enumerate(entries, 1):
        name_bytes = name.encode("ascii") + b"\0"
        fields = (
            inode, mode, 0, 0, 2 if stat.S_ISDIR(mode) else 1,
            0, len(data), 0, 0, rmajor, rminor, len(name_bytes), 0,
        )
        header = ("070701" + "".join(f"{value:08x}" for value in fields)).encode("ascii")
        output.write(header)
        output.write(name_bytes)
        output.write(b"\0" * (-(len(header) + len(name_bytes)) % 4))
        output.write(data)
        output.write(b"\0" * (-len(data) % 4))


def build_image(destination, runtime, ctl, boot_app=None):
    directories = ("dev", "proc", "sys", "run", "etc", "etc/nopenos", "sbin", "bin")
    entries = [(name, stat.S_IFDIR | 0o755, b"", 0, 0) for name in directories]
    entries.extend([
        ("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
        ("init", stat.S_IFLNK | 0o777, b"sbin/nopenruntime", 0, 0),
        ("sbin/nopenruntime", stat.S_IFREG | 0o755, runtime.read_bytes(), 0, 0),
        ("bin/nopenctl", stat.S_IFREG | 0o755, ctl.read_bytes(), 0, 0),
    ])
    if boot_app is not None:
        entries.append(("etc/nopenos/boot.app", stat.S_IFREG | 0o644, boot_app.read_bytes(), 0, 0))
    entries.append(("TRAILER!!!", 0, b"", 0, 0))

    with tempfile.TemporaryDirectory(dir=destination.parent) as folder:
        temporary = Path(folder) / "initramfs.cpio.gz"
        with temporary.open("wb") as archive:
            with gzip.GzipFile(filename="", mode="wb", fileobj=archive, mtime=0) as contents:
                write_archive(contents, entries)
        temporary.replace(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build a rootless NopenOS initramfs")
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--ctl", type=Path, required=True)
    parser.add_argument("--boot-app")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build_image(args.output, args.runtime, args.ctl, Path(args.boot_app) if args.boot_app else None)
