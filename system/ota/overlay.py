#!/usr/bin/env python3
"""Append the OTA executable, trust material and storage drivers to a native initramfs."""

import argparse
import gzip
import lzma
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from mkinitramfs import write_archive


def modules(base, wanted):
    dependencies = {
        source: needed.split()
        for line in (base / "modules.dep").read_text().splitlines()
        for source, needed in [line.split(":", 1)]
    }
    normalized = {
        re.sub(r"\.ko(?:\.(?:xz|zst))?$", "", Path(source).name).replace("-", "_"): source
        for source in dependencies
    }
    builtins = {
        Path(source).stem.replace("-", "_")
        for source in (base / "modules.builtin").read_text().splitlines()
    }
    selected = {}

    def visit(source):
        if source not in selected:
            for dependency in dependencies[source]:
                visit(dependency)
            selected[source] = None

    for name, required in wanted:
        if name in normalized:
            visit(normalized[name])
        elif required and name not in builtins:
            raise ValueError(f"kernel module unavailable: {name}")
    for source in selected:
        path = base / source
        if path.suffix == ".xz":
            raw = lzma.decompress(path.read_bytes())
            name = path.name.removesuffix(".xz")
        elif path.suffix == ".zst":
            raw = subprocess.run(["zstd", "-dc", str(path)], check=True, capture_output=True).stdout
            name = path.name.removesuffix(".zst")
        else:
            raw = path.read_bytes()
            name = path.name
        yield name, raw


def pack(args):
    files = [
        ("sbin/nopen-ota", args.manager, 0o755),
        ("sbin/nopenruntime", args.runtime, 0o755),
        ("sbin/nopenium-server", args.server, 0o755),
        ("etc/nopenos/ota-ed25519.pem", args.public_key, 0o644),
        ("usr/share/nopenium/kabuk.app", args.kabuk, 0o644),
        ("usr/share/nopenium/kabuk-us.app", args.us, 0o644),
        ("etc/ssl/certs/ca-certificates.crt", args.ca_bundle, 0o644),
    ]
    directories = ["etc/ssl", "etc/ssl/certs", "usr/lib/nopenos", "usr/lib/nopenos/ota-modules"]
    entries = [(name, stat.S_IFDIR | 0o755, b"", 0, 0) for name in directories]
    entries.extend((name, stat.S_IFREG | mode, path.read_bytes(), 0, 0) for name, path, mode in files)
    entries.append(("sbin/nopen-ota-dhcp", stat.S_IFLNK | 0o777, b"nopen-ota", 0, 0))
    optional = ("virtio_blk", "virtio_net", "ahci", "nvme", "crc32c_generic", "nls_iso8859_1")
    filesystem = ("ext4", "nls_ascii", "nls_cp437", "nls_utf8", "vfat")
    wanted = [(name, False) for name in optional]
    wanted.extend((name, True) for name in (*filesystem, *args.module))
    for index, (name, data) in enumerate(modules(args.kernel_modules, wanted)):
        entries.append((f"usr/lib/nopenos/ota-modules/{index:04d}-{name}", stat.S_IFREG | 0o644, data, 0, 0))
    entries.append(("TRAILER!!!", 0, b"", 0, 0))
    with args.output.open("xb") as output, args.base.open("rb") as original:
        shutil.copyfileobj(original, output)
        output.write(b"\0" * (-output.tell() % 4))
        with gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as overlay:
            write_archive(overlay, entries)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("base", "manager", "runtime", "server", "public-key", "kabuk", "us",
                 "ca-bundle", "kernel-modules", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--module", action="append", default=[], help="additional module name, underscore form")
    pack(parser.parse_args())


if __name__ == "__main__":
    main()
