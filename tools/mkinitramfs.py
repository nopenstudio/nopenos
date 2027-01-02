#!/usr/bin/env python3

import argparse
import gzip
import stat
import tempfile
from pathlib import Path


def write_archive(output, entries):
    for inode, (name, mode, data, rmajor, rminor) in enumerate(entries, 1):
        name_bytes = name.encode("utf-8") + b"\0"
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


import platform


def render_os_release(version="0.1.0"):
    return (
        'NAME="Nopenium"\n'
        'ID=nopenium\n'
        f'VERSION_ID="{version}"\n'
        f'PRETTY_NAME="Nopenium {version}"\n'
        'HOME_URL="https://nopenstudio.net"\n'
        'NOPEN_API_NAME="NopenOS"\n'
        'NOPEN_API_VERSION="4.0"\n'
        'NOPEN_API_ABI=1\n'
        'NOPEN_API_PROVIDERS=20\n'
        'NOPEN_API_VERBS=273\n'
    ).encode("utf-8")


def render_browser_identity(version="0.1.0", arch=None):
    machine = arch or platform.machine() or "x86_64"
    return (
        "# Nopenium Tarayıcı ve WebView Platform Kimliği (/etc/nopenium/browser-identity.conf)\n"
        "platform=Nopenium\n"
        f"platform_version={version}\n"
        f"architecture={machine}\n"
        "product_token=AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\n"
        "compat_linux=false\n"
    ).encode("utf-8")


def build_image(destination, runtime, ctl, boot_app=None, overlay=None, os_version="0.1.0", arch=None):
    directories = ("dev", "proc", "sys", "run", "etc", "etc/nopenos", "etc/nopenium",
                   "usr", "usr/lib", "sbin", "bin", "Cekirdek", "Magma", "Kabuk")
    entries = [(name, stat.S_IFDIR | 0o755, b"", 0, 0) for name in directories]
    os_release = render_os_release(os_version)
    browser_conf = render_browser_identity(os_version, arch)
    entries.extend([
        ("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
        ("init", stat.S_IFLNK | 0o777, b"Magma/nopenruntime", 0, 0),
        ("sbin/nopenruntime", stat.S_IFLNK | 0o777, b"/Magma/nopenruntime", 0, 0),
        ("bin/nopenctl", stat.S_IFLNK | 0o777, b"/Cekirdek/nopenctl", 0, 0),
        ("Magma/nopenruntime", stat.S_IFREG | 0o755, runtime.read_bytes(), 0, 0),
        ("Cekirdek/nopenctl", stat.S_IFREG | 0o755, ctl.read_bytes(), 0, 0),
        ("etc/group", stat.S_IFREG | 0o644, b"root:x:0:\nmagma:x:2099:\n", 0, 0),
        ("etc/os-release", stat.S_IFREG | 0o444, os_release, 0, 0),
        ("usr/lib/os-release", stat.S_IFREG | 0o444, os_release, 0, 0),
        ("etc/nopenium/browser-identity.conf", stat.S_IFREG | 0o444, browser_conf, 0, 0),
    ])
    if boot_app is not None:
        entries.append(("Magma/boot.app", stat.S_IFREG | 0o644, boot_app.read_bytes(), 0, 0))
    if overlay is not None:
        if not overlay.is_dir():
            raise ValueError("Nopenium overlay must be a directory")
        base = {entry[0]: entry[1] for entry in entries}
        for source in sorted(overlay.rglob("*")):
            name = source.relative_to(overlay).as_posix()
            mode = source.lstat().st_mode
            if name in base:
                if stat.S_ISDIR(mode) and stat.S_ISDIR(base[name]):
                    continue
                raise ValueError(f"overlay would replace a boot entry: {name}")
            if name == "TRAILER!!!" or name.split("/", 1)[0] in {"dev", "proc", "sys", "run"}:
                raise ValueError(f"reserved overlay path: {name}")
            if stat.S_ISDIR(mode):
                entries.append((name, stat.S_IFDIR | 0o755, b"", 0, 0))
            elif stat.S_ISREG(mode):
                permissions = 0o755 if mode & 0o111 else 0o644 if mode & 0o222 else 0o444
                entries.append((name, stat.S_IFREG | permissions, source.read_bytes(), 0, 0))
            else:
                raise ValueError(f"overlay accepts only directories and regular files: {name}")
    entries.append(("TRAILER!!!", 0, b"", 0, 0))

    with tempfile.TemporaryDirectory(dir=destination.parent) as folder:
        temporary = Path(folder) / "initramfs.cpio.gz"
        with temporary.open("wb") as archive:
            with gzip.GzipFile(filename="", mode="wb", fileobj=archive, mtime=0) as contents:
                write_archive(contents, entries)
        temporary.replace(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build a rootless Nopenium initramfs (NopenOS API)")
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--ctl", type=Path, required=True)
    parser.add_argument("--boot-app")
    parser.add_argument("--overlay", type=Path)
    parser.add_argument("--os-version", default="0.1.0")
    parser.add_argument("--arch", default=None)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build_image(args.output, args.runtime, args.ctl,
                Path(args.boot_app) if args.boot_app else None,
                args.overlay, os_version=args.os_version, arch=args.arch)
