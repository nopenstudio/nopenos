#!/usr/bin/env python3
"""Create the NopenOS image and signed release metadata using an offline key."""

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

IMAGE_HEADER = struct.Struct("<8sQQ")
IMAGE_MAGIC = b"NOPENIM1"
IMAGE_LIMIT = 224 * 1024 * 1024
RELEASE = "https://github.com/nopenstudio/nopenos/releases/download"
CHANNELS = {"kararlı": "ota-stable", "geliştirme": "ota-development"}


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def pack(path, kernel, initramfs):
    kernel_bytes = kernel.stat().st_size
    initramfs_bytes = initramfs.stat().st_size
    with kernel.open("rb") as header:
        if header.read(2) != b"MZ":
            raise ValueError("The kernel must have a UEFI entry point")
    if not kernel_bytes or not initramfs_bytes or kernel_bytes + initramfs_bytes + IMAGE_HEADER.size > IMAGE_LIMIT:
        raise ValueError("The kernel and initramfs do not fit the OTA image limit")
    with path.open("xb") as output:
        output.write(IMAGE_HEADER.pack(IMAGE_MAGIC, kernel_bytes, initramfs_bytes))
        for source in (kernel, initramfs):
            with source.open("rb") as stream:
                shutil.copyfileobj(stream, output, 1024 * 1024)


def sign(manifest, key_path, directory):
    message = "NOPENOS-OTA-1\n" + "\n".join(
        str(manifest[name]) for name in (
            "sürüm", "kanal", "yayın tarihi", "commit", "boyut", "sha256", "paket adresi", "değişiklik notları"
        )
    )
    with tempfile.TemporaryDirectory(dir=directory, prefix=".imza-") as folder:
        sign_input = Path(folder) / "manifest"
        sign_input.write_bytes(message.encode())
        signature = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key_path), "-in", str(sign_input)],
            check=True, capture_output=True
        ).stdout
    if len(signature) != 64:
        raise ValueError("An Ed25519 key is required")
    return signature.hex()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vmlinuz", type=Path, required=True)
    parser.add_argument("--initramfs", type=Path, required=True)
    parser.add_argument("--notes", type=Path, required=True)
    parser.add_argument("--signing-key", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--channel", choices=CHANNELS, required=True)
    parser.add_argument("--published", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    if not re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", args.version, re.ASCII):
        parser.error("version must be MAJOR.MINOR.PATCH")
    if any(int(part) > 0xffffffff for part in args.version.split(".")):
        parser.error("version component is too large")
    date = datetime.datetime.strptime(args.published, "%Y-%m-%dT%H:%M:%SZ")
    if date.strftime("%Y-%m-%dT%H:%M:%SZ") != args.published:
        parser.error("published must use UTC with a Z suffix")
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        parser.error("commit must be the full lowercase SHA")
    notes = args.notes.read_text(encoding="utf-8")
    if len(notes.encode()) > 8192 or "\0" in notes:
        parser.error("notes exceed the manifest limit")

    args.output.mkdir(parents=True, exist_ok=True)
    if any(args.output.iterdir()):
        parser.error("output must be an empty directory")
    package = args.output / f"nopenos-{args.version}-x86_64.nimg"
    pack(package, args.vmlinuz, args.initramfs)
    manifest = {
        "sürüm": args.version, "kanal": args.channel, "yayın tarihi": args.published,
        "commit": args.commit, "boyut": package.stat().st_size, "sha256": digest(package),
        "paket adresi": f"{RELEASE}/{CHANNELS[args.channel]}/{package.name}", "değişiklik notları": notes,
    }
    manifest["imza"] = sign(manifest, args.signing_key, args.output)
    metadata = args.output / "nopenos-update-manifest.json"
    serialized = json.dumps(manifest, ensure_ascii=False, separators=(",", ":")) + "\n"
    if len(serialized.encode()) > 16 * 1024:
        parser.error("serialized manifest exceeds the HTTP client limit")
    metadata.write_text(serialized, encoding="utf-8")
    (args.output / "SHA256SUMS.txt").write_text(
        "".join(f"{digest(file)}  {file.name}\n" for file in (package, metadata)), encoding="ascii")


if __name__ == "__main__":
    main()
