#!/usr/bin/env python3
"""Build the initial x86-64 GPT disk image as an unprivileged regular file."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

SECTOR = 512
MIB = 1024 * 1024
EFI_MIB = 512
SLOT_MIB = 224
FIRST_MIB = 1
DATA_START = FIRST_MIB + EFI_MIB + SLOT_MIB * 2


def append_partition(output, source, offset):
    output.seek(offset)
    with source.open("rb") as data:
        while chunk := data.read(MIB):
            if chunk.count(0) == len(chunk):
                output.seek(len(chunk), os.SEEK_CUR)
            else:
                output.write(chunk)


def boot_entry(slot, version, order, flags):
    name = slot.lower()
    return (f"title NopenOS {version} · Yuva {slot}\n"
            f"sort-key nopenos\nversion {order:016d}\n"
            f"linux /nopen/{name}/vmlinuz-zen\ninitrd /nopen/{name}/initramfs\n"
            f"options console=tty0 console=ttyS0,115200 panic=3 oops=panic "
            f"nopen.ota=1 nopen.slot={slot} nopen.version={version} nopenium=orbit {flags}\n")


def image(args):
    efi_start = FIRST_MIB * MIB // SECTOR
    first_slot = efi_start + EFI_MIB * MIB // SECTOR
    second_slot = first_slot + SLOT_MIB * MIB // SECTOR
    data_start = DATA_START * MIB // SECTOR
    total_sectors = args.bytes // SECTOR
    if args.bytes % SECTOR or total_sectors - data_start < (128 * MIB // SECTOR) + 2048:
        raise ValueError("Target size must be sector-aligned and leave at least 128 MiB for data")

    with tempfile.TemporaryDirectory(dir=args.output.parent, prefix=".nopen-disk-") as folder:
        work = Path(folder)
        esp_tree = work / "esp-tree"
        for leaf in ("EFI/BOOT", "loader/entries", "nopen/a", "nopen/b"):
            (esp_tree / leaf).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(args.boot_efi, esp_tree / "EFI/BOOT/BOOTX64.EFI")
        shutil.copyfile(args.vmlinuz, esp_tree / "nopen/a/vmlinuz-zen")
        shutil.copyfile(args.initramfs, esp_tree / "nopen/a/initramfs")
        (esp_tree / "loader/loader.conf").write_text(
            "default nopen-*\ntimeout 0\neditor no\nauto-entries no\nauto-firmware no\n",
            encoding="ascii")
        entries = esp_tree / "loader/entries"
        (entries / "nopen-a.conf").write_text(boot_entry("A", args.version, 1, ""), encoding="utf-8")

        esp = work / "esp.img"
        with esp.open("wb") as empty:
            empty.truncate(EFI_MIB * MIB)
        subprocess.run(["mkfs.fat", "-F", "32", "-n", "NOPEN_EFI", str(esp)], check=True)
        subprocess.run(["mcopy", "-i", str(esp), "-s", *map(str, sorted(esp_tree.iterdir())), "::"], check=True)

        data = work / "data.img"
        partition_end = (total_sectors - 33) // 2048 * 2048 - 1
        fs_size = (partition_end - data_start + 1) * SECTOR
        with data.open("wb") as empty:
            empty.truncate(fs_size)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-L", "NOPEN_DATA", "-m", "0",
                        "-E", "lazy_itable_init=0,lazy_journal_init=0", str(data)], check=True)

        provisional = work / "disk.img"
        with provisional.open("wb") as output:
            output.truncate(args.bytes)
        command = ["sgdisk", "--clear"]
        for index, (start, end, kind, name) in enumerate(
            ((efi_start, first_slot - 1, "ef00", "NOPEN_EFI"),
             (first_slot, second_slot - 1, "8300", "NOPEN_A"),
             (second_slot, data_start - 1, "8300", "NOPEN_B"),
             (data_start, partition_end, "8300", "NOPEN_DATA")), 1
        ):
            command.extend([f"--new={index}:{start}:{end}", f"--typecode={index}:{kind}",
                            f"--change-name={index}:{name}"])
        subprocess.run([*command, str(provisional)], check=True)
        subprocess.run(["sgdisk", "--verify", str(provisional)], check=True)
        with provisional.open("r+b") as output:
            append_partition(output, esp, efi_start * SECTOR)
            append_partition(output, data, data_start * SECTOR)
            if args.slot_image.stat().st_size > SLOT_MIB * MIB:
                raise ValueError("Initial slot image exceeds its partition")
            append_partition(output, args.slot_image, first_slot * SECTOR)
            output.flush()
            os.fsync(output.fileno())
        # Hard linking fails rather than overwriting an existing output image.
        os.link(provisional, args.output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--bytes", type=int, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--vmlinuz", type=Path, required=True)
    parser.add_argument("--initramfs", type=Path, required=True)
    parser.add_argument("--slot-image", type=Path, required=True)
    parser.add_argument("--boot-efi", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]{1,10}(\.[0-9]{1,10}){2}", args.version):
        parser.error("version must be MAJOR.MINOR.PATCH")
    if args.output.exists():
        parser.error("output already exists")
    image(args)


if __name__ == "__main__":
    main()
