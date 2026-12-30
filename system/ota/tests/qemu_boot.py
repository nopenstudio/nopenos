#!/usr/bin/env python3
"""Test UEFI A/B boot counting and Magma health in real NopenOS QEMU guests.

The candidate is inserted into the disposable test image before boot. This is
the boot-only gate. The console-independent update-room gate is separate.
"""

import argparse
from contextlib import contextmanager
import gzip
import hashlib
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))
from disk_image import EFI_MIB, FIRST_MIB, MIB, SLOT_MIB, boot_entry
sys.path.insert(0, str(HERE.parents[3] / "tools"))
sys.path.insert(0, str(HERE.parents[3] / "tests"))
from mkinitramfs import write_archive
from nopenium_qemu import HEIGHT, Qmp, WIDTH, await_condition


def command(*args, **kwargs):
    return subprocess.run([str(value) for value in args], check=True, **kwargs)


def prepare(base, disk, kernel, initramfs, bad):
    command("cp", "--reflink=auto", "--sparse=always", base, disk)
    esp = f"{disk}@@{FIRST_MIB * MIB}"
    rootfs = initramfs
    if bad:
        rootfs = disk.with_suffix(".cpio.gz")
        shutil.copyfile(initramfs, rootfs)
        with rootfs.open("ab") as output:
            output.write(b"\0" * (-output.tell() % 4))
            with gzip.GzipFile(fileobj=output, mode="wb", mtime=0) as archive:
                write_archive(archive, [
                    ("sbin/nopenium-server", stat.S_IFREG | 0o644, b"update health fixture", 0, 0),
                    ("Magma/nopenium-server", stat.S_IFREG | 0o644, b"update health fixture", 0, 0),
                    ("TRAILER!!!", 0, b"", 0, 0),
                ])
    command("mcopy", "-o", "-i", esp, kernel, "::/nopen/b/vmlinuz-zen")
    command("mcopy", "-o", "-i", esp, rootfs, "::/nopen/b/initramfs")
    entry = disk.with_suffix(".conf")
    entry.write_text(boot_entry("B", "2.0.0", 2, ""), encoding="utf-8")
    command("mcopy", "-o", "-i", esp, entry, "::/loader/entries/nopen-b+2.conf")
    with disk.open("r+b") as file:
        file.seek((FIRST_MIB + EFI_MIB + SLOT_MIB) * MIB)
        from struct import pack
        file.write(pack("<8sQQ", b"NOPENIM1", kernel.stat().st_size, rootfs.stat().st_size))
        for component in (kernel, rootfs):
            with component.open("rb") as blob:
                shutil.copyfileobj(blob, file)


def await_log(process, serial, condition, description):
    limit = time.monotonic() + 240
    while time.monotonic() < limit and process.poll() is None:
        if serial.exists() and condition(serial.read_text(errors="replace")):
            return
        time.sleep(0.4)
    raise RuntimeError(f"Missing {description}; see {serial}")


@contextmanager
def guest(args, disk, label):
    serial = args.output / f"{label}-serial.log"
    vars_image = args.output / f"{label}-vars.fd"
    path = args.output / f"{label}.qmp"
    shutil.copyfile(args.ovmf_vars, vars_image)
    config = [
        args.qemu, "-L", args.qemu_roms, "-machine", "q35,accel=tcg", "-m", "2048",
        "-smp", "2", "-display", "none", "-nodefaults",
        "-serial", f"file:{serial}", "-qmp", f"unix:{path},server=on,wait=off",
        "-drive", f"if=pflash,format=raw,readonly=on,file={args.ovmf_code}",
        "-drive", f"if=pflash,format=raw,file={vars_image}",
        "-drive", f"if=virtio,format=raw,file={disk}",
        "-device", f"virtio-vga,xres={WIDTH},yres={HEIGHT}",
        "-device", "virtio-keyboard-pci", "-device", "virtio-mouse-pci",
        "-nic", "user,model=virtio-net-pci,restrict=on" if args.require_dhcp else "none",
    ]
    with (args.output / f"{label}-qemu.log").open("wb") as log:
        process = subprocess.Popen([str(value) for value in config], stderr=log)
        try:
            yield process, serial, path
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=25)
            path.unlink(missing_ok=True)


def add_task(qmp, process, serial, temporary):
    qmp.key("f1")
    cursor = [WIDTH // 2, HEIGHT // 2]

    def click(x, y):
        qmp.move(x - cursor[0], y - cursor[1])
        cursor[:] = x, y
        qmp.click()

    await_condition(lambda: qmp.pixel(temporary, 70, 38) != bytes.fromhex("0b0c10"),
                    "Nopenium launcher ready", process, timeout=45)
    area = (140, 92, 130, 37)
    menu_closed = qmp.region(temporary, *area)
    click(60, 45)
    await_condition(lambda: qmp.region(temporary, *area) != menu_closed,
                    "open applications menu", process)
    click(100, 160)
    await_log(process, serial, lambda s: "fullscreen Not Defteri ready" in s, "Not Defteri ready")
    def focus_notes():
        if "Notlar input focused" in serial.read_text(errors="replace"):
            return True
        click(178 * WIDTH // 1280, 350 * HEIGHT // 720)
        return False
    await_condition(focus_notes, "Not Defteri focus", process)
    for letter in "nopen":
        qmp.key(letter)
    click(190 * WIDTH // 1280, 445 * HEIGHT // 720)
    await_log(process, serial, lambda s: "events=1 text=nopen" in s, "NopenScript notes entry")
    qmp.key("esc")
    click((WIDTH - 744) // 2 + 65, HEIGHT - 52)


def note_bytes(disk, work):
    data = work / f"{disk.stem}-data-evidence.img"
    offset = (FIRST_MIB + EFI_MIB + 2 * SLOT_MIB) * MIB
    with disk.open("rb") as origin, data.open("wb") as output:
        origin.seek(offset)
        shutil.copyfileobj(origin, output)
    journal = subprocess.run(["e2fsck", "-p", str(data)], capture_output=True)
    if journal.returncode not in (0, 1, 2):
        raise RuntimeError(f"Cannot replay copied NOPEN_DATA journal: {journal.stderr!r} {journal.stdout!r}")
    result = command("debugfs", "-R", "cat /Kullanicilar/user-2100/notes.db", data, capture_output=True)
    data.unlink()
    if b"nopen" not in result.stdout:
        raise RuntimeError(f"Missing actual NOPEN_DATA user task: {result.stderr.decode(errors='replace')}")
    return result.stdout


def home_frame(qmp, process, output):
    temporary = output.with_suffix(".ppm")
    sidebar_sample_y = round(HEIGHT * 84 / 720 + 65)

    def ready():
        try:
            r, g, b = qmp.pixel(temporary, 257, sidebar_sample_y)
        except RuntimeError:
            return False
        return r > 95 and r > 2 * g and r > 2 * b

    try:
        await_condition(ready, "Ev selection highlight on the KMS scanout", process, timeout=120)
        qmp.screenshot(output)
    finally:
        temporary.unlink(missing_ok=True)


def slot_a_digest(disk):
    digest = hashlib.sha256()
    with disk.open("rb") as stream:
        stream.seek((FIRST_MIB + EFI_MIB) * MIB)
        for _ in range(SLOT_MIB):
            chunk = stream.read(MIB)
            if len(chunk) != MIB:
                raise RuntimeError("Truncated slot A")
            digest.update(chunk)
    return digest.hexdigest()


def check_entry(disk, filename):
    esp = f"{disk}@@{FIRST_MIB * MIB}"
    result = command("mtype", "-i", esp, f"::/loader/entries/{filename}",
                     capture_output=True, text=True)
    if "nopen.slot=B nopen.version=2.0.0" not in result.stdout:
        raise RuntimeError(f"EFI entry {filename} was empty or had the wrong version")


def booted_slots(serial):
    return re.findall(r"nopen-ota: mounted slot=([AB]) version=(\S+)",
                      serial.read_text(errors="replace"))


def boot_a(args, disk):
    with guest(args, disk, "initial-a") as (process, serial, path):
        await_log(process, serial, lambda s: "mounted slot=A version=1.0.0" in s, "Magma mounted NOPEN_DATA in A")
        if args.require_dhcp:
            await_log(process, serial, lambda s: "DHCP lease configured" in s, "guest Ethernet DHCP")
        await_log(process, serial, lambda s: "nopenium-orbit: surface=1" in s, "Nopenium Vulkan surface")
        with Qmp(path) as qmp:
            add_task(qmp, process, serial, args.output / "pixel.ppm")
            time.sleep(6)
            home_frame(qmp, process, args.output / "boot-a-home.png")
            qmp.call("quit")
    note = note_bytes(disk, args.output)
    print(f"PASS UEFI A v1 Magma/Nopenium boot and NOPEN_DATA task: {note!r}", flush=True)
    return note


def success(args, disk, note, a_digest):
    with guest(args, disk, "success-b") as (process, serial, path):
        await_log(process, serial, lambda s: "health commit slot=B version=2.0.0" in s, "B Magma/Nopenium health commit")
        with Qmp(path) as qmp:
            home_frame(qmp, process, args.output / "boot-b-home.png")
            qmp.call("system_reset")
            await_log(process, serial, lambda s: s.count("mounted slot=B version=2.0.0") == 2,
                      "B remains permanent after reboot")
            await_log(process, serial, lambda s: s.count("nopenium-orbit: surface=1") == 2,
                      "Nopenium on committed B")
            home_frame(qmp, process, args.output / "boot-b-second-home.png")
            qmp.call("quit")
    assert booted_slots(serial) == [("B", "2.0.0"), ("B", "2.0.0")]
    check_entry(disk, "nopen-b.conf")
    assert slot_a_digest(disk) == a_digest
    assert note_bytes(disk, args.output) == note
    print("PASS UEFI A → B v2, actual Vulkan/KMS health commit, permanent B, NOPEN_DATA task bytes unchanged", flush=True)


def fallback(args, disk, note, a_digest):
    with guest(args, disk, "rollback-a") as (process, serial, path):
        await_log(process, serial, lambda s: "mounted slot=A version=1.0.0" in s and
                  s.count("trial failed health check, restarting") == 2, "automatic A rollback after two B attempts")
        await_log(process, serial, lambda s: "nopenium-orbit: surface=1" in s, "Vulkan restored in A")
        with Qmp(path) as qmp:
            home_frame(qmp, process, args.output / "rollback-a-home.png")
            qmp.call("quit")
    assert booted_slots(serial) == [("B", "2.0.0"), ("B", "2.0.0"), ("A", "1.0.0")]
    check_entry(disk, "nopen-b+0-2.conf")
    assert slot_a_digest(disk) == a_digest
    assert note_bytes(disk, args.output) == note
    print("PASS UEFI B health failure ×2 → automatic A v1 rollback, NOPEN_DATA task bytes unchanged", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("qemu", "qemu-roms", "ovmf-code", "ovmf-vars", "vmlinuz", "initramfs", "disk", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--require-dhcp", action="store_true")
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    original = args.output / "initial.img"
    command("cp", "--reflink=auto", "--sparse=always", args.disk, original)
    program = args.output / "trial-b.img"
    failed = args.output / "trial-failed.img"
    note = boot_a(args, original)
    a_digest = slot_a_digest(original)
    prepare(original, program, args.vmlinuz, args.initramfs, False)
    prepare(original, failed, args.vmlinuz, args.initramfs, True)
    success(args, program, note, a_digest)
    fallback(args, failed, note, a_digest)
    print(f"PASS slot A partition identical in both cases; sha256={a_digest}", flush=True)
    for path in (original, program, failed, failed.with_suffix(".cpio.gz"), args.output / "pixel.ppm"):
        path.unlink()


if __name__ == "__main__":
    main()
