#!/usr/bin/env python3
"""Boot the native image, drive VirtIO input and verify the KMS scanout."""

import argparse
import json
import socket
import subprocess
import time
from pathlib import Path


class Qmp:
    def __init__(self, path):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(15)
        self.socket.connect(str(path))
        self.stream = self.socket.makefile("rwb")
        self.read()
        self.call("qmp_capabilities")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.stream.close()
        self.socket.close()

    def read(self):
        line = self.stream.readline()
        if not line:
            raise RuntimeError("QMP closed")
        return json.loads(line)

    def call(self, command, **arguments):
        self.stream.write(json.dumps({"execute": command, "arguments": arguments}).encode() + b"\n")
        self.stream.flush()
        while True:
            result = self.read()
            if "error" in result:
                raise RuntimeError(result)
            if "return" in result:
                return result["return"]

    def move(self, x, y):
        self.call("input-send-event", events=[
            {"type": "rel", "data": {"axis": "x", "value": x}},
            {"type": "rel", "data": {"axis": "y", "value": y}},
        ])

    def click(self):
        for down in (True, False):
            self.call("input-send-event", events=[
                {"type": "btn", "data": {"button": "left", "down": down}}
            ])
            time.sleep(.1)

    def key(self, *keys):
        self.call("send-key", keys=[{"type": "qcode", "data": key} for key in keys], **{"hold-time": 55})
        time.sleep(.13)

    def pixel(self, destination, x, y):
        return self.region(destination, x, y, 1, 1)

    def region(self, destination, x, y, columns, rows):
        self.call("screendump", filename=str(destination), format="ppm")
        with destination.open("rb") as file:
            if file.readline().strip() != b"P6":
                raise RuntimeError("invalid screendump")
            dimensions = file.readline()
            while dimensions.startswith(b"#"):
                dimensions = file.readline()
            width, height = map(int, dimensions.split())
            if file.readline().strip() != b"255" or not (0 <= x <= width-columns and 0 <= y <= height-rows):
                raise RuntimeError("unexpected scanout geometry")
            pixels = bytearray()
            image_offset = file.tell()
            for row in range(y, y + rows):
                file.seek(image_offset + (row * width + x) * 3)
                pixels.extend(file.read(columns * 3))
            return bytes(pixels)

    def screenshot(self, destination):
        self.call("screendump", filename=str(destination), format="png")


def await_condition(test, description, guest, timeout=45):
    until = time.monotonic() + timeout
    while time.monotonic() < until and guest.poll() is None:
        if test():
            return
        time.sleep(.3)
    raise RuntimeError(f"missing {description}")


def verify(qmp, guest, out):
    serial = out / "serial.log"
    temporary = out / "pixel.ppm"

    def log(fragment):
        await_condition(lambda: fragment in serial.read_text(errors="replace"), fragment, guest)

    def pixels(x, y, hexadecimal, name):
        await_condition(lambda: qmp.pixel(temporary, x, y) == bytes.fromhex(hexadecimal), name, guest)

    log("nopenruntime: pid=1 api=1")
    log("nopenium: KMS /dev/dri/card0 1024x768")
    log("nopenium: broker uid=2199, protocol=1")
    log("nopenium-desktop: shell uid=2100 Vulkan=")
    log("nopenium-desktop: app uid=2101 Vulkan=")
    pixels(300, 43, "1b2b42", "shell Vulkan frame")
    qmp.screenshot(out / "shell.png")

    qmp.move(160, 135)
    qmp.click()
    log("app surface=2 serial=1 682x426 scale=1000")
    log("surface=2 focused")
    pixels(400, 350, "1b2b42", "Notes KMS frame")

    qmp.move(320, 310)
    qmp.click()
    # Turkish Q positions produce “İzmir ışık” through the guest keymap.
    for keys in (("shift", "apostrophe"), ("z",), ("m",), ("apostrophe",), ("r",), ("spc",),
                 ("i",), ("semicolon",), ("i",), ("k",), ("tab",), ("ret",)):
        qmp.key(*keys)
    log("app Runtime text updated bytes=14")

    qmp.move(400, -105)
    qmp.click()
    log("app Runtime theme=1")
    pixels(400, 350, "f8fbff", "Runtime-controlled light theme")
    qmp.screenshot(out / "notes.png")

    qmp.key("f2")
    log("app surface=2 serial=2 512x341 scale=1250")
    pixels(550, 430, "f8fbff", "resized Notes")
    qmp.screenshot(out / "dpi.png")

    qmp.move(84, 24)
    qmp.key("f4")
    log("app surface=2 closed")
    pixels(970, 380, "101826", "released window")
    qmp.screenshot(out / "closed.png")

    qmp.move(-804, -229)
    qmp.click()
    log("app surface=3 serial=3 512x341 scale=1250")
    log("surface=3 focused")
    pixels(550, 430, "1b2b42", "reopened Notes Vulkan frame")
    qmp.screenshot(out / "reopened.png")
    temporary.unlink()
    print("PASS NopenOS QEMU: DRM/KMS, two native clients, Turkish input, Runtime theme/text, 1.25 DPI and close/reopen")


def verify_orbit(qmp, guest, out):
    serial = out / "serial.log"
    temporary = out / "pixel.ppm"

    def log(fragment):
        await_condition(lambda: fragment in serial.read_text(errors="replace"), fragment, guest, timeout=120)

    log("nopenruntime: pid=1 api=1")
    log("nopenium: KMS /dev/dri/card0 1024x768")
    log("nopenium-orbit: uid=2100 Vulkan=")
    await_condition(lambda: qmp.pixel(temporary, 101, 86) == bytes.fromhex("0b0c10"),
                    "carbon cockpit scanout", guest)
    qmp.screenshot(out / "orbit-cockpit.png")
    print("PASS QEMU NopenOS → Magma → Nopenium DRM/KMS cockpit")
    qmp.key("f1")
    await_condition(lambda: serial.read_text(errors="replace").count("immutable Vulkan surface ready") >= 5,
                    "five separate Vulkan clients", guest, timeout=120)
    await_condition(lambda: qmp.pixel(temporary, 510, 270) == bytes.fromhex("0b0c10"),
                    "displayed Vulkan scene", guest, timeout=45)
    qmp.screenshot(out / "orbit-deck.png")
    print("PASS QEMU five native Vulkan clients")

    qmp.move(96, 325)
    qmp.click()
    await_condition(lambda: qmp.pixel(temporary, 940, 630) == bytes.fromhex("14161d"),
                    "frameless Notes content", guest, timeout=45)
    qmp.move(24, 28)
    field_edge = qmp.region(temporary, 188, 304, 170, 16)

    def focus_notes():
        if qmp.region(temporary, 188, 304, 170, 16) != field_edge:
            return True
        qmp.click()
        return False

    await_condition(focus_notes, "Notes field focus on KMS scanout", guest)
    for keys in (("shift", "apostrophe"), ("z",), ("m",), ("apostrophe",), ("r",), ("spc",),
                 ("i",), ("semicolon",), ("i",), ("k",)):
        qmp.key(*keys)
    status = qmp.region(temporary, 80, 550, 300, 65)
    qmp.move(16, 108)
    qmp.click()
    log("events=1 text=İzmir ışık")
    await_condition(lambda: qmp.region(temporary, 80, 550, 300, 65) != status,
                    "updated NopenScript status text on KMS scanout", guest)
    qmp.screenshot(out / "orbit-runtime.png")
    print("PASS QEMU evdev Turkish input → NopenScript → Runtime → NopenUI → KMS")



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    for name in ("kernel", "image", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--roms", type=Path)
    parser.add_argument("--orbit", action="store_true")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    monitor = out / "qmp.sock"
    command = [args.qemu]
    if args.roms:
        command += ["-L", str(args.roms)]
    command += [
        "-machine", "q35,accel=tcg", "-cpu", "max", "-smp", "3" if args.orbit else "2", "-m", "2560M" if args.orbit else "1536M",
        "-vga", "none", "-device", "virtio-vga", "-device", "virtio-keyboard-pci", "-device", "virtio-mouse-pci",
        "-display", "none", "-nic", "none", "-monitor", "none",
        "-serial", f"file:{out / 'serial.log'}", "-qmp", f"unix:{monitor},server=on,wait=off", "-no-reboot",
        "-kernel", str(args.kernel), "-initrd", str(args.image), "-append", f"console=ttyS0 nopenium={'orbit' if args.orbit else 'tr'} loglevel=5",
    ]
    with (out / "qemu.log").open("wb") as emulator_log:
        with subprocess.Popen(command, stdout=emulator_log, stderr=subprocess.STDOUT) as guest:
            try:
                await_condition(monitor.exists, "QMP socket", guest)
                with Qmp(monitor) as qmp:
                    verify_session = verify_orbit if args.orbit else verify
                    verify_session(qmp, guest, out)
                    try:
                        qmp.call("quit")
                    except RuntimeError:
                        pass
            finally:
                if guest.poll() is None:
                    guest.terminate()
                try:
                    guest.wait(5)
                except subprocess.TimeoutExpired:
                    guest.kill()


if __name__ == "__main__":
    main()
