#!/usr/bin/env python3
"""Boot the native image, drive VirtIO input and verify the KMS scanout."""

import argparse
import json
import re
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
    position = [20, 20]

    def click(x, y):
        qmp.move(x - position[0], y - position[1])
        position[:] = [x, y]
        qmp.click()

    def log(fragment):
        await_condition(lambda: fragment in serial.read_text(errors="replace"), fragment, guest, timeout=120)

    def pixels(x, y, hexadecimal, name):
        await_condition(lambda: qmp.pixel(temporary, x, y) == bytes.fromhex(hexadecimal), name, guest)

    log("nopenruntime: pid=1 api=1")
    log("nopenium: KMS /dev/dri/card0 1280x720")
    log("nopenium: broker uid=2199, protocol=1")
    log("nopenium-desktop: shell uid=2100 Vulkan=")
    log("nopenium-desktop: app uid=2101 Vulkan=")
    pixels(300, 43, "1b2b42", "shell Vulkan frame")
    qmp.screenshot(out / "shell.png")

    click(180, 155)
    log("app surface=2 serial=1 853x400 scale=1000")
    log("surface=2 focused")
    pixels(480, 330, "1b2b42", "Notes KMS frame")

    click(550, 441)
    # Turkish Q positions produce “İzmir ışık” through the guest keymap.
    for keys in (("shift", "apostrophe"), ("z",), ("m",), ("apostrophe",), ("r",), ("spc",),
                 ("i",), ("semicolon",), ("i",), ("k",), ("tab",), ("ret",)):
        qmp.key(*keys)
    log("app Runtime text updated bytes=14")

    click(1160, 330)
    log("app Runtime theme=1")
    pixels(480, 330, "f8fbff", "Runtime-controlled light theme")
    qmp.screenshot(out / "notes.png")

    qmp.key("f2")
    log("app surface=2 serial=2 640x320 scale=1250")
    pixels(665, 400, "f8fbff", "resized Notes")
    qmp.screenshot(out / "dpi.png")

    qmp.key("f4")
    log("app surface=2 closed")
    pixels(1170, 380, "101826", "released window")
    qmp.screenshot(out / "closed.png")

    click(180, 155)
    log("app surface=3 serial=3 640x320 scale=1250")
    log("surface=3 focused")
    pixels(665, 400, "1b2b42", "reopened Notes Vulkan frame")
    qmp.screenshot(out / "reopened.png")
    temporary.unlink()
    print("PASS NopenOS QEMU: DRM/KMS, two native clients, Turkish input, Runtime theme/text, 1.25 DPI and close/reopen")


def verify_worker_isolation(serial):
    shell = re.search(r"nopenium-orbit: uid=2100 Vulkan=.* net=net:\[(\d+)\]", serial)
    if not shell:
        raise RuntimeError("SIPAHI-001 graphical app isolation: missing shell network namespace")
    workers = {}
    for row in re.finditer(
        r"SIPAHI-001 Orbit worker pid=(\d+) uid=(\d+) gid=(\d+) net=net:\[(\d+)\] "
        r"seccomp=(\d+) cgroup=/MagmaApps/(\d+) pids.max=(\d+) memory.max=(\d+)", serial
    ):
        pid, uid, gid, net, seccomp, group, pids, memory = map(int, row.groups())
        if (uid >= 61001 and gid == uid == group and net and net != int(shell[1]) and
                seccomp == 2 and pids == 64 and memory == 268435456):
            workers[pid] = (uid, net, row[0])
    launched = {}
    for name in ("NopenApps", "Not Defteri"):
        row = re.search(rf"nopenium-orbit: child=(\d+) {name} Vulkan surface ready \(private snapshot\)", serial)
        if not row or int(row[1]) not in workers:
            raise RuntimeError(f"SIPAHI-001 graphical app isolation: missing sandbox or Vulkan frame for {name}")
        if f"child={row[1]} {name} close requested" in serial or f"Magma: Orbit worker pid={row[1]} " in serial:
            raise RuntimeError(f"SIPAHI-001 graphical app isolation: {name} exited before both workers were ready")
        launched[name] = workers[int(row[1])]
    first, second = launched.values()
    if first[0] == second[0] or first[1] == second[1]:
        raise RuntimeError("SIPAHI-001 graphical app isolation: workers share identity or network namespace")
    print(first[2], second[2], sep="\n")
    print("PASS SIPAHI-001 graphical app isolation")


def verify_cursor(qmp, guest, out, log, console):
    log("cursor theme=NCP1")
    log("cursor backend=compositor damage")
    log("cursor source=32_15fps")
    qmp.move(0, 226)
    time.sleep(.3)
    qmp.screenshot(out / "cursor-idle.png")
    for _ in range(8):
        qmp.move(28, 0)
        time.sleep(.028)
    log("cursor-only scanout damage=")
    if "cursor source=128_30fps" in console() or "cursor source=512_30fps" in console():
        raise RuntimeError("one-way fast motion activated shake enlargement")
    time.sleep(.27)
    for step in range(7):
        qmp.move((-1 if step % 2 else 1) * 92, 0)
        time.sleep(.055)
    time.sleep(.21)
    qmp.screenshot(out / "cursor-shake.png")
    log("cursor source=128_30fps")
    log("cursor source=512_30fps")
    time.sleep(1.0)
    latest = console().rsplit("cursor source=", 1)[-1]
    if not latest.startswith("32_15fps"):
        raise RuntimeError("cursor did not return to the idle source")
    qmp.screenshot(out / "cursor-settled.png")
    temporary = out / "cursor.ppm"
    region = (785, 584, 115, 35)
    settled = qmp.region(temporary, *region)
    time.sleep(.2)
    if qmp.region(temporary, *region) != settled:
        raise RuntimeError("idle cursor pixels keep changing")
    temporary.unlink()
    print("PASS QEMU clamped absolute pointer, one-way movement, shake escalation, idle and cursor-only damage")


def verify_orbit(qmp, guest, out, sipahi=False, scale="1.00", home_only=False, cursor_probe=False):
    serial = out / "serial.log"
    temporary = out / "pixel.ppm"
    position = [640, 360]

    def console():
        return serial.read_text(errors="replace")

    def log(fragment):
        await_condition(lambda: fragment in console(), fragment, guest, timeout=120)

    def click(x, y):
        qmp.move(x-position[0], y-position[1])
        position[:] = [x, y]
        qmp.click()

    def drawn(x, y, width, height, baseline, description):
        await_condition(lambda: qmp.region(temporary, x, y, width, height) != baseline,
                        description, guest, timeout=120)

    log("nopenruntime: pid=1 api=1")
    log("nopenium: KMS /dev/dri/card0 1280x720")
    log("nopenium: root console authorization ready")
    log("nopenium-orbit: uid=2100 Vulkan=")
    log(f"nopenium-orbit: surface=1 1280x720 scale={scale}")
    # The chrome appears only after the first Orbit frame reaches scanout.
    sidebar_sample_y = round(84 + 65 * float(scale))

    def home_visible():
        r, g, b = qmp.pixel(temporary, 195, sidebar_sample_y)
        return r > 95 and r > 2 * g and r > 2 * b

    await_condition(home_visible, "Ev scanout", guest, timeout=120)
    if home_only:
        qmp.screenshot(out / "orbit-home.png")
        if cursor_probe:
            verify_cursor(qmp, guest, out, log, console)
        temporary.unlink()
        print(f"PASS QEMU Ev 1280x720 scale={scale}")
        return
    qmp.screenshot(out / "orbit-cockpit.png")
    idle_area = (872, 5, 108, 32)
    idle_badge = qmp.region(temporary, *idle_area)
    hud = (475, 51, 310, 22)
    before = qmp.region(temporary, *hud)
    qmp.key("f12")
    drawn(*hud, before, "DevTools overlay")
    qmp.screenshot(out / "orbit-devtools.png")
    qmp.key("f12")
    await_condition(lambda: qmp.region(temporary, *hud) == before, "DevTools closed", guest, timeout=120)

    click(989, 667)
    await_condition(lambda: not home_visible(), "Nopenium launcher ready", guest, timeout=120)
    menu_region = (140, 92, 130, 37)
    before = qmp.region(temporary, *menu_region)
    click(60, 45)
    drawn(*menu_region, before, "open applications menu")
    qmp.move(174,27)
    position[:] = [234, 72]
    qmp.screenshot(out / "orbit-applications.png")
    click(100, 112)
    log("fullscreen NopenApps ready")
    qmp.key("esc")
    await_condition(lambda: qmp.pixel(temporary, 70, 38) != bytes.fromhex("0b0c10"),
                    "applications after NopenApps", guest)

    before = qmp.region(temporary, *menu_region)
    click(60, 45)
    drawn(*menu_region, before, "reopened applications menu")
    click(100, 160)
    log("fullscreen Not Defteri ready")
    if sipahi:
        verify_worker_isolation(console())
        log("PASS SIPAHI-001 separate Us session")

    def focus_notes():
        if "Notlar input focused" in console():
            return True
        click(178, 350)
        return False

    await_condition(focus_notes, "Notes field focus", guest)
    for keys in (("shift", "apostrophe"), ("z",), ("m",), ("apostrophe",), ("r",), ("spc",),
                 ("i",), ("semicolon",), ("i",), ("k",)):
        qmp.key(*keys)
    status = qmp.region(temporary, 80, 510, 370, 65)
    click(190, 445)
    log("events=1 text=İzmir ışık")
    drawn(80, 510, 370, 65, status, "NopenScript status on scanout")
    qmp.screenshot(out / "orbit-runtime.png")
    log("nopenium: partial KMS scanout")
    print("PASS QEMU evdev → NopenScript → Runtime → NopenUI → partial KMS")

    qmp.key("esc")
    await_condition(lambda: qmp.pixel(temporary, 70, 38) != bytes.fromhex("0b0c10"),
                    "returned to workspace", guest)
    area = (784, 159, 450, 49)
    before = qmp.region(temporary, *area)
    click(317, 666)
    drawn(*area, before, "Ev tasks after leaving Not Defteri")
    click(810, 180)
    await_condition(lambda: qmp.pixel(temporary, 800, 181)[0] > 120,
                    "checked task synced in Ev", guest, timeout=45)
    qmp.screenshot(out / "orbit-home-particles.png")
    await_condition(lambda: qmp.region(temporary, *idle_area) == idle_badge,
                    "Ev idle badge after particles", guest, timeout=45)
    qmp.screenshot(out / "orbit-home.png")

    click(418, 665)
    await_condition(lambda: qmp.pixel(temporary, 70, 38) != bytes.fromhex("0b0c10"),
                    "workspace after Ev", guest)
    before = qmp.region(temporary, *menu_region)
    click(60, 45)
    drawn(*menu_region, before, "task manager launcher")
    before = qmp.region(temporary, 38, 100, 175, 40)
    click(95, 210)
    drawn(38, 100, 175, 40, before, "hardware summary")
    before = qmp.region(temporary, 68, 345, 320, 34)
    click(107, 310)
    drawn(68, 345, 320, 34, before, "expanded application process tree")
    qmp.screenshot(out / "orbit-tasks.png")

    before = qmp.region(temporary, 60, 303, 340, 39)
    click(220, 261)
    drawn(60, 303, 340, 39, before, "read-only system services")
    qmp.screenshot(out / "orbit-services.png")
    click(1189, 308)
    click(100, 261)
    click(1189, 362)
    log("NopenApps close requested")
    click(884, 668)
    await_condition(lambda: qmp.pixel(temporary, 303, 86) != bytes.fromhex("0b0c10"),
                    "Üs console", guest)
    for ch in "sistemi kapat":
        qmp.key({"i": "apostrophe", " ": "spc"}.get(ch, ch))
    caption = qmp.region(temporary, 291, 364, 527, 36)
    qmp.key("ret")
    drawn(291, 364, 527, 36, caption, "confirmation prompt")
    caption = qmp.region(temporary, 291, 364, 527, 36)
    for ch in "onayla":
        qmp.key(ch)
    qmp.key("ret")
    log("Orbit admin: critical request awaits root confirmation")
    drawn(291, 364, 527, 36, caption, "root confirmation status")
    qmp.screenshot(out / "orbit-us.png")
    for ch in "iptal":
        qmp.key("apostrophe" if ch == "i" else ch)
    qmp.key("ret")
    log("Orbit admin: pending request cancelled")
    print("PASS QEMU privileged request held for root confirmation and cancelled without shutdown")
    if console().count("Nopenium exited") or console().count("Not Defteri close requested"):
        raise RuntimeError("an unrelated service or application stopped")
    print("PASS QEMU Ev notes, five-column launcher, task tree, locked system services and isolated application close")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    for name in ("kernel", "image", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--roms", type=Path)
    parser.add_argument("--orbit", action="store_true")
    parser.add_argument("--scale", choices=("1.00", "1.25", "1.50"), default="1.00")
    parser.add_argument("--home-only", action="store_true", help="capture the Orbit Ev screen at the selected DPI")
    parser.add_argument("--sipahi", action="store_true", help="require Orbit isolation and the separate Us session")
    parser.add_argument("--cursor-probe", action="store_true", help="exercise the NCP1 cursor in a software-cursor test guest")
    args = parser.parse_args()
    if args.cursor_probe and not (args.orbit and args.home_only):
        parser.error("--cursor-probe requires --orbit and --home-only")
    if args.sipahi and not args.orbit:
        parser.error("--sipahi requires --orbit")
    if (args.home_only or args.scale != "1.00") and not args.orbit:
        parser.error("Orbit scale and Home capture require --orbit")
    if (args.home_only and args.sipahi) or (args.scale != "1.00" and not args.home_only):
        parser.error("use --home-only for scaled captures and the default scale for the full Orbit checks")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    monitor = out / "qmp.sock"
    command = [args.qemu]
    if args.roms:
        command += ["-L", str(args.roms)]
    command += [
        "-machine", "q35,accel=tcg", "-cpu", "max", "-smp", "3" if args.orbit else "2", "-m", "2560M" if args.orbit else "1536M",
        "-vga", "none", "-device", "virtio-vga,xres=1280,yres=720", "-device", "virtio-keyboard-pci", "-device", "virtio-mouse-pci",
        "-display", "none", "-nic", "none", "-monitor", "none",
        "-serial", f"file:{out / 'serial.log'}", "-qmp", f"unix:{monitor},server=on,wait=off", "-no-reboot",
        "-kernel", str(args.kernel), "-initrd", str(args.image), "-append", f"console=ttyS0 nopenium={'orbit' if args.orbit else 'tr'} nopenium.scale={args.scale} loglevel=5",
    ]
    with (out / "qemu.log").open("wb") as emulator_log:
        with subprocess.Popen(command, stdout=emulator_log, stderr=subprocess.STDOUT) as guest:
            try:
                await_condition(monitor.exists, "QMP socket", guest)
                with Qmp(monitor) as qmp:
                    if args.orbit:
                        verify_orbit(qmp, guest, out, args.sipahi, args.scale, args.home_only, args.cursor_probe)
                    else:
                        verify(qmp, guest, out)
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
