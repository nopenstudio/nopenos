#!/usr/bin/env python3
"""Boot the native image, drive VirtIO input and verify the KMS scanout."""

import argparse
import json
import re
import socket
import struct
import subprocess
import time
from pathlib import Path


WIDTH, HEIGHT = 1920, 1080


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
        # Keep key release explicit so single-vCPU TCG cannot defer it into the next chord.
        for down in (True, False):
            order = keys if down else reversed(keys)
            self.call("input-send-event", events=[
                {"type": "key", "data": {"key": {"type": "qcode", "data": key}, "down": down}}
                for key in order
            ])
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
            if (width, height) != (WIDTH, HEIGHT) or file.readline().strip() != b"255" or not (
                0 <= x <= width - columns and 0 <= y <= height - rows
            ):
                raise RuntimeError("unexpected scanout geometry")
            pixels = bytearray()
            image_offset = file.tell()
            for row in range(y, y + rows):
                file.seek(image_offset + (row * width + x) * 3)
                pixels.extend(file.read(columns * 3))
            return bytes(pixels)

    def screenshot(self, destination):
        self.call("screendump", filename=str(destination), format="png")
        with destination.open("rb") as image:
            header = image.read(24)
        if len(header) != 24 or struct.unpack_from(">II", header, 16) != (WIDTH, HEIGHT):
            raise RuntimeError(f"unexpected PNG scanout geometry: {destination}")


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

    def log(fragment, timeout=120):
        await_condition(lambda: fragment in serial.read_text(errors="replace"), fragment, guest, timeout=timeout)

    def pixels(x, y, hexadecimal, name):
        await_condition(lambda: qmp.pixel(temporary, x, y) == bytes.fromhex(hexadecimal), name, guest)

    log("nopenruntime: pid=1 api=1", timeout=240)
    log(f"nopenium: KMS /dev/dri/card0 {WIDTH}x{HEIGHT}")
    log("nopenium: broker uid=2199, protocol=1")
    log("nopenium-desktop: shell uid=2100 Vulkan=")
    log("nopenium-desktop: app uid=2101 Vulkan=")
    pixels(300, 43, "1b2b42", "shell Vulkan frame")
    qmp.screenshot(out / "shell.png")

    app_width, app_height = WIDTH * 4 // 6, HEIGHT * 5 // 9
    app_x, app_y = WIDTH - app_width - 24, HEIGHT - app_height - 27
    click(180, 155)
    log(f"app surface=2 serial=1 {app_width}x{app_height} scale=1000")
    log("surface=2 focused")
    pixels(app_x + 77, app_y + 37, "1b2b42", "Notes KMS frame")

    click(app_x + 147, app_y + 148)
    # Turkish Q positions produce “İzmir ışık” through the guest keymap.
    for keys in (("shift", "apostrophe"), ("z",), ("m",), ("apostrophe",), ("r",), ("spc",),
                 ("i",), ("semicolon",), ("i",), ("k",), ("tab",), ("ret",)):
        qmp.key(*keys)
    log("app Runtime text updated bytes=14")

    click(app_x + app_width - 96, app_y + 37)
    log("app Runtime theme=1")
    pixels(app_x + 77, app_y + 37, "f8fbff", "Runtime-controlled light theme")
    qmp.screenshot(out / "notes.png")

    qmp.key("f2")
    compact_w, compact_h = WIDTH // 2, HEIGHT * 4 // 9
    compact_x, compact_y = WIDTH - compact_w - 24, HEIGHT - compact_h - 27
    log(f"app surface=2 serial=2 {compact_w}x{compact_h} scale=1250")
    pixels(compact_x + 49, compact_y + 27, "f8fbff", "resized Notes")
    qmp.screenshot(out / "dpi.png")

    qmp.key("f4")
    log("app surface=2 closed")
    pixels(WIDTH - 110, compact_y + 7, "101826", "released window")
    qmp.screenshot(out / "closed.png")

    click(180, 155)
    log(f"app surface=3 serial=3 {compact_w}x{compact_h} scale=1250")
    log("surface=3 focused")
    pixels(compact_x + 49, compact_y + 27, "1b2b42", "reopened Notes Vulkan frame")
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
    log("cursor theme=NCP2")
    log("cursor backend=compositor damage")
    log("cursor source=64 fps=0")
    qmp.move(-540, 404)
    time.sleep(.5)
    qmp.screenshot(out / "cursor-idle.png")

    # Slow continuous motion samples the active tier without crossing the shake threshold.
    for _ in range(6):
        qmp.move(14, 0)
        time.sleep(.065)
    qmp.screenshot(out / "cursor-active.png")
    if "cursor source=64 fps=15" not in console() and "cursor source=128 fps=15" not in console():
        raise RuntimeError("missing active 15 FPS cursor")
    for _ in range(8):
        qmp.move(70, 0)
        time.sleep(.025)
    log("cursor source=128 fps=15")
    log("cursor-only scanout damage=")
    if "cursor source=256 fps=30" in console():
        raise RuntimeError("one-way fast motion activated shake enlargement")

    time.sleep(.27)
    for step in range(7):
        qmp.move((-1 if step % 2 else 1) * 110, 0)
        time.sleep(.055)
    log("cursor source=256 fps=30")
    time.sleep(.21)
    qmp.screenshot(out / "cursor-shake.png")
    await_condition(lambda: console().rsplit("cursor source=", 1)[-1].startswith("64 fps=0"),
                    "cursor returned to the static frame", guest)
    qmp.screenshot(out / "cursor-settled.png")
    temporary = out / "cursor.ppm"
    region = (WIDTH // 2 + 140, HEIGHT // 2 + 376, 190, 72)
    settled = qmp.region(temporary, *region)
    time.sleep(.2)
    if qmp.region(temporary, *region) != settled:
        raise RuntimeError("idle cursor pixels keep changing")
    temporary.unlink()
    print("PASS QEMU active 15 FPS, shake 30 FPS, static 0 FPS and cursor-only damage")


def verify_orbit(qmp, guest, out, sipahi=False, scale="1.00", home_only=False, cursor_probe=False):
    serial = out / "serial.log"
    temporary = out / "pixel.ppm"
    position = [WIDTH // 2, HEIGHT // 2]

    def console():
        return serial.read_text(errors="replace")

    def log(fragment, timeout=120):
        await_condition(lambda: fragment in console(), fragment, guest, timeout=timeout)

    def click(x, y):
        qmp.move(x-position[0], y-position[1])
        position[:] = [x, y]
        qmp.click()

    def drawn(x, y, width, height, baseline, description):
        await_condition(lambda: qmp.region(temporary, x, y, width, height) != baseline,
                        description, guest, timeout=120)

    log("nopenruntime: pid=1 api=1", timeout=240)
    log(f"nopenium: KMS /dev/dri/card0 {WIDTH}x{HEIGHT}")
    log("nopenium: root console authorization ready")
    log("nopenium-orbit: uid=2100 Vulkan=", timeout=240)
    log(f"nopenium-orbit: surface=1 {WIDTH}x{HEIGHT} scale={scale}")
    # The chrome appears only after the first Orbit frame reaches scanout.
    sidebar_sample_y = round(HEIGHT * 84 / 720 + 65 * float(scale))

    def home_visible():
        r, g, b = qmp.pixel(temporary, round(195 * float(scale)), sidebar_sample_y)
        return r > 95 and r > 2 * g and r > 2 * b

    await_condition(home_visible, "Ev scanout", guest, timeout=360)
    mark_scale = float(scale)
    mark_size = round(32 * mark_scale)
    mark = qmp.region(temporary, round(27 * mark_scale), round(5 * mark_scale), mark_size, mark_size)
    white = [0, 0]
    crimson = 0
    for pixel, (red, green, blue) in enumerate(zip(mark[::3], mark[1::3], mark[2::3])):
        x = (pixel % mark_size) / mark_scale
        if red > 210 and green > 210 and blue > 210:
            if 4 <= x <= 10:
                white[0] += 1
            elif 22 <= x <= 28:
                white[1] += 1
        if 10 < x < 22 and red > 165 and green < 75 and blue < 90:
            crimson += 1
    if min(white) < 12 or crimson < 12:
        raise RuntimeError(f"Nopen mark: expected two white ribbons and red diagonal, got {white} {crimson}")
    print(f"PASS Nopen mark scale={scale} white={white} crimson={crimson}")
    if home_only:
        qmp.screenshot(out / "orbit-home.png")
        if cursor_probe:
            verify_cursor(qmp, guest, out, log, console)
        temporary.unlink()
        print(f"PASS QEMU Ev {WIDTH}x{HEIGHT} scale={scale}")
        return
    qmp.screenshot(out / "orbit-cockpit.png")
    idle_area = (WIDTH - 408, 5, 108, 32)
    idle_badge = qmp.region(temporary, *idle_area)
    hud = (WIDTH // 2 - 165, 51, 310, 22)
    before = qmp.region(temporary, *hud)
    qmp.key("f12")
    drawn(*hud, before, "DevTools overlay")
    qmp.screenshot(out / "orbit-devtools.png")
    qmp.key("f12")
    await_condition(lambda: qmp.region(temporary, *hud) == before, "DevTools closed", guest, timeout=120)

    dock_left, dock_y = (WIDTH - 744) // 2, HEIGHT - 52

    def dock_click(left, right):
        click(dock_left + (left + right) // 2, dock_y)

    dock_click(655, 734)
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
        click(178 * WIDTH // 1280, 350 * HEIGHT // 720)
        return False

    await_condition(focus_notes, "Notes field focus", guest)
    for keys in (("shift", "apostrophe"), ("z",), ("m",), ("apostrophe",), ("r",), ("spc",),
                 ("i",), ("semicolon",), ("i",), ("k",)):
        qmp.key(*keys)
    status_area = (120, 765, 555, 97)
    status = qmp.region(temporary, *status_area)
    click(190 * WIDTH // 1280, 445 * HEIGHT // 720)
    log("events=1 text=İzmir ışık")
    drawn(*status_area, status, "NopenScript status on scanout")
    qmp.screenshot(out / "orbit-runtime.png")
    log("nopenium: partial KMS scanout")
    print("PASS QEMU evdev → NopenScript → Runtime → NopenUI → partial KMS")

    qmp.key("esc")
    await_condition(lambda: qmp.pixel(temporary, 70, 38) != bytes.fromhex("0b0c10"),
                    "returned to workspace", guest)
    dashboard_x = 22 + 252 + 16
    hardware_width = round((WIDTH - dashboard_x - 22 - 20) * 466 / 960)
    tasks_x, first_row_y = dashboard_x + hardware_width + 20, round(HEIGHT * 84 / 720) + 72
    area = (tasks_x + 22, first_row_y, WIDTH - tasks_x - 45, 49)
    before = qmp.region(temporary, *area)
    dock_click(10, 120)
    drawn(*area, before, "Ev tasks after leaving Not Defteri")
    click(tasks_x + 38, first_row_y + 24)
    await_condition(lambda: qmp.pixel(temporary, tasks_x + 32, first_row_y + 25)[0] > 120,
                    "checked task synced in Ev", guest, timeout=45)
    qmp.screenshot(out / "orbit-home-particles.png")
    await_condition(lambda: qmp.region(temporary, *idle_area) == idle_badge,
                    "Ev idle badge after particles", guest, timeout=45)
    qmp.screenshot(out / "orbit-home.png")

    dock_click(120, 265)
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
    click(WIDTH - 91, 308)
    click(100, 261)
    click(WIDTH - 91, 362)
    log("NopenApps close requested")
    dock_click(545, 655)
    await_condition(lambda: qmp.pixel(temporary, WIDTH // 2 - 337, 86) != bytes.fromhex("0b0c10"),
                    "Üs console", guest)
    for ch in "sistemi kapat":
        qmp.key({"i": "apostrophe", " ": "spc"}.get(ch, ch))
    caption_area = (WIDTH // 2 - 349, 364, 527, 36)
    caption = qmp.region(temporary, *caption_area)
    qmp.key("ret")
    drawn(*caption_area, caption, "confirmation prompt")
    caption = qmp.region(temporary, *caption_area)
    for ch in "onayla":
        qmp.key(ch)
    qmp.key("ret")
    log("Orbit admin: critical request awaits root confirmation")
    drawn(*caption_area, caption, "root confirmation status")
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
    parser.add_argument("--cursor-probe", action="store_true", help="exercise the NCP2 cursor in a software-cursor test guest")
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
        "-vga", "none", "-device", f"virtio-vga,xres={WIDTH},yres={HEIGHT}", "-device", "virtio-keyboard-pci", "-device", "virtio-mouse-pci",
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
