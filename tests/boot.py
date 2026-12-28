import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from mkinitramfs import build_image


def boot(kernel, image, disk, expected):
    qemu = os.environ.get("QEMU", "qemu-system-x86_64")
    command = [
        qemu, "-machine", "q35,accel=tcg", "-cpu", "max", "-smp", "2", "-m", "512M",
        "-display", "none", "-serial", "stdio", "-monitor", "none", "-no-reboot",
        "-nic", "none", "-drive", f"file={disk},format=raw,if=virtio,readonly=on",
        "-kernel", str(kernel), "-initrd", str(image), "-append", "console=ttyS0",
    ]
    required = [
        rb"nopenruntime: pid=1 api=1",
        rb"nopenruntime: kernel=[^\r\n ]*zen[^\r\n ]* arch=x86_64 cpus=2 ram=[1-9]\d*",
        rb"nopenruntime: devices block=[1-9]\d*",
        rb"nopenruntime: devices net=1\r?\n",
        rb"nopenruntime: devices input=[1-9]\d*",
        rb"nopenruntime: ready",
        *expected,
    ]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as guest:
        try:
            output = bytearray()
            deadline = time.monotonic() + 45
            with selectors.DefaultSelector() as selector:
                selector.register(guest.stdout, selectors.EVENT_READ)
                while time.monotonic() < deadline:
                    if not selector.select(deadline - time.monotonic()):
                        break
                    chunk = os.read(guest.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    output.extend(chunk)
                    if all(re.search(pattern, output) for pattern in required):
                        break
            missing = [pattern.decode() for pattern in required if not re.search(pattern, output)]
            if missing or guest.poll() is not None:
                raise SystemExit(f"Boot did not reach expected state. Missing: {missing}\n"
                                 f"{output.decode(errors='replace')}")
            for line in output.decode(errors="replace").splitlines():
                if line.startswith("nopenruntime:"):
                    print(line)
        finally:
            if guest.poll() is None:
                guest.terminate()
                try:
                    guest.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    guest.kill()


def main():
    if len(sys.argv) != 4 or not sys.argv[1]:
        raise SystemExit("usage: make test-boot KERNEL=/path/to/linux-zen-vmlinuz")

    kernel, build_dir, fixture = (Path(arg).resolve() for arg in sys.argv[1:])
    with tempfile.TemporaryDirectory(dir=build_dir) as folder:
        work = Path(folder)
        disk = work / "disk.raw"
        with disk.open("wb") as stream:
            stream.truncate(1024 * 1024)
        invalid = work / "invalid.app"
        invalid.write_bytes(b"not a NopenScript package")

        unprivileged = rb"nopenruntime: running boot app uid=(6[1-4]\d{3}) gid=\1"
        for package, expected in [
            (None, [rb"nopenruntime: no boot app"]),
            (fixture, [unprivileged, rb"nopenruntime: tut\[\d+\] = 8",
                       rb"nopenruntime: boot app exited status=0"]),
            (invalid, [unprivileged, rb"nopenruntime: app error",
                       rb"nopenruntime: boot app exited status=1"]),
        ]:
            image = work / "initramfs.cpio.gz"
            build_image(image, build_dir / "nopenruntime", build_dir / "nopenctl", package)
            boot(kernel, image, disk, expected)


if __name__ == "__main__":
    main()
