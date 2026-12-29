#!/usr/bin/env python3
"""Stage an opt-in native preview image from trusted local build artifacts."""

import argparse
import json
import lzma
from pathlib import Path
import re
import shutil
import subprocess

from stage_cursor import stage_cursor


def copy(source, root, destination):
    target = root / destination.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    target.chmod(0o755 if source.stat().st_mode & 0o111 else 0o644)


def dynamic_dependencies(binary, root):
    result = subprocess.run(["ldd", binary], text=True, capture_output=True, check=True)
    for line in result.stdout.splitlines():
        if "not found" in line:
            raise ValueError(f"{binary}: {line.strip()}")
        match = re.search(r"(?:=>\s+|^\s*)(/[^\s]+)\s+\(", line)
        if match:
            resolved = Path(match[1])
            copy(resolved, root, str(resolved))


def stage_documents(engine, root):
    for artifact in ("arayüz.nbl", "document-ayarlar.app", "document-dosyalar.app"):
        destination = f"/usr/share/nopenium/arayuz/{artifact}"
        copy(engine / artifact, root, destination)
        (root / destination.lstrip("/")).chmod(0o444)


def stage(args):
    root = args.root.resolve()
    if root.exists():
        raise ValueError(f"select a fresh staging directory: {root}")
    root.mkdir(parents=True)
    package = Path(__file__).resolve().parents[1] / "assets/cursors/nopenium"
    stage_cursor(package, root)
    for source, target in (
        (args.server, "/Magma/nopenium-server"),
        (args.engine / "nopenium-desktop", "/Magma/nopenium-desktop"),
        (args.engine / "runtime/build/libnopen_runtime.so", "/usr/lib/libnopen_runtime.so"),
        (args.icd, "/usr/lib/nopenium-vulkan.so"),
    ):
        copy(source, root, target)
        dynamic_dependencies(source, root)
    if args.orbit_engine:
        orbit = args.orbit_engine / "nopenium-orbit"
        copy(orbit, root, "/Magma/nopenium-orbit")
        dynamic_dependencies(orbit, root)
        copy(args.orbit_engine / "runtime/build/libnopen_runtime.so", root, "/usr/lib/libnopen_runtime.so")
    copy(args.busybox, root, "/bin/busybox")
    copy(args.font, root, "/usr/share/nopenium/DejaVuSans.ttf")
    if args.orbit_engine:
        bold_font = args.bold_font or args.font.with_name("DejaVuSans-Bold.ttf")
        copy(bold_font, root, "/usr/share/nopenium/DejaVuSans-Bold.ttf")
        default = Path(__file__).resolve().parents[1] / "assets/wallpapers/default-crimson.jpg"
        destination = "/Magma/assets/wallpapers/default-crimson.jpg"
        copy(args.wallpaper or default, root, destination)
        (root / destination.lstrip("/")).chmod(0o444)
    if args.compose:
        copy(args.compose, root, "/usr/share/nopenium/Compose")
    for package in ("theme.app", "launch.app"):
        copy(args.engine / package, root, f"/usr/share/nopenium/{package}")
    if args.orbit_engine:
        copy(args.orbit_engine / "launch.app", root, "/usr/share/nopenium/launch.app")
    if args.document_engine:
        stage_documents(args.document_engine, root)
    probes = []
    if args.sipahi_probes:
        test_source = Path(__file__).resolve().parents[1] / "tests"
        for source, target in (
            (args.sipahi_probes / "sipahi-guest", "sipahi-guest"),
            (args.sipahi_probes / "sipahi-us/nopenruntime", "sipahi-us-runtime"),
            (args.sipahi_probes / "sipahi-us/kabuk-us.app", "kabuk-us.app"),
            (test_source / "sipahi-us-session.sh", "sipahi-us-session"),
        ):
            copy(source, root, f"/Magma/{target}")
        probes = ["/Magma/sipahi-guest || exit 1", "/Magma/sipahi-us-session &"]
    xkb = root / "usr/share/X11/xkb"
    xkb.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(args.xkb, xkb)
    driver = root / "usr/share/vulkan/icd.d/nopenium.json"
    driver.parent.mkdir(parents=True)
    driver.write_text(json.dumps({"file_format_version": "1.0.0", "ICD": {
        "library_path": "/usr/lib/nopenium-vulkan.so", "api_version": args.vulkan_api
    }}) + "\n", encoding="ascii")

    library_modules = root / "usr/lib/nopenium-modules"
    library_modules.mkdir()
    modules = []
    for index, source in enumerate(args.module):
        name = re.sub(r"\.xz$", "", source.name)
        if not re.fullmatch(r"[A-Za-z0-9_-]+\.ko", name):
            raise ValueError(f"expected .ko or .ko.xz: {source}")
        target = library_modules / f"{index:03d}-{name}"
        data = lzma.open(source, "rb") if source.suffix == ".xz" else source.open("rb")
        with data, target.open("wb") as output:
            shutil.copyfileobj(data, output)
        modules.append(f"/bin/busybox insmod /usr/lib/nopenium-modules/{target.name} || exit 1")
    start = root / "Magma/nopenium-start"
    start.write_text("\n".join([
        "#!/bin/busybox sh",
        "export PATH=/bin:/sbin",
        "export VK_DRIVER_FILES=/usr/share/vulkan/icd.d/nopenium.json",
        "export XKB_CONFIG_ROOT=/usr/share/X11/xkb",
        "export LP_NUM_THREADS=2",
        "export MESA_SHADER_CACHE_DISABLE=true",
        "export XDG_RUNTIME_DIR=/run",
        "if [ -f /usr/share/nopenium/Compose ]; then",
        "    export XCOMPOSEFILE=/usr/share/nopenium/Compose",
        "fi",
        *modules,
        *probes,
        'exec /Magma/nopenium-server "$@"',
        "",
    ]), encoding="ascii")
    start.chmod(0o755)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "server", "engine", "icd", "busybox", "font", "xkb"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--compose", type=Path)
    parser.add_argument("--bold-font", type=Path)
    parser.add_argument("--wallpaper", type=Path, help="default crimson system JPEG for the Orbit image")
    parser.add_argument("--orbit-engine", type=Path)
    parser.add_argument("--document-engine", type=Path, help="NopenEngine build with arayuz and document-apps")
    parser.add_argument("--sipahi-probes", type=Path)
    parser.add_argument("--vulkan-api", required=True)
    parser.add_argument("--module", type=Path, action="append", default=[])
    args = parser.parse_args()
    if args.sipahi_probes and not args.orbit_engine:
        parser.error("--sipahi-probes requires --orbit-engine")
    stage(args)
