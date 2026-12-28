"""Validate the supplied NCP1 manifest and install Nopenium cursor assets."""

import argparse
import json
from pathlib import Path
import shutil
import struct


# Order matches the seat compositor's cursor_variant enum.
PRESETS = ((32, 15), (64, 15), (128, 30), (512, 30), (1024, 60), (1024, 20))


def stage_cursor(package, root):
    manifest = json.loads((package / "manifest.json").read_text(encoding="utf-8"))
    if (manifest["schema"], manifest["duration_ms"], manifest["loop"]) != (
        "nopenium.cursor.delta.v1", 4000, True
    ):
        raise ValueError("Geçersiz Nopenium imleç bildirimi")
    destination = root / "Magma/assets/cursors/nopenium"
    catalog = bytearray(b"NCV1")
    for index, (edge, fps) in enumerate(PRESETS):
        name = f"{edge}_{fps}fps"
        variant = manifest["variants"][name]
        count = 4 * fps
        if (variant["width"], variant["height"], variant["fps"], variant["frame_count"]) != (
            edge, edge, fps, count
        ):
            raise ValueError(f"{name}: geçersiz NCP1 boyutu veya zaman tabanı")
        timing = [(i + 1) * 1000 // fps - i * 1000 // fps for i in range(count)]
        if variant["frame_duration_ms_sequence"] != timing:
            raise ValueError(f"{name}: 4 saniyelik kare zamanları uyuşmuyor")
        hotspot = variant["hotspot"]
        x, y = hotspot["x"], hotspot["y"]
        if type(x) is not int or type(y) is not int or not (0 <= x < edge and 0 <= y < edge):
            raise ValueError(f"{name}: geçersiz imleç tıklama noktası")
        catalog.extend(struct.pack("<5I", index, edge, fps, x, y))

    files = ["manifest.json", "cursor_policy.json", "static/Nopenium_Cursor_16.png"]
    for edge, fps in PRESETS:
        name = f"{edge}_{fps}fps"
        files.extend((f"delta/{name}/base.png", f"delta/{name}/patches.ncp"))
    for name in files:
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(package / name, target)
        target.chmod(0o444)
    (destination / "variants").write_bytes(catalog)
    (destination / "variants").chmod(0o444)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("root", type=Path)
    arguments = parser.parse_args()
    stage_cursor(arguments.package, arguments.root)
