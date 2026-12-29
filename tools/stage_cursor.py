#!/usr/bin/env python3
"""Validate the supplied NCP2 manifest and install read-only cursor assets."""
import argparse
import json
from pathlib import Path
import shutil
import struct


PRESETS = ((64, 15), (128, 15), (256, 30))
HEADER = struct.Struct("<4s5I")
RECORD = struct.Struct("<6IQ2I")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def stage_cursor(package, root):
    manifest = json.loads((package / "manifest.json").read_text(encoding="utf-8"))
    policy = json.loads((package / "cursor_policy.json").read_text(encoding="utf-8"))
    require((manifest["schema"], manifest["magic"], manifest["version"], manifest["duration_ms"], manifest["loop"]) ==
            ("nopenium.cursor.delta_xor.v2", "NCP2", 2, 4000, True), "Geçersiz NCP2 bildirimi")
    require((policy["schema"], policy["loop_ms"], policy["static_idle_fps"], policy["normal_pointer_dip"]) ==
            ("nopenium.cursor.adaptive.v2", 4000, 0, 32), "Geçersiz NCP2 hareket ilkesi")
    require(tuple((state["state"], state["source_size"], state["target_fps"], state["screen_dip"],
                   state.get("static_frame", False)) for state in policy["source_variant_selection"]) ==
            (("idle", 64, 0, 32, True), ("moving", 64, 15, 32, False),
             ("hidpi_or_growing", 128, 15, 48, False), ("shake_to_find", 256, 30, 96, False)),
            "NCP2 katman ilkesi uyuşmuyor")
    require(set(manifest["variants"]) == {str(edge) for edge, _ in PRESETS}, "Geçersiz NCP2 katmanları")

    files = ["manifest.json", "cursor_policy.json"]
    catalog = bytearray(b"NCV2")
    for edge, fps in PRESETS:
        variant = manifest["variants"][str(edge)]
        count = 4 * fps
        require((variant["width"], variant["height"], variant["target_fps"], variant["frame_count"],
                 variant["duration_ms"]) == (edge, edge, fps, count, 4000), f"{edge}: NCP2 zaman tabanı")
        prefix = f"assets/{edge}"
        base, patches, idle = (f"{prefix}/{file}" for file in ("base.png", "frames.ncp2", "static_idle.png"))
        require((variant["base_png"], variant["patches"], variant["static_frame"]) == (base, patches, idle),
                f"{edge}: NCP2 dosya yolları")
        require((package / idle).read_bytes() == (package / base).read_bytes(), f"{edge}: statik kare temel kareden farklı")
        stream = (package / patches).read_bytes()
        require(len(stream) >= HEADER.size + count * RECORD.size and
                HEADER.unpack_from(stream) == (b"NCP2", 2, edge, edge, count, 0), f"{edge}: NCP2 başlığı")
        records = [RECORD.unpack_from(stream, HEADER.size + i * RECORD.size) for i in range(count)]
        timing = [record[7] for record in records]
        require(timing == variant["frame_duration_ms_sequence"] and sum(timing) == 4000 and
                all(ms in {1000 // fps, (1000 + fps - 1) // fps} for ms in timing), f"{edge}: NCP2 kare zamanları")
        x, y = variant["hotspot"]["x"], variant["hotspot"]["y"]
        require(type(x) is int and type(y) is int and 0 <= x < edge and 0 <= y < edge, f"{edge}: NCP2 hotspot")
        catalog.extend(struct.pack("<4I", edge, fps, x, y))
        files.extend((patches, idle))

    destination = root / "Magma/assets/cursors/nopenium"
    destination.mkdir(parents=True, exist_ok=False)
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
