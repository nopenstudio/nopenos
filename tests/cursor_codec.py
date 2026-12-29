#!/usr/bin/env python3
"""Compare the integrated NCP2 decoder and scheduler with the asset contract."""

import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from stage_cursor import stage_cursor


def run(binary, base, patch, check=True):
    return subprocess.run([binary, base, patch], check=check, capture_output=True, text=True)


def invalid_inputs(binary, package, root):
    variant = package / "assets/64"
    idle = variant / "static_idle.png"
    original = (variant / "frames.ncp2").read_bytes()
    second = 24 + 40
    third = second + 40
    first_payload = struct.unpack_from("<Q", original, second + 24)[0]
    cases = {
        "magic": (0, b"BAD!", 3),
        "version": (4, struct.pack("<I", 1), 3),
        "width": (8, struct.pack("<I", 0xffffffff), 3),
        "count": (16, struct.pack("<I", 121), 3),
        "flags": (20, struct.pack("<I", 1), 3),
        "coordinates": (second, struct.pack("<I", 65), 3),
        "raw byte count": (second + 20, bytes(4), 3),
        "offset": (second + 24, struct.pack("<Q", (1 << 64) - 1), 3),
        "overlap": (third + 24, struct.pack("<Q", first_payload), 3),
        "timing": (second + 32, bytes(4), 3),
        "payload": (first_payload, bytes(4), 4),
    }
    candidate = root / "broken.ncp2"
    for name, (offset, replacement, code) in cases.items():
        candidate.write_bytes(original[:offset] + replacement + original[offset + len(replacement):])
        result = run(binary, idle, candidate, check=False)
        assert result.returncode == code, (name, result.returncode, result.stderr)
    candidate.write_bytes(original[:-1])
    assert run(binary, idle, candidate, check=False).returncode == 3
    print("PASS NCP2 malformed header/rect/overlap/offset/timing, truncation and corrupt Zstd")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("package", type=Path)
    args = parser.parse_args()
    package, binary = args.package.resolve(), args.binary.resolve()
    subprocess.run([binary], check=True)
    expected = json.loads((package / "pixel_sha256.json").read_text())
    total = 0
    for name, hashes in expected.items():
        variant = package / "assets" / name
        result = run(binary, variant / "static_idle.png", variant / "frames.ncp2")
        actual = [row.split()[1] for row in result.stdout.splitlines()]
        assert actual == hashes, f"{name}: native RGBA differs"
        total += len(hashes)
        print(result.stderr.strip(), flush=True)
    assert total == 240
    with tempfile.TemporaryDirectory(dir=binary.parent) as temporary:
        root = Path(temporary)
        stage_cursor(package, root)
        staged = root / "Magma/assets/cursors/nopenium"
        assert all(file.stat().st_mode & 0o777 == 0o444 for file in staged.rglob("*") if file.is_file())
        assert sum(file.stat().st_size for file in staged.rglob("*") if file.is_file()) < 1_900_000
        subprocess.run([binary, "--theme", staged], check=True)
        invalid_inputs(binary, package, root)
    print(f"PASS {total}/{total} native RGBA frame hashes, XOR loop rewind and read-only staging")


if __name__ == "__main__":
    main()
