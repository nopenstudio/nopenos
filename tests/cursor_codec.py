#!/usr/bin/env python3
"""Compare the native NCP1 loader with the supplied lossless pixel digests."""

import argparse
import ctypes
import ctypes.util
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from PIL import Image


def run(binary, base, patch, check=True):
    return subprocess.run([binary, base, patch], check=check, capture_output=True, text=True)


def invalid_inputs(binary, package):
    variant = package / "delta/32_15fps"
    base = variant / "base.png"
    original = (variant / "patches.ncp").read_bytes()
    first_payload = struct.unpack_from("<Q", original, 20 + 32 + 24)[0]
    cases = {
        "magic": (0, b"BAD!"), "version": (4, struct.pack("<I", 2)),
        "width": (8, struct.pack("<I", 0xFFFFFFFF)), "count": (16, struct.pack("<I", 241)),
        "coordinate": (52, struct.pack("<I", 33)), "raw bytes": (72, bytes(4)),
        "offset": (76, struct.pack("<Q", (1 << 64) - 1)),
        "payload": (first_payload, bytes(4)),
    }
    with tempfile.TemporaryDirectory(dir=package.parent) as temporary:
        candidate = Path(temporary) / "broken.ncp"
        for label, (offset, replacement) in cases.items():
            candidate.write_bytes(original[:offset] + replacement + original[offset + len(replacement):])
            result = run(binary, base, candidate, check=False)
            assert result.returncode == (4 if label == "payload" else 3), (label, result.returncode, result.stderr)
        candidate.write_bytes(original[:-1])
        assert run(binary, base, candidate, check=False).returncode == 3

        # Frame 1 clears an opaque red pixel and preserves the exact invisible RGB.
        # Frame 2 restores the base and replaces a different pixel.
        raw = bytes((255, 0, 0, 255, 0, 255, 0, 255))
        rgba = [bytes((1, 2, 3, 0)), bytes((4, 5, 6, 128))]
        zstd = ctypes.CDLL(ctypes.util.find_library("zstd"))
        zstd.ZSTD_compress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        zstd.ZSTD_compress.restype = ctypes.c_size_t
        parts = []
        for data in rgba:
            result = ctypes.create_string_buffer(64)
            count = zstd.ZSTD_compress(result, len(result), data, len(data), 1)
            assert 0 < count <= len(result)
            parts.append(result.raw[:count])
        records = bytes(32)
        offset = 20 + 3 * 32
        for x, part in enumerate(parts):
            records += struct.pack("<6IQ", x, 0, 1, 1, len(part), 4, offset)
            offset += len(part)
        base_png = Path(temporary) / "base.png"
        Image.frombytes("RGBA", (2, 1), raw).save(base_png)
        candidate.write_bytes(struct.pack("<4sIIII", b"NCP1", 1, 2, 1, 3) + records + b"".join(parts))
        decoded = run(binary, base_png, candidate)
        hashes = [row.split()[1] for row in decoded.stdout.splitlines()]
        assert hashes == [hashlib.sha256(px).hexdigest()
                          for px in (raw, rgba[0] + raw[4:], raw[:4] + rgba[1])]
    print("PASS malformed NCP1 and Zstd, exact alpha replacement, base restored between frames")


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
        variant = package / "delta" / name
        result = run(binary, variant / "base.png", variant / "patches.ncp")
        actual = [row.split()[1] for row in result.stdout.splitlines()]
        assert actual == hashes, f"{name}: native RGBA differs"
        total += len(hashes)
        print(f"{name} PASS {result.stderr.strip()}")
    invalid_inputs(binary, package)
    print(f"PASS {total} native RGBA frames match the supplied hashes")


if __name__ == "__main__":
    main()
