"""Generate the additive API 3.5 os.ag NPM2 provider and combined Editor catalog."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("api1_generate", HERE.parents[1] / "v1/sdk/generate.py")
sdk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sdk)


def patch_ag_nominal(raw: bytes) -> bytes:
    """Replace default os:sandbox policy nominal with os:ag for os.ag provider."""
    old_token = struct.pack("<I", len(b"os:sandbox")) + b"os:sandbox"
    new_token = struct.pack("<I", len(b"os:ag")) + b"os:ag"
    patched = raw.replace(old_token, new_token)
    if patched != raw:
        patched = patched[:4] + struct.pack("<I", len(patched)) + patched[8:]
    return patched


def generate(destination: Path) -> None:
    source = HERE / "modules.tsv"
    destination.mkdir(parents=True, exist_ok=True)
    sdk.generate(destination, source, version=35, combined=False)

    # Patch os.ag manifest nominal from os:sandbox -> os:ag in both .npm2 and .inc
    modules = sdk.read_modules(source)
    inc_path = destination / "api35_modules.inc"
    inc_text = inc_path.read_text(encoding="utf-8")
    for index, (provider, exports) in enumerate(modules.items()):
        raw = sdk.wire(provider, exports)
        patched = patch_ag_nominal(raw)
        (destination / f"{provider}.npm2").write_bytes(patched)
        if patched != raw:
            start = inc_text.index(f"static const uint8_t manifest_{index}[] = {{")
            end = inc_text.index("};", start) + 2
            lines = [f"static const uint8_t manifest_{index}[] = {{"]
            for offset in range(0, len(patched), 16):
                lines.append("    " + ", ".join(f"0x{b:02x}" for b in patched[offset:offset + 16]) + ",")
            lines.append("};")
            inc_text = inc_text[:start] + "\n".join(lines) + inc_text[end:]
    inc_path.write_text(inc_text, encoding="utf-8")

    # Emit byte-for-byte identical API 1 and API 2A manifests + combined catalog
    catalog = json.loads((destination / "api35.editor.json").read_text(encoding="utf-8"))
    for ver in (1, 2):
        prev = sdk.read_modules(HERE.parents[1] / f"v{ver}/sdk/modules.tsv")
        for provider, exports in prev.items():
            (destination / f"{provider}.npm2").write_bytes(sdk.wire(provider, exports))
        catalog["providers"].update(prev)
    sdk.validate_catalog(catalog["providers"])
    catalog["providers"] = dict(sorted(catalog["providers"].items()))
    catalog.pop("reservedProviders", None)
    catalog["capabilities"] = {
        "os.ag": {"root": "os", "path": "ag", "roles": 3, "nominal": "os:ag"}
    }
    catalog["counts"] = {
        "providers": len(catalog["providers"]),
        "verbs": sum(len(v) for v in catalog["providers"].values()),
    }
    (destination / "api35.editor.json").write_text(
        json.dumps(catalog, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    generate(Path(sys.argv[1]))
