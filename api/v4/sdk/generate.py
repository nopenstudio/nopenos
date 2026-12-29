"""Generate API 4 declarations without re-encoding older manifests."""
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("sdk1", HERE.parents[1] / "v1/sdk/generate.py")
sdk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sdk)
PERMISSIONS = {
    "os.dosya.sistem": ("dosya.sistem", "os:dosya sistemi"),
    "os.surec": ("süreç", "os:süreç"),
    "os.ucbirim": ("uçbirim", "os:uçbirim"),
    "os.us": ("üs", "os:üs"),
}


def nominal_token(nominal):
    raw = nominal.encode()
    return struct.pack("<I", len(raw)) + raw


def generate(destination, older):
    source = HERE / "modules.tsv"
    sdk.generate(destination, source, version=4)
    modules = sdk.read_modules(source)
    inc = destination / "api4_modules.inc"
    code = inc.read_text(encoding="utf-8")
    for index, (provider, exports) in enumerate(modules.items()):
        wire = sdk.wire(provider, exports).replace(
            nominal_token("os:sandbox"), nominal_token(PERMISSIONS[provider][1]))
        wire = struct.pack("<II", 0x324D504E, len(wire)) + wire[8:]
        (destination / f"{provider}.npm2").write_bytes(wire)
        start = code.index(f"static const uint8_t manifest_{index}[] = {{")
        end = code.index("};", start) + 2
        lines = [f"static const uint8_t manifest_{index}[] = {{"]
        for offset in range(0, len(wire), 16):
            lines.append("    " + ", ".join(f"0x{b:02x}" for b in wire[offset:offset+16]) + ",")
        code = code[:start] + "\n".join([*lines, "};"]) + code[end:]
    inc.write_text(code, encoding="utf-8")
    catalog = json.loads((older / "api35.editor.json").read_text(encoding="utf-8"))
    for legacy in older.glob("*.npm2"):
        if legacy.stem in modules:
            raise RuntimeError(f"provider collision: {legacy.stem}")
        shutil.copyfile(legacy, destination / legacy.name)
    catalog["version"] = 4
    catalog["providers"].update(modules)
    sdk.validate_catalog(catalog["providers"])
    catalog["capabilities"].update({
        provider: dict(root="os", path=path, roles=3, nominal=nominal)
        for provider, (path, nominal) in PERMISSIONS.items()
    })
    catalog["counts"] = dict(providers=len(catalog["providers"]),
                             verbs=sum(map(len, catalog["providers"].values())))
    (destination / "api4.editor.json").write_text(
        json.dumps(catalog, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    generate(Path(sys.argv[1]), Path(sys.argv[2]))
