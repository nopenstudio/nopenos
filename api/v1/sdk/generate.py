"""Generate NPM2 wire descriptors and a native export table from modules.tsv."""
from collections import defaultdict
import json
from pathlib import Path
import struct
import sys
import unicodedata

SOURCE = Path(__file__).with_name("modules.tsv")
TYPES = {"I": (1, 2, 0), "D": (2, 2, 0), "T": (5, 2, 0), "L": (7, 2, 0),
         "B": (7, 2, 0), "P": (9, 3, 1)}


def read_modules(source=SOURCE):
    modules = defaultdict(list)
    for line in source.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        provider, alias, operation, args, result = line.split("|")
        canonical = unicodedata.normalize("NFC", alias.replace(".", "").replace(" ", "")).translate(
            str.maketrans({"I": "ı", "İ": "i"})).lower()
        modules[provider].append(dict(alias=alias, symbol=canonical, operation=operation,
                                      arguments=args, result=result))
    for exports in modules.values():
        exports.sort(key=lambda item: item["symbol"].encode())
        assert len({v["symbol"] for v in exports}) == len(exports)
    return dict(sorted(modules.items()))


def wire(provider, exports):
    module = provider.encode()
    data = bytearray(module)
    for exp in exports:
        name = exp["symbol"].encode()
        args = exp["arguments"]
        data.extend(struct.pack("<I", len(name)) + name + struct.pack("<III", len(args), 0, 8))
        for arg in args:
            nominal = b"os:sandbox" if arg == "P" else b""
            data.extend(struct.pack("<IIII", *TYPES[arg], len(nominal)) + nominal)
    return struct.pack("<IIII", 0x324D504E, len(data) + 16, len(module), len(exports)) + data


def generate(destination, source=SOURCE, version=1, combined=False):
    destination.mkdir(parents=True, exist_ok=True)
    modules = read_modules(source)
    catalog = modules
    if combined:
        original = read_modules()
        if modules.keys() & original.keys():
            raise ValueError("API 2A providers cannot replace API 1")
        for provider, exports in original.items():
            (destination / f"{provider}.npm2").write_bytes(wire(provider, exports))
        catalog = dict(sorted((original | modules).items()))
    (destination / f"api{version}.editor.json").write_text(
        json.dumps({"version": version, "types": {"I": "Tam Sayı", "D": "Ondalık", "T": "Yazı", "L": "Liste",
                              "B": "Bayt Listesi", "P": "os:sandbox"}, "providers": catalog,
                    "reservedProviders": {"os.ag": {"phase": 2, "policy": "os:ag"}}},
                   ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    entries, lines = [], ["/* Generated from sdk/modules.tsv by sdk/generate.py. */"]
    for index, (provider, exports) in enumerate(modules.items()):
        data = wire(provider, exports)
        (destination / f"{provider}.npm2").write_bytes(data)
        lines.append(f"static const uint8_t manifest_{index}[] = {{")
        for offset in range(0, len(data), 16):
            lines.append("    " + ", ".join(f"0x{x:02x}" for x in data[offset:offset + 16]) + ",")
        lines.append("};")
        for symbol, exp in enumerate(exports):
            lines.extend([
                f"static np_status NP_CALL native_{index}_{symbol}(np_context *vm, const np_api_v1 *api,",
                "                                                 const np_call_v1 *call)",
                "{",
                f"    return bridge(vm, api, call, OP_{exp['operation']}, \"{exp['arguments']}\");",
                "}",
            ])
        lines.append(f"static const np_export_v1 exports_{index}[] = {{")
        for symbol in range(len(exports)):
            lines.append(f"    {{sizeof(np_export_v1), {symbol}, native_{index}_{symbol}}},")
        lines.extend(["};",
                      f"static const np_module_v1 module_{index} = {{",
                      f"    sizeof(np_module_v1), 1, 1, {len(exports)},",
                      f"    manifest_{index}, sizeof(manifest_{index}), exports_{index}",
                      "};"])
        entries.append(f'    {{"{provider}", &module_{index}}},')
    lines.append("static const struct npa_module modules[] = {")
    lines.extend(entries)
    lines.append("};")
    (destination / f"api{version}_modules.inc").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    generate(Path(sys.argv[1]))
