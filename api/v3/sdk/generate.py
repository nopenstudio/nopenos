"""Additive API 3 SDK; API 1/2 wire bytes are regenerated without modification."""
import importlib.util
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("api1_sdk", HERE.parents[1] / "v1/sdk/generate.py")
sdk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sdk)
read_original = sdk.read_modules
def read_modules(source=sdk.SOURCE):
    result = read_original(source)
    if Path(source).resolve() == (HERE / 'modules.tsv').resolve():
        import unicodedata
        for exports in result.values():
            for exp in exports:
                exp['symbol'] = unicodedata.normalize('NFC', exp['alias'].split('.', 1)[1]).translate(str.maketrans({'I': 'ı', 'İ': 'i'})).lower()
            exports.sort(key=lambda exp: exp['symbol'].encode())
    return result
sdk.read_modules = read_modules

def generate(destination):
    source = HERE / "modules.tsv"
    modules = sdk.read_modules(source)
    for exports in modules.values():
        for export in exports:
            verb = export['alias'].split('.')[-1]
            if '_' in verb or ' ' not in verb or not all(w.isalpha() for w in verb.split(' ')):
                raise ValueError(f"API 3 requires spaced Turkish verbs: {verb}")
    # API3 capability has its own nominal identity; old manifests remain untouched.
    sdk.generate(destination, source, version=3)
    catalog = json.loads((destination / 'api3.editor.json').read_text())
    for version in (1, 2):
        previous = sdk.read_modules(HERE.parents[1] / f'v{version}/sdk/modules.tsv')
        for provider, exports in previous.items():
            (destination / f'{provider}.npm2').write_bytes(sdk.wire(provider, exports))
        catalog['providers'].update(previous)
    catalog['providers'] = dict(sorted(catalog['providers'].items()))
    catalog['counts'] = {'providers': len(catalog['providers']), 'verbs': sum(map(len, catalog['providers'].values()))}
    catalog['capabilities'] = {'os.gorev.cekirdek': {'root': 'os', 'path': 'gorev.cekirdek', 'roles': 3}}
    # New pin/unpin signatures use a distinct policy Ref, not the sandbox Ref.
    inc = destination / 'api3_modules.inc'
    text = inc.read_text()
    # Regenerate only API3 wire arrays with the nominal corrected below.
    for index, (provider, exports) in enumerate(modules.items()):
        old = sdk.wire(provider, exports)
        new = old.replace(b'\x0a\x00\x00\x00os:sandbox', b'\x0b\x00\x00\x00os:cekirdek')
        if new != old:
            import struct
            new = new[:4] + struct.pack('<I', len(new)) + new[8:]
            start = text.index(f'static const uint8_t manifest_{index}[] = {{')
            end = text.index('};', start) + 2
            lines = [f'static const uint8_t manifest_{index}[] = {{']
            for at in range(0, len(new), 16):
                lines.append('    ' + ', '.join(f'0x{x:02x}' for x in new[at:at+16]) + ',')
            lines.append('};')
            text = text[:start] + '\n'.join(lines) + text[end:]
            (destination / f'{provider}.npm2').write_bytes(new)
    inc.write_text(text)
    (destination / 'api3.editor.json').write_text(json.dumps(catalog, ensure_ascii=False, indent=2) + '\n')
if __name__ == '__main__':
    generate(Path(sys.argv[1]))
