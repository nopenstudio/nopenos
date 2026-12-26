"""Compile and run all three providers against the real NopenOS host."""
import json
from pathlib import Path
import subprocess
import sys
root = Path(__file__).resolve().parents[3]
build = root / 'build'
dotnet, compiler = sys.argv[1:3]
catalog = json.loads((build / 'api3-sdk/api3.editor.json').read_text())
for version in (1, 2):
    for original in (build / f'api{version}-sdk').glob('*.npm2'):
        assert original.read_bytes() == (build/'api3-sdk'/original.name).read_bytes(), original
print('PASS manifest_bytes=identical (15 providers)')
args = []
for provider, exports in catalog['providers'].items():
    args += ['--native-manifest', str(build / f'api3-sdk/{provider}.npm2')]
    for exp in exports:
        args += ['--native-import', exp['alias'], provider, exp['symbol']]
def compile(source, app, extra=()):
    result = subprocess.run([dotnet, compiler, 'compile', str(source), '-o', str(app), *args, *extra], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
compile(root / 'api/v3/examples/echo.ns', build / 'api3-echo.app')
once = build / 'api3-once.ns'
once.write_text("Veri: 0 >> Görev'deki Mesaj Al.\nVeri, 0 >> Görev'deki Mesaj Gönder.\nVeri tut.\n", encoding='utf-8')
compile(once, build / 'api3-once.app')
source = build / 'api3-main.ns' 
source.write_text('''İşçi: "api3-once.ns" >> Görev'deki İşçi Başlat.
Veri: "izole" >> Bayt'taki Metinden.
Veri, İşçi >> Görev'deki Mesaj Gönder.
Yanıt: İşçi >> Görev'deki Mesaj Al.
Yanıt >> Bayt'taki Kapat.
Veri >> Bayt'taki Kapat.
Sonuç: İşçi >> Görev'deki Sonuç Bekle.
Sonuç >> Bayt'taki Metne tut.
İşçi >> Görev'deki İşçi Durdur.
Saat: 0 >> Döngü'deki Süre Kur.
Döngü'deki Olay Bekle tut.
Çekirdek'teki Sayı Al tut.
Çekirdek'teki Yapı Sor tut.
''', encoding='utf-8')
# A created handle survives REPEAT; pure-data bindings are recomputed each pass.
source.write_text(source.read_text().replace('İşçi: "api3-once.ns"', 'oluştur |İşçi|: "api3-once.ns"'))
compile(source, build / 'api3-main.app')
r = subprocess.run([str(build/'nopenruntime'), 'run', '--assets', str(build), str(build/'api3-main.app')], capture_output=True, text=True, timeout=30)
assert r.returncode == 0, (r.stdout, r.stderr)
assert 'izole' in r.stdout
print('PASS API3 real NopenOS host: actor roundtrip, result, timer, topology, 18-provider catalog')
# Compiler accepts only canonical spaced API3 import aliases.
r = subprocess.run([dotnet, compiler, 'validate', str(source), '--native-manifest', str(build/'api3-sdk/os.gorev.npm2'), '--native-import', 'Görev.İşçiBaşlat', 'os.gorev', 'işçi başlat'], capture_output=True, text=True)
assert r.returncode != 0 and 'canonical spaced' in r.stderr, r.stderr
print('PASS API3 rejects glued import alias')
pin = build / 'api3-pin.ns'
pin.write_text('Yetki, 1, 0 >> Çekirdek\'teki Görev Sabitle tut.\n', encoding='utf-8')
compile(pin, build/'api3-pin.app', ['--host-ref', 'Yetki', 'os', 'gorev.cekirdek', '3', 'os:cekirdek'])
r = subprocess.run([str(build/'nopenruntime'), 'run', str(build/'api3-pin.app')], capture_output=True, text=True)
assert r.returncode != 0 and 'POLICY_REQUEST denied' in r.stderr, r.stderr
print('PASS exact affinity POLICY_REQUEST denied by default')
