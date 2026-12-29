import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
dotnet, compiler, build = sys.argv[1], Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve()
sdk = build / "api2-sdk"
runtime = build / "nopenruntime"
catalog = json.loads((sdk / "api2.editor.json").read_text(encoding="utf-8"))
aliases = {entry["alias"]: (provider, entry["symbol"])
           for provider, entries in catalog["providers"].items() for entry in entries}


def run(args, code=0):
    result = subprocess.run(args, capture_output=True, text=True, timeout=30)
    assert result.returncode == code, (result.args, result.returncode, result.stdout, result.stderr)
    assert "Sanitizer" not in result.stderr and "runtime error:" not in result.stderr, result.stderr
    return result.stdout, result.stderr


def options(names, policies=()):
    arguments = []
    seen = set()
    for alias in names:
        provider, symbol = aliases[alias]
        if provider not in seen:
            arguments += ["--native-manifest", sdk / f"{provider}.npm2"]
            seen.add(provider)
        arguments += ["--native-import", alias, provider, symbol]
    for alias, path in policies:
        arguments += ["--host-ref", alias, "os", path, "3", "os:sandbox"]
    return arguments


with tempfile.TemporaryDirectory(dir=build) as tmp:
    work = Path(tmp)
    save = work / "save"
    save.mkdir()
    crypto = work / "kripto-depo.app"
    run([dotnet, compiler, "compile", root / "examples/kripto-depo.ns", "--katı", "-o", crypto,
         *options(["Sistem.uyum", "Kripto.aç", "Kripto.rastgele", "Kripto.şifrele",
                   "Kripto.çöz", "Kripto.eşit", "Bayt.metinden", "Bayt.metne", "Depo.aç",
                   "Depo.koy", "Depo.kaydet", "Depo.kapat", "Depo.al", "JSON.ayrıştır", "JSON.alan"],
                  [("Rastgele Yetkisi", "kripto"), ("Kayıt Yetkisi", "save")])])
    output, _ = run([runtime, "run", "--save", save, "--random", crypto])
    assert "NopenOS API 2A (API 1 compatible)" in output
    assert re.search(r"= 1\n", output)
    assert output.rstrip().endswith(" = NopenOS"), output
    snapshot = (save / "uygulama.nkv").read_bytes()
    assert snapshot.startswith(b"NKV1") and b'{"ad":"NopenOS"' not in snapshot
    _, stderr = run([runtime, "run", "--save", save, crypto], 1)
    assert "POLICY_REQUEST denied" in stderr
    print("kripto-depo.app PASS (default deny, atomic encrypted snapshot, verified readback)")
    print(output.strip())

    archive = work / "arsiv-desen.app"
    run([dotnet, compiler, "compile", root / "examples/arsiv-desen.ns", "--katı", "-o", archive,
         *options(["Saat.başlat", "Saat.ölçümü al", "Bayt.metinden", "Bayt.metne",
                   "Sıkıştırma.gzip", "Sıkıştırma.gzip aç", "Sıkıştırma.zip kur",
                   "Sıkıştırma.zip ekle", "Sıkıştırma.zip yaz", "Sıkıştırma.zip aç", "Sıkıştırma.zip oku",
                   "Desen.derle", "Desen.değiştir"])])
    output, _ = run([runtime, "run", archive])
    assert "sonuç=geçti" in output and re.search(r"= \d+\n$", output), output
    print("arsiv-desen.app PASS (Gzip, ZIP, NFA, monotonic stopwatch)")
    print(output.strip())

    source = work / "catalog.ns"
    source.write_text("1 tut.\n", encoding="utf-8")
    run([dotnet, compiler, "validate", source, "--katı", *options(aliases)])
    print(f"SDK_CATALOG PASS providers={len(catalog['providers'])} verbs={len(aliases)}")
