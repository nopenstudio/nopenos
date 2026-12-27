import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk"))
from generate import read_modules

dotnet = sys.argv[1]
compiler = Path(sys.argv[2]).resolve()
build = Path(sys.argv[3]).resolve()
sdk = build / "api1-sdk"
runtime = build / "nopenruntime"
modules = read_modules()


def run(command, *, expected=0):
    proc = subprocess.run(command, text=True, capture_output=True, timeout=30)
    if proc.returncode != expected:
        raise AssertionError((command, proc.returncode, proc.stdout, proc.stderr))
    return proc.stdout, proc.stderr


def compile_options(names, policies):
    native = []
    seen = set()
    for alias in names:
        for provider, entries in modules.items():
            entry = next((item for item in entries if item["alias"] == alias), None)
            if entry:
                if provider not in seen:
                    native += ["--native-manifest", sdk / f"{provider}.npm2"]
                    seen.add(provider)
                native += ["--native-import", alias, provider, entry["symbol"]]
                break
        else:
            raise AssertionError(f"Unknown alias {alias}")
    for name, policy in policies:
        native += ["--host-ref", name, "os", policy, "3", "os:sandbox"]
    return native


def compile_from(source, destination, names, extras=(), policies=()):
    run([dotnet, compiler, "compile", source, "-o", destination,
         *compile_options(names, policies), *extras])


def bind_example(folder, stem, names, extras=(), policies=()):
    dst = folder / f"{stem}.app"
    compile_from(ROOT / "examples" / f"{stem}.ns", dst, names, extras, policies)
    return dst


with tempfile.TemporaryDirectory(dir=build) as name:
    folder = Path(name)
    assets, saves = folder / "assets", folder / "save"
    assets.mkdir()
    saves.mkdir()
    (assets / "renkler.json").write_text('{"ad":"ışık"}', encoding="utf-8")
    json_app = bind_example(
        folder, "json-sozluk",
        ["Dosya.Varlıkları Aç", "Dosya.Varlık Oku", "JSON.Ayrıştır", "JSON.Alan", "JSON.Kapat", "JSON.Üret",
         "Koleksiyon.Sözlük.Oluştur", "Koleksiyon.Sözlük.Koy", "Koleksiyon.Sözlük.Al",
         "Koleksiyon.Kapat", "Metin.Büyük Harf"],
        policies=[("Varlık Yetkisi", "assets")],
    )
    stdout, _ = run([runtime, "run", "--assets", assets, json_app])
    assert " = IŞIK\n" in stdout and '{"renk":"ışık"}' in stdout, stdout
    print(f"json-sozluk.app PASS {stdout.strip()}")
    _, stderr = run([runtime, "run", json_app], expected=1)
    assert "POLICY_REQUEST denied" in stderr, stderr
    print("json-sozluk.app POLICY_REQUEST default deny PASS")

    nbl = folder / "ozet.nbl"
    compile_from(ROOT / "examples" / "ozet.nbl.ns", nbl, ["Kodlama.SHA256"],
                 ["--module", "ozet", "--export", "Özetle"])
    hash_app = bind_example(
        folder, "ozet-kaydet",
        ["Dosya.Kayıtları Aç", "Dosya.Kaydet", "Dosya.Oku", "Dosya.Kapat", "Kodlama.SHA256"],
        ["--reference", nbl, "--import", "Özetle", "ozet", "özetle"],
        [("Kayıt Yetkisi", "save")],
    )
    stdout, _ = run([runtime, "run", "--save", saves, "--lib", nbl, hash_app])
    expected = hashlib.sha256(b"abc").hexdigest()
    assert stdout.strip().endswith(f" = {expected}"), stdout
    assert list(saves.iterdir()) == [saves / "sha256.txt"]
    assert (saves / "sha256.txt").read_text() == expected
    print(f"ozet-kaydet.app + ozet.nbl PASS {stdout.strip()}")

    core = bind_example(
        folder, "cekirdek", ["Sistem.Sürüm", "Metin.Uzunluk", "Matematik.Karekök",
                             "Zaman.Bekle", "Kodlama.Hex Kodla", "Konsol.Aç",
                             "Konsol.Sayı Yazdır", "Konsol.Kapat"],
        policies=[("Konsol Yetkisi", "konsol")],
    )
    stdout, _ = run([runtime, "run", "--console", core])
    for marker in ("42\n", " = NopenOS API 1", " = 6\n", " = 3", " = 616263"):
        assert marker in stdout, (marker, stdout)
    print("cekirdek.app PASS")
    print(stdout.strip())

    for case in ("Metin.", '"abc" >> Metin.', 'Metin\'deki Uzunluk("abc").'):
        source = folder / "invalid.ns"
        source.write_text(case, encoding="utf-8")
        run([dotnet, compiler, "validate", source, *compile_options(["Metin.Uzunluk"], ())], expected=1)
    print("Nesne and parenthesized-call rejection PASS (3/3)")
    source = folder / "catalog.ns"
    source.write_text("1 tut.\n", encoding="utf-8")
    aliases = [entry["alias"] for entries in modules.values() for entry in entries]
    run([dotnet, compiler, "validate", source, *compile_options(aliases, ())])
    print(f"SDK catalog PASS providers={len(modules)} verbs={len(aliases)}")

    source.write_text("Kayıt Yetkisi >> Dosya'daki Varlıkları Aç.\n", encoding="utf-8")
    denied = folder / "wrong-capability.app"
    compile_from(source, denied, ["Dosya.Varlıkları Aç"],
                 policies=[("Kayıt Yetkisi", "save")])
    _, stderr = run([runtime, "run", "--assets", assets, "--save", saves, denied], expected=1)
    assert "app error 6" in stderr, stderr
    print("Wrong POLICY_REQUEST root capability PASS")

    # Optional CMake fixtures exercise the dynamic loader and cancellation into a pending native call.
    if len(sys.argv) == 5:
        dynamic = Path(sys.argv[4]).resolve()
        plugin = dynamic / "libnopen_os_kodlama.so"
        embed = dynamic / "api1-embed-test"
        package = folder / "dynamic.app"
        source = folder / "dynamic.ns"
        source.write_text('"abc" >> Kodlama\'daki SHA256 tut.\n', encoding="utf-8")
        compile_from(source, package, ["Kodlama.SHA256"])
        digest = hashlib.sha256(plugin.read_bytes()).hexdigest()
        stdout, _ = run([embed, package, plugin, digest])
        print(stdout.strip())
        _, stderr = run([embed, package, plugin, "0" * 64], expected=1)
        assert "SHA-256" in stderr or "SHA256" in stderr, stderr
        print("NPM2 shared provider digest mismatch PASS")
        source.write_text("10000 >> Zaman'daki Bekle.\n", encoding="utf-8")
        compile_from(source, package, ["Zaman.Bekle"])
        stdout, _ = run([embed, package])
        print(stdout.strip())
