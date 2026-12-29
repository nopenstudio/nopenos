import json
from pathlib import Path
import subprocess
import sys
import tempfile

from generate import PERMISSIONS

HERE = Path(__file__).resolve().parent


def imports(catalog, sdk_dir, groups):
    args = []
    for provider in groups:
        args.extend(["--native-manifest", sdk_dir / f"{provider}.npm2"])
        for export in catalog[provider]:
            args.extend(["--native-import", export["alias"], provider, export["symbol"]])
    return args


def compile_app(dotnet, compiler, source, output, sdk_dir, catalog, groups, policies):
    args = [dotnet, compiler, "compile", source, "--katı", "-o", output,
            *imports(catalog, sdk_dir, groups)]
    for label, provider in policies:
        path, nominal = PERMISSIONS.get(provider, ("konsol", "os:sandbox"))
        args.extend(["--host-ref", label, "os", path, "3", nominal])
    subprocess.run(args, check=True)


def main():
    dotnet, compiler, build, sdk_dir = sys.argv[1:]
    build, sdk_dir = Path(build), Path(sdk_dir)
    catalog = json.loads((sdk_dir / "api4.editor.json").read_text(encoding="utf-8"))["providers"]
    with tempfile.TemporaryDirectory(dir=build, prefix="sdk-v2-") as tmp:
        sample = Path(tmp) / "katalog.ns"
        sample.write_text("1 tut.\n", encoding="utf-8")
        subprocess.run([dotnet, compiler, "validate", sample, "--katı",
                        *imports(catalog, sdk_dir, catalog)], check=True)
    print(f"PASS v2 strict import catalog providers={len(catalog)} verbs={sum(map(len, catalog.values()))}")
    common = [("Konsol Yetkisi", "os.konsol"), ("Uçbirim Yetkisi", "os.ucbirim")]
    compile_app(dotnet, compiler, HERE.parent / "examples/kabuk.ns", build / "kabuk.app", sdk_dir, catalog,
                ["os.konsol", "os.metin", "os.dosya.sistem", "os.surec", "os.ucbirim"],
                common + [("Dizin Yetkisi", "os.dosya.sistem"), ("Süreç Yetkisi", "os.surec")])
    compile_app(dotnet, compiler, HERE.parent / "examples/us.ns", build / "kabuk-us.app", sdk_dir, catalog,
                ["os.konsol", "os.metin", "os.ucbirim", "os.us"], common + [("Üs Yetkisi", "os.us")])


if __name__ == "__main__":
    main()
