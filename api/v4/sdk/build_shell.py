from pathlib import Path
import subprocess
import sys

from generate import PERMISSIONS, sdk

HERE = Path(__file__).resolve().parent


def compile_app(dotnet, compiler, source, output, sdk_dir, groups, policies, only=None):
    catalog = sdk.read_modules(HERE / "modules.tsv")
    catalog.update(sdk.read_modules(HERE.parents[1] / "v1/sdk/modules.tsv"))
    args = [dotnet, compiler, "compile", source, "-o", output]
    for provider in groups:
        args.extend(["--native-manifest", sdk_dir / f"{provider}.npm2"])
        for export in catalog[provider]:
            if only is None or export["alias"] in only:
                args.extend(["--native-import", export["alias"], provider, export["symbol"]])
    for label, provider in policies:
        path, nominal = PERMISSIONS.get(provider, ("konsol", "os:sandbox"))
        args.extend(["--host-ref", label, "os", path, "3", nominal])
    result = subprocess.run(args)
    if result.returncode:
        raise SystemExit(result.returncode)


def main():
    dotnet, compiler, build, sdk_dir = sys.argv[1:]
    build, sdk_dir = Path(build), Path(sdk_dir)
    common = [("Konsol Yetkisi", "os.konsol"), ("Uçbirim Yetkisi", "os.ucbirim")]
    compile_app(dotnet, compiler, HERE.parent / "examples/kabuk.ns", build / "kabuk.app", sdk_dir,
                ["os.konsol", "os.metin", "os.dosya.sistem", "os.surec", "os.ucbirim"],
                common + [("Dizin Yetkisi", "os.dosya.sistem"), ("Süreç Yetkisi", "os.surec")])
    compile_app(dotnet, compiler, HERE.parent / "examples/us.ns", build / "kabuk-us.app", sdk_dir,
                ["os.konsol", "os.metin", "os.ucbirim", "os.us"], common + [("Üs Yetkisi", "os.us")])


if __name__ == "__main__":
    main()
