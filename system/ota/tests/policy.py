#!/usr/bin/env python3
"""Verify a real .app cannot request the reserved update policy by default."""

from pathlib import Path
import subprocess
import sys
import tempfile


def main(dotnet, compiler, runtime, build):
    source = Path(__file__).with_name("yetkisiz.ns").resolve()
    with tempfile.TemporaryDirectory(prefix="ota-policy-", dir=build) as work:
        for path_token, policy_name in (("güncelleme", "os:güncelleme"), ("guncelleme", "os:guncelleme")):
            app = Path(work) / f"yetkisiz-{path_token}.app"
            subprocess.run([
                dotnet, compiler, "compile", source, "--katı", "-o", app,
                "--host-ref", "Güncelleme Yetkisi", "os", path_token, "3", policy_name,
            ], check=True)
            denied = subprocess.run([runtime, "run", app], capture_output=True, text=True)
            assert denied.returncode != 0 and "default-DENY" in denied.stderr, denied
            print(f"PASS .app POLICY_REQUEST {policy_name} default-DENY")
            print(denied.stderr.rstrip())


if __name__ == "__main__":
    main(*sys.argv[1:])
