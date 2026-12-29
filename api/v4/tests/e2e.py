#!/usr/bin/env python3
"""Run the real NopenScript compiler products with API 4 and older SDK manifests."""
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent


def run(command, **kwargs):
    return subprocess.run(command, capture_output=True, text=True, timeout=35, **kwargs)


def cpu_ticks(pid):
    # stat fields 14/15 after the closing ')' of the process name.
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


def shell(runtime, binary, build, sanitized=False):
    with tempfile.TemporaryDirectory(prefix="api4-e2e-", dir=build) as temporary:
        root = Path(temporary)
        (root / "Alt Dizin").mkdir()
        command = [runtime, "run", "--shell", "--fs-root", root, "--exec-allow", binary,
                   build / "kabuk.app"]
        script = "\n".join([
            "konum", "liste", "git Alt Dizin", "konum", "yaz görev.txt İzmir ışık",
            "oku görev.txt", f"çalıştır {binary} ; | $(düz)", "çalıştır /yok",
            "ortam durum", "geçmiş", "çıkış", "",
        ])
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, bufsize=0) as process:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    assert selector.select(8), "shell did not start"
                    first = process.stdout.readline()
                assert first.startswith(b"NopenShell"), first
                before = cpu_ticks(process.pid)
                time.sleep(0.24)
                after = cpu_ticks(process.pid)
                assert after-before <= 1, (before, after)
                stdout, stderr = process.communicate(script.encode(), timeout=12)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
        output = (first + stdout).decode()
        errors = stderr.decode()
        assert process.returncode == 0, (output, errors, process.returncode)
        assert "Sanitizer" not in errors and "runtime error:" not in errors, errors
        assert "/Alt Dizin" in output and "İzmir ışık" in output and "; | $(düz)" in output, output
        assert "Üs yetkisi bu oturumda kapalı." in output and "Program başlatılamadı." in output, output
        assert (root / "Alt Dizin" / "görev.txt").read_text(encoding="utf-8") == "İzmir ışık"
        assert output.count("NopenShell") == 1
        print(f"PASS kabuk.app persistent foreground sanitized={sanitized} idle_cpu_ticks={after-before}")
        print(output.rstrip())
        denied = run([runtime, "run", build / "kabuk.app"], input="çıkış\n")
        assert denied.returncode != 0 and "default-DENY" in denied.stderr, denied
        admin_denied = run([runtime, "run", "--terminal", "--console", build / "kabuk-us.app"], input="çıkış\n")
        assert admin_denied.returncode != 0 and "default-DENY" in admin_denied.stderr, admin_denied
        print("PASS Runtime legacy deny gate and os:us default deny for elevated package")


def manifests(build):
    old = build / "api35-sdk"
    new = build / "api4-sdk"
    seal = HERE.parent / "sdk" / "npm2-v2.sha256"
    hashes = {name: digest for digest, name in (line.split() for line in seal.read_text().splitlines())}
    previous = {p.name for p in old.glob("*.npm2")}
    assert len(previous) == 16 and previous < set(hashes)
    assert {p.name for p in new.glob("*.npm2")} == set(hashes)
    for name, digest in hashes.items():
        data = (new / name).read_bytes()
        assert sha256(data).hexdigest() == digest, name
        if name in previous:
            assert (old / name).read_bytes() == data, name
    catalog = json.loads((new / "api4.editor.json").read_text(encoding="utf-8"))
    additions = Counter({name: len(verbs) for name, verbs in catalog["providers"].items()
                         if f"{name}.npm2" not in previous})
    assert additions == {"os.dosya.sistem":15,"os.surec":15,"os.ucbirim":7,"os.us":12}, additions
    assert catalog["counts"] == {"providers":20,"verbs":273}, catalog["counts"]
    print(f"PASS manifest_bytes=identical api35_providers={len(previous)} total_providers=20 total_verbs=273")


def main():
    build = Path(sys.argv[1]).resolve()
    sanitized = Path(sys.argv[2]).resolve()
    manifests(build)
    program = Path("/bin/echo").resolve()
    shell(build / "nopenruntime", program, build)
    os.environ["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
    os.environ["UBSAN_OPTIONS"] = "halt_on_error=1"
    shell(sanitized, program, build, sanitized=True)


if __name__ == "__main__":
    main()
