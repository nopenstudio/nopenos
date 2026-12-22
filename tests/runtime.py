import subprocess
import sys
import tempfile
from pathlib import Path


runtime, fixture = (Path(arg).resolve() for arg in sys.argv[1:])

run = subprocess.run([runtime, "run", fixture], capture_output=True, text=True)
assert run.returncode == 0 and "] = 8" in run.stdout, (run.stdout, run.stderr)

with tempfile.TemporaryDirectory(dir=runtime.parent) as folder:
    invalid = Path(folder) / "invalid.app"
    invalid.write_bytes(b"not a NopenScript package")
    run = subprocess.run([runtime, "run", invalid], capture_output=True, text=True)
    assert run.returncode == 1 and "app error" in run.stderr, (run.stdout, run.stderr)

print("NopenRuntime: valid app returned 8 and invalid app was rejected")
