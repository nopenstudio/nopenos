"""Generate the additive API 2A NPM2 providers and combined Editor catalog."""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("api1_generate", HERE.parents[1] / "v1/sdk/generate.py")
sdk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sdk)

if __name__ == "__main__":
    sdk.generate(Path(sys.argv[1]), HERE / "modules.tsv", version=2, combined=True)
