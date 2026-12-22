"""Use Python's standard wire tools as independent gzip, DEFLATE and ZIP peers."""
import gzip
import io
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import zipfile
import zlib


class Sink(io.BytesIO):
    def seekable(self):
        return False

    def seek(self, *args):
        raise io.UnsupportedOperation("streaming ZIP")


executable = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(dir=sys.argv[2]) as tmp:
    directory = Path(tmp)
    payload = (b"nopen/test/" * 1200)[:12000]
    compressor = zlib.compressobj(6, zlib.DEFLATED, -15)
    (directory / "external.deflate").write_bytes(compressor.compress(payload) + compressor.flush())
    (directory / "external.gz").write_bytes(gzip.compress(payload) + gzip.compress(payload))
    contents = Sink()
    with zipfile.ZipFile(contents, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("d/data", payload)
    (directory / "external.zip").write_bytes(contents.getvalue())
    with zipfile.ZipFile(directory / "unsafe.zip", "w") as z:
        z.writestr("../outside", b"unsafe")
    with zipfile.ZipFile(directory / "link.zip", "w") as z:
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(info, "../outside")
    disproportionate = b"a" * (512 * 1024)
    with zipfile.ZipFile(directory / "bomb.zip", "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("bounded-test", disproportionate)
    (directory / "bomb.gz").write_bytes(gzip.compress(disproportionate))

    subprocess.run([executable, directory], check=True, timeout=45)
    assert zlib.decompress((directory / "ours.deflate").read_bytes(), -15) == payload
    assert gzip.decompress((directory / "ours.gz").read_bytes()) == payload
    with zipfile.ZipFile(directory / "ours.zip") as z:
        assert z.namelist() == ["veri/", "veri/İçerik.txt"]
        assert z.read("veri/İçerik.txt") == payload
    print("WIRE_INTEROP PASS Python DEFLATE/Gzip/ZIP readers", flush=True)
