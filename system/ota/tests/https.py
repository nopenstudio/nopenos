#!/usr/bin/env python3
"""Isolated TLS fixture for the OTA client. Uses disposable certificates and keys."""

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time


def fixture(server, work):
    kernel = b"MZ" + bytes(range(256)) * 1400
    ramfs = bytes(range(256)) * 5200
    image = struct.pack("<8sQQ", b"NOPENIM1", len(kernel), len(ramfs)) + kernel + ramfs
    prefix = f"https://127.0.0.1:{server.server_port}/ota-stable/"

    def manifest(asset, image_hash=None, bad_signature=False):
        data = {
            "sürüm": "2.0.0",
            "kanal": "kararlı",
            "yayın tarihi": "2026-12-27T00:00:00Z",
            "commit": "0123456789abcdef" * 2 + "01234567",
            "boyut": len(image),
            "sha256": image_hash or hashlib.sha256(image).hexdigest(),
            "paket adresi": asset,
            "değişiklik notları": "İzinler ve Türkçe açıklama.\nİkinci satır.",
        }
        message = "NOPENOS-OTA-1\n" + "\n".join(str(value) for value in data.values())
        (work / "message").write_bytes(message.encode())
        signer = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(work / "key"),
             "-in", str(work / "message")], check=True, capture_output=True,
        )
        data["imza"] = bytes(64).hex() if bad_signature else signer.stdout.hex()
        return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()

    for name in ("valid", "partial", "stall", "redirect", "bad-sha", "bad-signature"):
        (work / name).write_bytes(manifest(
            f"{prefix}{name}.nimg",
            image_hash="0" * 64 if name == "bad-sha" else None,
            bad_signature=name == "bad-signature",
        ))
    (work / "bad-host").write_bytes(manifest("https://example.org/valid.nimg"))
    (work / "bad-http").write_bytes(manifest(prefix.replace("https:", "http:") + "valid.nimg"))
    server.manifest = (work / "valid").read_bytes()
    server.image = image


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def payload(self, code, body, extra=None, short=False):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if extra:
            self.send_header(*extra)
        self.end_headers()
        try:
            self.wfile.write(body[:32] if short else body)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass

    def do_GET(self):
        if self.path == "/ota-stable/nopenos-update-manifest.json":
            self.payload(200, self.server.manifest)
            return
        if self.path == "/ota-stable/redirect.nimg":
            self.payload(302, b"", ("Location", "https://example.org/valid.nimg"))
            return
        if self.path not in {
            "/ota-stable/valid.nimg", "/ota-stable/partial.nimg",
            "/ota-stable/stall.nimg", "/ota-stable/bad-sha.nimg",
        }:
            self.payload(404, b"")
            return
        requested = re.fullmatch(r"bytes=(\d+)-(\d+)", self.headers.get("Range", ""))
        if not requested:
            self.payload(416, b"")
            return
        start, last = map(int, requested.groups())
        total = len(self.server.image)
        if not 0 <= start <= last < total:
            self.payload(416, b"")
            return
        if self.path.endswith("/stall.nimg"):
            time.sleep(2)
        self.payload(206, self.server.image[start:last + 1],
                     ("Content-Range", f"bytes {start}-{last}/{total}"),
                     short=self.path.endswith("/partial.nimg"))


def main(binary):
    with tempfile.TemporaryDirectory(prefix="nopen-ota-test-", dir=os.environ.get("TMPDIR")) as loc:
        work = Path(loc)
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(work / "tls-key"),
             "-out", str(work / "tls-cert")], capture_output=True, check=True)
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(work / "key")], check=True)
        subprocess.run(
            ["openssl", "pkey", "-in", str(work / "key"), "-pubout", "-out", str(work / "pub")], check=True)
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            fixture(server, work)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(work / "tls-cert", work / "tls-key")
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                subprocess.run([binary, loc, str(server.server_port)], check=True, timeout=35)
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    main(sys.argv[1])
