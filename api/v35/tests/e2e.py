"""End-to-end NopenScript .ns -> .app -> nopenruntime bot test against local HTTP/HTTPS + WS/WSS Gateway."""
import base64
import hashlib
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

root = Path(__file__).resolve().parents[1]
dotnet, compiler, build = sys.argv[1], Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve()
sdk = build / "api35-sdk"
runtime = build / "nopenruntime"
catalog = json.loads((sdk / "api35.editor.json").read_text(encoding="utf-8"))
aliases = {
    entry["alias"]: (provider, entry["symbol"])
    for provider, entries in catalog["providers"].items()
    for entry in entries
}


def run(args, code=0):
    res = subprocess.run(args, capture_output=True, text=True, timeout=30)
    assert res.returncode == code, (res.args, res.returncode, res.stdout, res.stderr)
    assert "Sanitizer" not in res.stderr, res.stderr
    return res.stdout, res.stderr


def compile_options(names, policies=()):
    args = []
    seen = set()
    for alias in names:
        provider, symbol = aliases[alias]
        if provider not in seen:
            args += ["--native-manifest", str(sdk / f"{provider}.npm2")]
            seen.add(provider)
        args += ["--native-import", alias, provider, symbol]
    for alias, path, nominal in policies:
        args += ["--host-ref", alias, "os", path, "3", nominal]
    return args


def recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("premature EOF")
        buf.extend(chunk)
    return bytes(buf)


def ws_send(conn, opcode, payload: bytes, fin=True):
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    plen = len(payload)
    if plen <= 125:
        hdr = bytes([b0, plen])
    else:
        hdr = struct.pack("!BBH", b0, 126, plen)
    conn.sendall(hdr + payload)


def ws_recv_masked(conn):
    h = recv_exact(conn, 2)
    opcode = h[0] & 0x0F
    masked = (h[1] & 0x80) != 0
    assert masked, "Client WebSocket frame MUST be masked!"
    plen = h[1] & 0x7F
    if plen == 126:
        plen = struct.unpack("!H", recv_exact(conn, 2))[0]
    elif plen == 127:
        plen = struct.unpack("!Q", recv_exact(conn, 8))[0]
    mask = recv_exact(conn, 4)
    data = bytearray(recv_exact(conn, plen))
    for i in range(plen):
        data[i] ^= mask[i & 3]
    return opcode, bytes(data)


class FakeGatewayServer:
    def __init__(self, use_tls=False, certfile=None, keyfile=None):
        self.use_tls = use_tls
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(8)
        self.ssl_ctx = None
        if use_tls:
            self.ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            self.ssl_ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
        self.events = []
        self.stop_flag = False
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_flag = True
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=3)

    def _serve(self):
        scheme_ws = "wss" if self.use_tls else "ws"
        while not self.stop_flag:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                break
            conn = raw
            try:
                if self.ssl_ctx:
                    conn = self.ssl_ctx.wrap_socket(raw, server_side=True)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                if not data:
                    continue
                head, rest = data.split(b"\r\n\r\n", 1)
                lines = head.decode("utf-8", errors="replace").split("\r\n")
                method, target, _ = lines[0].split(" ", 2)
                headers = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        headers[k.strip().lower()] = v.strip()

                if method == "POST" and target == "/api/login":
                    cl = int(headers.get("content-length", "0"))
                    while len(rest) < cl:
                        rest += conn.recv(4096)
                    assert headers.get("authorization") == "Bot gizli-35"
                    payload = json.loads(rest[:cl].decode("utf-8"))
                    assert payload["bot"] == "nopen-bot"
                    self.events.append("login")
                    resp_body = json.dumps({
                        "session_id": "oturum-99",
                        "gateway_url": f"{scheme_ws}://127.0.0.1:{self.port}/gateway",
                    }).encode("utf-8")
                    resp = (
                        f"HTTP/1.1 200 OK\r\n"
                        f"Content-Type: application/json\r\n"
                        f"X-RateLimit-Remaining: 49\r\n"
                        f"Content-Length: {len(resp_body)}\r\n\r\n"
                    ).encode("utf-8") + resp_body
                    conn.sendall(resp)
                elif method == "GET" and target == "/gateway":
                    ws_key = headers["sec-websocket-key"]
                    accept = base64.b64encode(
                        hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
                    ).decode("ascii")
                    conn.sendall(
                        (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                        ).encode("ascii")
                    )
                    self.events.append("ws_open")
                    ws_send(conn, 0x1, json.dumps({"op": 10, "d": {"heartbeat_interval": 1000}}).encode("utf-8"))
                    # Receive Ping heartbeat -> reply Pong
                    op, pl = ws_recv_masked(conn)
                    assert op == 0x9 and pl == "kalp-atışı".encode("utf-8")
                    self.events.append("ws_ping")
                    ws_send(conn, 0xA, pl)
                    # Receive IDENTIFY JSON -> reply READY
                    op, pl = ws_recv_masked(conn)
                    assert op == 0x1
                    ident = json.loads(pl.decode("utf-8"))
                    assert ident["op"] == 2 and ident["d"]["bot"] == "nopen-bot"
                    self.events.append("ws_identify")
                    ws_send(conn, 0x1, json.dumps({"op": 0, "user": "NopenBot#3500"}).encode("utf-8"))
                    # Receive Close(1000) -> echo Close(1000)
                    op, pl = ws_recv_masked(conn)
                    assert op == 0x8 and struct.unpack("!H", pl[:2])[0] == 1000
                    self.events.append("ws_close_1000")
                    ws_send(conn, 0x8, pl[:2])
            except Exception as exc:
                self.events.append(f"err:{exc}")
            finally:
                try:
                    conn.close()
                except OSError:
                    pass


# 1. Verify API 1 and API 2A manifests remain byte-for-byte identical
for ver in (1, 2):
    prev_dir = build / f"api{ver}-sdk"
    if prev_dir.exists():
        for orig in prev_dir.glob("*.npm2"):
            assert orig.read_bytes() == (sdk / orig.name).read_bytes(), orig
print("PASS manifest_bytes=identical (API 1 & API 2A unchanged)")

with tempfile.TemporaryDirectory(dir=build) as tmp:
    work = Path(tmp)
    bot_app = work / "bot-gateway.app"
    bot_verbs = [
        "Sistem.Argüman",
        "Ağ.Aç", "Ağ.Kapat",
        "HTTP.İstek Oluştur", "HTTP.Başlık Ekle", "HTTP.Gövde Ayarla", "HTTP.Gönder",
        "HTTP.Durum Kodu", "HTTP.Başlık Al", "HTTP.Gövde", "HTTP.Kapat",
        "JSON.Ayrıştır", "JSON.Alan", "JSON.Kapat",
        "WebSocket.Bağlan", "WebSocket.Al", "WebSocket.Ping Gönder",
        "WebSocket.Metin Gönder", "WebSocket.Kapat",
    ]
    run([
        dotnet, str(compiler), "compile", str(root / "examples/bot-gateway.ns"), "-o", str(bot_app),
        *compile_options(bot_verbs, [("Ağ Yetkisi", "ag", "os:ag")]),
    ])

    # 2. Negative syntax check: parenthesized call rejected
    bad_ns = work / "bad.ns"
    bad_ns.write_text("HTTP'deki Gönder(1).\n", encoding="utf-8")
    run([dotnet, str(compiler), "validate", str(bad_ns), *compile_options(["HTTP.Gönder"])], code=1)
    print("PASS parenthesized-call syntax rejected")

    # 3. Validate entire 16-provider SDK catalog with NopenScript compiler
    cat_ns = work / "catalog.ns"
    cat_ns.write_text("1 tut.\n", encoding="utf-8")
    run([dotnet, str(compiler), "validate", str(cat_ns), *compile_options(list(aliases.keys()))])
    print(f"PASS SDK_CATALOG providers={len(catalog['providers'])} verbs={len(aliases)}")

    # 4. Default deny without --net-allow -> POLICY_REQUEST denied
    _, stderr = run([str(runtime), "run", str(bot_app), "http://127.0.0.1:9/api/login", "Bot gizli-35"], code=1)
    assert "POLICY_REQUEST denied" in stderr, stderr
    print("PASS POLICY_REQUEST os:ag default deny")

    # 5. Live HTTP + WS Gateway bot test
    gw = FakeGatewayServer(use_tls=False)
    gw.start()
    try:
        # Disallowed port must be denied
        _, stderr = run([
            str(runtime), "run",
            "--net-allow", f"127.0.0.1:{gw.port + 1}",
            str(bot_app), f"http://127.0.0.1:{gw.port}/api/login", "Bot gizli-35",
        ], code=1)
        assert "app error 6" in stderr or "permission" in stderr.lower(), stderr
        print("PASS allowlist wrong-port denied")

        # Allowed loopback host:port -> full REST + WebSocket bot PASS
        stdout, _ = run([
            str(runtime), "run",
            "--net-allow", f"127.0.0.1:{gw.port}",
            str(bot_app), f"http://127.0.0.1:{gw.port}/api/login", "Bot gizli-35",
        ])
        for expected in ("= 200\n", "= 49\n", "= oturum-99\n", "= 10\n", "= NopenBot#3500\n"):
            assert expected in stdout, (expected, stdout)
        assert gw.events == ["login", "ws_open", "ws_ping", "ws_identify", "ws_close_1000"], gw.events
        print("PASS bot-gateway.app (HTTP POST + JSON + WS RFC6455 + Ping/Pong + Close 1000)")
        print(stdout.strip())
    finally:
        gw.stop()

    # 6. Live HTTPS + WSS Gateway bot test with OpenSSL-generated CA & cert
    ca_key, ca_crt = work / "ca.key", work / "ca.crt"
    srv_key, srv_csr, srv_crt = work / "srv.key", work / "srv.csr", work / "srv.crt"
    ext = work / "ext.cnf"
    ext.write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\n", encoding="utf-8")
    run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=NopenE2ECA", "-keyout", str(ca_key), "-out", str(ca_crt)])
    run(["openssl", "req", "-newkey", "rsa:2048", "-nodes",
         "-subj", "/CN=127.0.0.1", "-keyout", str(srv_key), "-out", str(srv_csr)])
    run(["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
         "-CAcreateserial", "-out", str(srv_crt), "-days", "1", "-extfile", str(ext)])

    untrusted_gw = FakeGatewayServer(use_tls=True, certfile=str(srv_crt), keyfile=str(srv_key))
    untrusted_gw.start()
    try:
        # This handshake completes asynchronously on the fixture thread.
        _, stderr = run([
            str(runtime), "run",
            "--net-allow", f"127.0.0.1:{untrusted_gw.port}",
            str(bot_app), f"https://127.0.0.1:{untrusted_gw.port}/api/login", "Bot gizli-35",
        ], code=1)
        assert "app error" in stderr, stderr
        print("PASS HTTPS/WSS untrusted CA rejected by default")
    finally:
        untrusted_gw.stop()

    tls_gw = FakeGatewayServer(use_tls=True, certfile=str(srv_crt), keyfile=str(srv_key))
    tls_gw.start()
    try:
        # With --net-ca, HTTPS POST + WSS Gateway succeeds end-to-end!
        stdout, _ = run([
            str(runtime), "run",
            "--net-allow", f"127.0.0.1:{tls_gw.port}",
            "--net-ca", str(ca_crt),
            str(bot_app), f"https://127.0.0.1:{tls_gw.port}/api/login", "Bot gizli-35",
        ])
        for expected in ("= 200\n", "= 49\n", "= oturum-99\n", "= 10\n", "= NopenBot#3500\n"):
            assert expected in stdout, (expected, stdout)
        assert tls_gw.events == ["login", "ws_open", "ws_ping", "ws_identify", "ws_close_1000"], tls_gw.events
        print("PASS bot-gateway.app TLS (HTTPS POST + WSS TLS 1.2/1.3 + Ping/Pong + Close 1000)")

        # 7. Verify NopenScript `Temel Al` operator with spaced natural Turkish NopenOS API 3.5 HTTP/JSON SDK
        temel_ns = work / "temel_al_http.ns"
        temel_ns.write_text("""
HTTP'yi Temel Al.
JSON'u Temel Al.
Giriş Adresi: 0 >> Sistem'deki Argüman.
Bot Anahtarı: 1 >> Sistem'deki Argüman.
Ağ Oturumu: Ağ Yetkisi >> Ağ'daki Aç.
İstek: Ağ Oturumu, "POST", Giriş Adresi >> İstek Oluştur.
İstek, "Authorization", Bot Anahtarı >> Başlık Ekle.
İstek, "Content-Type", "application/json" >> Başlık Ekle.
İstek, "{\\"bot\\":\\"nopen-bot\\"}" >> Gövde Ayarla.
Yanıt: İstek >> Gönder.
Kod: Yanıt >> Durum Kodu.
Kod tut.
Gövde Metni: Yanıt >> Gövde.
Veri: Gövde Metni >> Ayrıştır.
Kimlik: Veri, "session_id" >> Alan. // @wire
Kimlik tut.
Veri >> JSON'daki Kapat.
Yanıt >> HTTP'deki Kapat.
İstek >> HTTP'deki Kapat.
Ağ Oturumu >> Ağ'daki Kapat.
""", encoding="utf-8")
        temel_app = work / "temel_al_http.app"
        run([
            dotnet, str(compiler), "compile", str(temel_ns), "-o", str(temel_app),
            *compile_options(bot_verbs, [("Ağ Yetkisi", "ag", "os:ag")]),
        ])
        tls_gw.events.clear()
        stdout, _ = run([
            str(runtime), "run",
            "--net-allow", f"127.0.0.1:{tls_gw.port}",
            "--net-ca", str(ca_crt),
            str(temel_app), f"https://127.0.0.1:{tls_gw.port}/api/login", "Bot gizli-35",
        ])
        assert "= 200\n" in stdout and "= oturum-99\n" in stdout, stdout
        print("PASS API 3.5 SDK with `Temel Al` operator (HTTP'yi Temel Al. / JSON'u Temel Al.)")
    finally:
        tls_gw.stop()
