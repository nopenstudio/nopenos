# NopenOS API 3.5 — Ağ Katmanı (`os.ag`)

`<nopen_net_api35.h>`, API 1'in `<nopen_net_api1.h>` sözleşmesini korur (`npa_net_api1_vtable()`)
ve aynı örnek-bazlı `nopen_api_ctx_t*` bağlamı üzerinde taşınabilir TCP/UDP, TLS 1.2/1.3,
HTTP/HTTPS ve RFC 6455 WebSocket (`ws://` / `wss://`) istemcisini ekler.

## Güvenlik ve Mimari

- Süreç-geneli (process-global) durum yoktur; tüm kurallar, limitler, CA deposu ve soketler `nopen_api_ctx_t*` örneğine bağlıdır.
- Varsayılan ret (`POLICY_REQUEST os:ag`): `nopenruntime run --net-allow HOST:PORT` (ve C'de `npa_open(ctx, NPA_NETWORK, ...)` + `npa_net_allow`) olmadan hiçbir DNS sorgusu veya bağlantı açılmaz.
- HTTP yönlendirmelerinde hedef host/port izin listesi her sıçramada yeniden doğrulanır; çapraz köken yönlendirmelerde `Authorization`/`Cookie` düşürülür.
- Tüm DNS, bağlantı, TLS el sıkışması, okuma, yazma ve WebSocket beklemeleri non-blocking / `poll()` (`WSAPoll`) tabanlıdır ve atomik `cancel_flag` ile anında temiz kapanır.
- TLS 1.2/1.3 sertifika zinciri, geçerlilik süresi ve hostname/IP (SNI) doğrulaması varsayılan olarak zorunlu ve açıktır.
- Platform ayrımı: POSIX/Android NDK (`src/net_posix.c`), Windows WinSock2 (`src/net_windows.c`), TLS köprüsü (`src/tls_openssl.c`).

## Derleme ve Doğrulama

```sh
make api35-test api35-sanitize api35-sdk
make api35 api35-e2e
```
