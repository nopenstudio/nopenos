# NopenOS — Nopen Operating System

**NopenOS**, Nopen Studio tarafından geliştirilen, Linux-Zen → Magma → Kabuk katmanlarına dayanan, C11 NopenScript çalışma zamanı merkezli işletim sistemi ve taşınabilir sistem SDK'sıdır.

> **Kodlama Tertibi ve Yapay Zekâ Kılavuzu:** Bu depodaki tüm geliştiriciler ve yapay zekâ ajanları [AGENTS.md](AGENTS.md) içindeki **NopenScript Dil ve İsimlendirme Anayasası**'na (küçük harfli gömülü operatörler `bas`/`yazdır`/`ise`/`tekrarla`, boşluklu doğal Türkçe fiil yüzeyi, eksiksiz Türkçe karakter, alt çizgisiz yüzey) uymak zorundadır. CI üzerinde `python3 scripts/ns-style-check.py` otomatik denetim uygular.

## Mimari Kararlar

- [NOS-ARCH-001 · Üç katmanlı NopenOS mimari sözleşmesi](docs/architecture/NOS-ARCH-001.md) — Linux-Zen → Magma → Kabuk; Runtime merkezli ve modüler sistem.
- [NOS-ARCH-002 · Nopenium ve ortak cihaz mimarisi](docs/architecture/NOS-ARCH-002.md) — Yerel Nopen görüntü protokolü, donanım sabitleme, arıza izolasyonu, ortak API ve x86-64/ARM64 hedefleri.

## NopenOS SDK Katmanları (20 Sağlayıcı · 273 Doğal Türkçe Fiil)

Tüm geliştiriciye görünen SDK fiilleri **boşluklu doğal Türkçe** ile adlandırılır (alt kattaki C11/NPM2 ABI sembolleri geriye dönük uyumluluk için korunur):

| Katman | Sağlayıcılar | Kapsam |
| --- | --- | --- |
| **API 1** ([`api/v1`](api/v1/README.md)) | 9 sağlayıcı · 110 fiil | `Sistem`, `Konsol`, `Dosya`, `Metin`, `Matematik`, `Zaman`, `Koleksiyon`, `JSON`, `Kodlama` |
| **API 2A** ([`api/v2`](api/v2/README.md)) | +6 sağlayıcı · +80 fiil (190 toplam) | `Bayt`, `Sıkıştırma`, `Kripto`, `Desen`, `Günlük`, `Ölçüm`, `Depo` |
| **API 3.5** ([`api/v35`](api/v35/README.md)) | +1 sağlayıcı (`os.ag`) · +34 fiil (**224 toplam**) | `Ağ` (`TLS Bağlan`, `UDP Aç`), `HTTP` (`İstek Oluştur`, `Başlık Ekle`, `Durum Kodu`, `Gönder`), `WebSocket` (`Bağlan`, `Metin Gönder`, `Ping Gönder`, `Bekle`, `Al`, `Kapat Kodu`) |
| **API 4** ([`api/v4`](api/v4/README.md)) | +4 sağlayıcı · +49 fiil (**273 toplam**) | `Dizin`, `Dosya Sistemi`, `Süreç`, `Ortam`, `Uçbirim`, `Üs` |

### API 3.5 Güvenlik Sözleşmesi (`os:ag`)
- Varsayılan politika **RED (`NPA_DENIED`)**: açık `--net-allow host:port` kuralı olmadan ağ bağlantısı kurulamaz.
- TLS 1.2/1.3, zorunlu SNI ve sertifika/alan adı doğrulaması (`tls_openssl.c` veya Android `SSLEngine` JNI köprüsü).
- Temiz olmayan EOF reddi (`F1`), `https → http` yönlendirme düşürme reddi (`F2`), DNS sonrası özel IP/SSRF reddi (`F3`), toplam zaman aşımı (`F8`) ve `cancel_flag` ile anında iptal.

### Örnek NopenScript Kullanımı

```nopenscript
Oturum: Ağ Yetkisi >> Ağ'daki Aç.
İstek: Oturum, "GET", "https://httpbin.org/get" >> HTTP'deki İstek Oluştur.
İstek, "Accept", "application/json" >> HTTP'deki Başlık Ekle.
Yanıt: İstek >> HTTP'deki Gönder.
Kod: Yanıt >> HTTP'deki Durum Kodu.
Kod tut.
Yanıt >> HTTP'deki Kapat.
İstek >> HTTP'deki Kapat.
Oturum >> Ağ'daki Kapat.
```

## Derleme ve Doğrulama

Linux üzerinde C11 derleyici, GNU Make, OpenSSL geliştirme başlıkları ve Python 3 gerekir.

```sh
# Magma C API ve nopenctl
make test
build/nopenctl info

# Dil Anayasası CI kapısı
python3 scripts/ns-style-check.py --self-test
python3 scripts/ns-style-check.py

# NopenScript ile tam çalışma zamanı ve API 1 / 2A / 3.5 doğrulama
git clone https://github.com/nopenstudio/NopenScript.git ../NopenScript
make api1-sdk api2-sdk api35-sdk
make api1-test api2-test api35-test
make api1-e2e api2-e2e api35-e2e
make test-runtime
make api4 api4-test api4-sanitize api4-e2e
```

Varsayılan NopenScript yolu `../NopenScript` olup `NOPEN_SCRIPT_DIR=/yol/NopenScript` ile değiştirilebilir.

## QEMU Açılış ve Cihaz Kayıtları

`make initramfs` ile `build/initramfs.cpio.gz` üretilir (`BOOT_APP=/dosya/örnek.app` ile açılış paketi eklenebilir):

```sh
KERNEL=/yol/linux-zen/vmlinuz
qemu-system-x86_64 -machine q35 -cpu max -smp 2 -m 512M \
  -display none -serial stdio -monitor none -nic none \
  -kernel "$KERNEL" -initrd build/initramfs.cpio.gz -append console=ttyS0
make test-boot KERNEL="$KERNEL"
```

`test-boot`, QEMU'da VirtIO disk, loopback ve evdev keşfini, ardından üç açılış durumunu kontrol eder. Paket bulunmadığında init beklemeye geçer, geçerli paket çıktı üretir, bozuk paket reddedilir ve init çalışmayı sürdürür.

Yalnız C sorguları için `make api`, NopenScript ile yürütücüyü derlemek için `make runtime` kullanılabilir. `make api1-e2e-shared` gerçek `.app`, `.nbl` ve `.so` dosyalarıyla paylaşımlı kütüphane entegrasyonunu sınar.

## Nopenium Desktop Preview

Linux DRM/KMS, yerel NPI protokolü ve NopenUI Vulkan istemcisiyle çalışan grafik oturumu ayrı bir initramfs hedefi olarak derlenebilir.

- [Yerel masaüstü derleme, açılış ve doğrulama](docs/nopenium/preview.md)
- [Nopenium Yörünge imajı](docs/nopenium/orbit.md)
- [Beş sütunlu Yörünge, kısmi yenileme ve Üs](docs/nopenium/orbit-004b.md)

### Nopdroid & Tarihsel Cihaz Kayıtları

- [Nopdroid proje kaydı ve yol haritası](docs/nopdroid/README.md)
- [BOOT TRACE R1–R4B deney geçmişi](docs/nopdroid/NA-004-BOOT-TRACE.md)
- [Hibrit mimari yönü](docs/nopdroid/HYBRID-DIRECTION.md)
- [Arşivlenen altı üretim betiği](docs/nopdroid/scripts/README.md)
- [Nopen Android · NA-004-R2 R3–R5-A güncel checkpoint](docs/android/NA-004-R2/R3-R5A-CHECKPOINT.md)
- [NA-004-R2 tarihsel checkpoint](docs/android/NA-004-R2/CHECKPOINT.md)
