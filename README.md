# Nopen Operating System
NopenOS - Operating system development project by Nopen Studio.

## Mimari kararlar

- [NOS-ARCH-001 · Üç katmanlı NopenOS mimari sözleşmesi](docs/architecture/NOS-ARCH-001.md) — 5 Aralık 2026, OWNER APPROVED. Linux-Zen → Magma → Kabuk; Runtime merkezli ve modüler sistem.

- [NOS-ARCH-002 · Nopenium ve ortak cihaz mimarisi](docs/architecture/NOS-ARCH-002.md) — Yerel Nopen görüntü protokolü, donanım sabitleme, arıza izolasyonu, ortak API, görüntü tipi/DPI ve x86-64/ARM64 hedefleri.

## NopenOS API v1

İlk Magma C API'si, Linux-Zen donanım keşfi ve `nopenruntime` PID 1 açılışı bu depoda bulunur. [API sözleşmesi ve temel donanım planı](docs/architecture/NOS-API-001.md).

Linux üzerinde statik libc desteği olan bir C derleyicisi, GNU Make ve Python 3 gerekir. C API ve tanılama aracı tek başına derlenebilir.

```sh
make test
build/nopenctl info
build/nopenctl devices block
build/nopenctl devices net
build/nopenctl devices input
```

Init ve `.app` yürütücüsü için [NopenScript](https://github.com/nopenstudio/NopenScript) kaynaklarını kullan. Aşağıdaki komutlar NopenOS deposunun kökünden çalışır ve bu sürümle doğrulanan NopenScript revizyonunu seçer.

```sh
git clone https://github.com/nopenstudio/NopenScript.git ../NopenScript
git -C ../NopenScript fetch origin main
git -C ../NopenScript checkout --detach 14155cca948ba7926bf451941372007ff0f77445
make test-runtime
make initramfs
```

Varsayılan NopenScript yolu `../NopenScript`. Başka bir konum için Make komutuna `NOPEN_SCRIPT_DIR=/kaynak/NopenScript` ekle. `make test-runtime` normal kullanıcıyla çalıştırılır. Bir açılış paketi denemek için `make initramfs BOOT_APP=/dosya/örnek.app` kullan.

Üretilen `build/initramfs.cpio.gz` imajını x86-64 Linux-Zen çekirdeğiyle seri konsolda başlat. `KERNEL` değişkenine çekirdek imajının yolunu ver. Test edilen Arch Linux `linux-zen` paketi bu dosyayı `usr/lib/modules/<sürüm>/vmlinuz` konumunda taşır.

```sh
KERNEL=/yol/linux-zen/vmlinuz
qemu-system-x86_64 -machine q35 -cpu max -smp 2 -m 512M \
  -display none -serial stdio -monitor none -nic none \
  -kernel "$KERNEL" -initrd build/initramfs.cpio.gz -append console=ttyS0
make test-boot KERNEL="$KERNEL"
```

`test-boot`, QEMU'da VirtIO disk, loopback ve evdev keşfini, ardından üç açılış durumunu kontrol eder. Paket bulunmadığında init beklemeye geçer, geçerli paket çıktı üretir, bozuk paket reddedilir ve init çalışmayı sürdürür.

Yalnız C sorguları için `make api`, NopenScript ile yürütücüyü derlemek için `make runtime` kullanılabilir.

### Genel amaçlı standart kütüphane

[API 1 SDK ve C11 kütüphanesi](api/v1/README.md) Linux, Android ve Windows için aynı
kaynakları kullanır. `make api1-sdk` NPM2 ve Nopen Editor kataloglarını üretir.
`make api1-sanitize` sekiz modülü ASan/UBSan ile sınar. `make api1-e2e-shared`,
.NET 10 ve CMake ile gerçek `.app`, `.nbl` ve `.so` dosyaları üzerinden çalışır.

### API 2A

[API 2A SDK](api/v2/README.md) bayt tamponları, arşivler, kripto, düzenli ifadeler,
günlük ve ölçüm ile gömülü depoyu mevcut C11 kütüphanesine ekler. Birleşik
Editor kataloğu için `make api2-sdk`, doğrulama için `make api2-sanitize api2-e2e` kullan.

## Nopdroid (eski adı: Nopen Android)

- [Nopdroid proje kaydı ve yol haritası](docs/nopdroid/README.md) — SM-T507 bring-up, 9 Aralık 2026.
- [BOOT TRACE R1–R4B deney geçmişi](docs/nopdroid/NA-004-BOOT-TRACE.md) — R4B teşhis PASS; Android boot FAIL; kök neden açık.
- [Hibrit mimari yönü](docs/nopdroid/HYBRID-DIRECTION.md) — ortak sistem hizmetleri, bağımsız ortamlar, Hosted/Native Runtime; tasarım aşaması, NOS-ARCH-001/002 korunur.
- [Arşivlenen altı üretim betiği](docs/nopdroid/scripts/README.md) — tarihsel, host-only, ROM yayınlama veya flash onayı değildir.

## Cihaz deneyleri (tarihsel Nopen Android kayıtları)

- [Nopen Android · NA-004-R2 R3–R5-A güncel checkpoint](docs/android/NA-004-R2/R3-R5A-CHECKPOINT.md) — SM-T507, Android 10; R4-B minimal ARM64 PID 1 fiziksel deney PASS, R5-A imajı statik PASS, fiziksel sonucu bekleniyor. **DIAGNOSTIC / NOT RELEASE-READY**. NopenOS masaüstü üretiminden ayrı deney.
- [NA-004-R2 tarihsel checkpoint](docs/android/NA-004-R2/CHECKPOINT.md) — R2.3 statik üretim ve önceki durdurma kaydı (7 Aralık 2026).

## Nopenium Desktop Preview

Linux DRM/KMS, yerel NPI protokolü ve NopenUI Vulkan istemcisiyle çalışan ilk
grafik oturumu ayrı bir initramfs hedefi olarak derlenebilir.
[NE-UI-002 derleme, açılış ve doğrulama](docs/nopenium/preview.md).
