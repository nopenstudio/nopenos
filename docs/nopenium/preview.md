# NE-UI-002 · Nopenium Desktop Preview

NopenOS’un mevcut `nopenruntime` PID 1’i, Magma sistem API’si hazır olduktan sonra grafik oturumunu açabilir. Nopenium görüntü sunucusu DRM/KMS ve evdev aygıtlarını açar. Ardından kabuğu ve Notlar istemcisini ayrı kullanıcı kimlikleriyle çalıştırır. Görüntü sunucusu da aygıtları açtıktan sonra kendi ayrıcalıksız kimliğine geçer. Kabuk ve uygulama, NopenEngine’in C11 NopenUI ve Vulkan kütüphanelerine bağlanır. Uygulama kodu, mevcut NPM2 ABI 1.1 sağlayıcısını kullanır.

```mermaid
flowchart LR
    A[NopenOS PID 1] --> B[Magma · grafik oturumu]
    B --> C[Nopenium görüntü sunucusu]
    C -->|KMS sayfa çevirme| D[DRM/KMS]
    E[NopenScript .app] --> F[Nopen Runtime]
    F --> G[NopenUI istemcisi]
    G -->|Vulkan render ve okuma| H[Mühürlü kare tamponu]
    H -->|NPI 1 · yerel socketpair| C
    I[evdev ve XKB] --> C
    C -->|odaklı giriş| G
```

Bu belge temel NPI önizlemesini açıklar. Güncel Ev ekranı, NCP2 ve belge paketleri için [Yörünge kurulumunu](orbit.md) kullanın.

## Yerel sözleşme

`include/nopenos/nopenium.h` NPI 1’in C arayüzüdür. Taşıma, her istemciye başlatıcının devrettiği ayrı `AF_UNIX/SOCK_SEQPACKET` tanıtıcısıdır. 64 baytlık her pakette `NPI1` magic’i, sürüm 1, opcode, yüzey kimliği, yapılandırma seri numarası, üç değer ve sıfırla doldurulan 32 baytlık metin alanı vardır. Sayılar little-endian kodlanır. Soket sahipliği oturum yetkisidir. Öngörülebilir kimliklerin yetki olarak kullanımı yoktur.

| İleti | Davranış |
| --- | --- |
| `CREATE` | Kabuk açılışta kendi yüzeyini ister. Notlar için kabuğun `LAUNCH` isteği ve sunucunun `ACTIVATE` bildirimi gerekir. |
| `CONFIGURE` | Sunucu yeni yüzey kimliğini, seri numarasını, piksel boyutunu ve binlik DPI ölçeğini verir. Oturum kimliği kapanıştan sonra tekrar kullanılmaz. |
| `FRAME` | Açık oturum ve geçerli seri için tek `SCM_RIGHTS` tanıtıcısı beklenir. Kare BGRA8/XRGB8888, sıkı satır düzeni ve tam boyutta gelir. Yazma ve boyut değiştirme mühürleri zorunludur. Sunucu salt okunur eşleme kurar. |
| `FRAME_DONE` | Sunucu, aldığı seri için bir sonraki kareye izin verir. Yeniden boyutlandırmadan önce sıraya alınmış kare bırakılır. Kapanan yüzeyin geç gelen karesi yeni yüzeye karışmaz. |
| `FOCUS`, `POINTER`, `KEY`, `TEXT` | Sunucu girişi etkin yüzeye yönlendirir. Fare basılması ve bırakılması arasında geçici yakalama uygulanır. Metin UTF-8 taşınır. |
| `CLOSE`, `CLOSED` | İstemci kendi yüzeyini kapatabilir. Sunucu başlıktaki kapatma düğmesini işler ve eşlemeyi bırakır. Başlatıcı yeni bir yüzey açabilir. |

Protokol sürümü, boyut, ek tanıtıcılar, istemci rolü ve mesaj alanları doğrulanır. Hatalı bağlantı kapanır ve eşlemeler geri alınır. Sunucunun soket uçları nonblocking’dir. Yavaş tüketici, diğer istemcilerin girişini ve görüntüyü durdurmak yerine bağlantısını kaybeder. Grafik süreçleri UID 2199 (sunucu), 2100 (kabuk) ve 2101 (Notlar) kullanır. `no_new_privs` etkinleştirilir. DRM ve evdev tanıtıcıları istemci `exec` işlemlerinde kapatılır. İstemciler yalnız kendi NPI soketleri ve yazma yönlü konsol çıktısı ile başlar. Bozuk script, kendi Runtime çağrısında hata alır. Görüntü sunucusu NopenScript yüklemez.

İlk sürüm tek DRM çıkışı ve iki önceden kayıtlı istemciyi destekler. Sunum sunucusu uygulama penceresini yerleştirir, odaklar ve kapatır. Grafik sunucusu kapanırsa PID 1 hata durumunu seri konsola yazar ve çalışır. Geçersiz veya çöken uygulamanın yüzeyi bırakılır, odak kabuğa döner. Uygulama süreci çöktükten sonra otomatik yeniden başlatma henüz yoktur. Normal pencere kapanışında aynı uygulama süreci yeni yüzey açabilir. `nopenium=off` ile grafik servisi devre dışı bırakılabilir.

## Derleme ve açılış

Gerekenler Linux C11 derleyicisi ve statik libc, GNU Make, Python 3.10+, `libdrm-dev`, `libxkbcommon-dev`, uygun OpenSSL statik geliştirme dosyaları, NopenEngine’in Vulkan ve FreeType bağımlılıkları, BusyBox statik ikilisi, XKB kuralları, font ve seçilen Vulkan ICD’dir. QEMU deneyi için Linux kernel imajı, o çekirdeğin DRM/VirtIO/evdev modülleri ve `qemu-system-x86_64` gerekir.

Depoları [Yörünge kılavuzundaki eşlenik revizyonlarla](orbit.md#kaynaklar-ve-gereksinimler) kardeş dizinlerde hazırlayın.

```sh
cd nopenos
make nopenium all test-nopenium NOPEN_SCRIPT_DIR=../NopenScript \
  NET_LIBS="$(pkg-config --static --libs openssl)"
make -C ../NopenEngine BUILD=build/native native \
  NOPEN_OS=../nopenos NOPEN_SCRIPT=../NopenScript
```

Aşağıdaki örnekte ortam değişkenleri gerçek host dosyalarını gösterir. `NPI_MODULES` dizisi, konuk çekirdeğin modüllerini bağımlılık sırasıyla taşır. Dağıtım çekirdeğinde `modprobe --show-depends virtio_gpu`, `virtio_input` ve `evdev` çıktısını kullanın, ortak girişleri tekilleştirin. Çekirdeğe gömülü sürücüler için modül argümanı gerekmez. Evdev, PCI/VirtIO ve DRM bağımlılıkları çekirdek ve modüller arasında eşleşmelidir.

```bash
# Her yol için bir --module ekleyin. .ko veya .ko.xz desteklenir.
NPI_MODULES=(--module /yol/drm.ko.xz --module /yol/drm_kms_helper.ko.xz \
  --module /yol/drm_shmem_helper.ko.xz --module /yol/virtio_dma_buf.ko.xz \
  --module /yol/virtio-gpu.ko.xz --module /yol/virtio_input.ko.xz --module /yol/evdev.ko.xz)
python3 tools/stage-nopenium.py --root build/nopenium-root \
  --server build/nopenium-server --engine ../NopenEngine/build/native \
  --icd "$VULKAN_ICD_SO" --vulkan-api "$VULKAN_ICD_API" \
  --busybox "$BUSYBOX_STATIC" --font "$DEJAVU_SANS" --xkb "$XKB_ROOT" \
  --compose "$COMPOSE_FILE" "${NPI_MODULES[@]}"
make nopenium-image NOPEN_SCRIPT_DIR=../NopenScript \
  NET_LIBS="$(pkg-config --static --libs openssl)"
python3 tests/nopenium_qemu.py --qemu "$(command -v qemu-system-x86_64)" --kernel "$KERNEL" --image build/nopenium.cpio.gz \
  --out build/nopenium-qemu
```

Yerel pencereyi açmak için aynı QEMU yapılandırmasında `-display none` yerine host’un uygun QEMU görüntü seçeneği kullanılabilir. Konukta `nopenium=tr` Türkçe Q ve `nopenium=1` US düzeniyle açar. Notlar’da Tab/Shift+Tab, Shift+ok ve Ctrl+A ile klavye gezintisi ve metin seçimi yapılabilir. F2 pencere genişliği ve DPI’yi değiştirir. Sağ üstteki çarpı pencereyi kapatır, başlatıcı tekrar açar. Bu deneyde host ekranı QMP ile okunur. Konukta X11, Wayland veya SDL sunumu yoktur.

## Maliyet ve sınırlar

Vulkan’ın sRGB BGRA8 görüntüsü GPU/ICD tarafından host-okunur staging tamponuna kopyalanır. İstemci fence tamamlandıktan sonra pikselleri mühürlü bir memfd’ye yazar. Sunucu eşlemeyi okuyarak DRM dumb back buffer’a bileştirir ve KMS sayfa çevirir. 1024×768 tam ekran için bu üç aktarım kare başına yaklaşık 9 MiB veri taşır. 60 tam kare/saniye için yaklaşık 540 MiB/s aktarım hacmi eder. Bunlar boyut hesabıdır. Fiziksel veri yolu trafiği veya kare süresi ölçümü değildir. Metin/denetim değişmedikçe Vulkan tekrar çizmez. Fare hareketi yazılım imlecini güncellemek için KMS bileşimini tetikler.

QEMU 10.0.13, Linux 6.12.117 x86-64, VirtIO KMS ve llvmpipe ile yerel görüntü, iki istemci, Türkçe metin, Runtime tema ve metin güncellemesi, 1,25 DPI, odak, kapatma ve yeniden açma doğrulandı. QEMU bu koşuda TCG ve CPU tabanlı Vulkan kullandı. Fiziksel Vulkan GPU, gerçek cihaz/sürücü kaybı, ARM64 açılış, dma-buf/fence ile sıfır kopya, DRM hotplug ve dokunmatik giriş doğrulamaları açıktır. Tek ekran oturumu sabit yapılandırma kullanır. Fiziksel sürücü ve aygıt izinleri platforma göre ayrıca yapılandırılmalıdır.

## Arayüz kitaplığı

NopenEngine üzerinde `make arayuz document-apps` çalıştırın ve imaj hazırlarken
`--document-engine /yol/NopenEngine/build` ekleyin. Aşamalandırıcı
`arayüz.nbl`, `document-ayarlar.app` ve `document-dosyalar.app` dosyalarını
`/usr/share/nopenium/arayuz/` altında salt okunur olarak paketler. Initramfs
dosya adlarını UTF-8 olarak saklar.

Ayarlar ve dosya vitrini NopenEngine önizlemesinde `--document` seçeneğiyle
çalışır. Orbit QEMU doğrulaması 1920×1080 Ev görüntüsünde Nopen logosunun
beyaz şeritlerini ve kızıl köşegenini denetler.
