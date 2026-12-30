# Nopenium Yörünge ve Ev ekranı

NopenOS, `nopenium=orbit` ile grafik kabuğunu açar. Kabuk NopenEngine’in Vulkan arka ucunu, sunucu Linux DRM/KMS ve evdev aygıtlarını, uygulama paketleri NopenScript C11 Runtime’ı kullanır. 1920×1080, desteklenen DRM/KMS çıkışlarında varsayılan boyuttur. Ev ekranında Nopen logosu, 64 vektör simgeli arayüz ve NCP2 imleci bulunur.

## Kaynaklar ve gereksinimler

Aşağıdaki birleştirme noktaları birlikte doğrulandı. Üç depoyu kardeş dizinlerde tutun.

| Depo | Doğrulanan revizyon |
| --- | --- |
| [nopenos](https://github.com/nopenstudio/nopenos) | `5e88786caa518ae2e58ef1f37c33b55fb7d07ff0` |
| [NopenEngine](https://github.com/nopenstudio/NopenEngine) | `7117e065188aab8ab0b2380bf039c7037fad0b62` |
| [NopenScript](https://github.com/nopenstudio/NopenScript) | `4f4545c9e21d5c29c31b86c5668bd8926a364039` |

Linux’ta C11 derleyicisi, GNU Make 4.3+, Python 3.10+, .NET SDK 10 ve pkg-config gerekir. Sunucu, libdrm, libxkbcommon, libpng ve libzstd geliştirme paketlerini kullanır. Statik Runtime derlemesi için dağıtımın OpenSSL statik bağımlılıklarına, Vulkan istemcisi için Vulkan, FreeType, libjpeg, glslang ve DejaVu Sans'a ihtiyaç vardır. Konuk imajı ayrıca statik BusyBox, XKB kuralları, Linux x86-64 çekirdeği ve çekirdekle aynı sürümde VirtIO GPU, VirtIO input, DRM ve evdev modülleri gerektirir.

## Sunucu, kabuk ve vitrinleri derleyin

`nopenos` kökünde çalıştırın. `NET_LIBS` değeri yerel OpenSSL statik bağımlılıklarını içermelidir. OpenSSL statik derlemeniz jitterentropy’ye bağlıysa ilgili geliştirme paketini ve `-ljitterentropy` bağlama seçeneğini ekleyin.

```sh
net_libs="$(pkg-config --static --libs openssl)"
make -j2 nopenium all test-nopenium test-cursor \
  NOPEN_SCRIPT_DIR=../NopenScript NET_LIBS="$net_libs"
make -C ../NopenEngine -j2 native orbit document-apps \
  NOPEN_OS=../nopenos NOPEN_SCRIPT=../NopenScript
```

## İmajı hazırlayın ve başlayın

Aşağıdaki Bash örneği için `KERNEL`, `VULKAN_ICD_SO`, `VULKAN_ICD_API`, `BUSYBOX_STATIC`, `DEJAVU_SANS` ve `XKB_ROOT` ortam değişkenlerini makinenizdeki gerçek yollarla ve ICD API sürümüyle doldurun. Mesa lavapipe, fiziksel GPU olmadan deney yapmak için kullanılabilir. Konuk çekirdekte modül olan sürücüler için `modprobe --show-depends` ile aynı çekirdek sürümünün bağımlılıklarını bulun. Dosyaları bağımlılık sırasıyla `modules` dizisine `--module /yol/sürücü.ko.xz` olarak ekleyin. Gömülü sürücüler için dizi boş kalabilir.

```bash
modules=()
python3 tools/stage-nopenium.py --root build/orbit-root \
  --server build/nopenium-server --engine ../NopenEngine/build \
  --orbit-engine ../NopenEngine/build --document-engine ../NopenEngine/build \
  --icd "$VULKAN_ICD_SO" --vulkan-api "$VULKAN_ICD_API" \
  --busybox "$BUSYBOX_STATIC" --font "$DEJAVU_SANS" --xkb "$XKB_ROOT" "${modules[@]}"
make nopenium-image NOPENIUM_ROOT=build/orbit-root \
  NOPEN_SCRIPT_DIR=../NopenScript NET_LIBS="$net_libs"

python3 tests/nopenium_qemu.py --qemu "$(command -v qemu-system-x86_64)" \
  --orbit --kernel "$KERNEL" --image build/nopenium.cpio.gz --out build/orbit-qemu
```

Aşamalandırıcı her çalışma için yeni bir kök dizin alır. QEMU testi seri kaydı ve KMS ekran görüntülerini verdiğiniz yeni çıktı dizinine yazar. `--orbit --home-only --scale 1.25` veya `--scale 1.50` ile ölçekli Ev ekranını ve Nopen logosunu doğrulayabilirsiniz. Konuğu etkileşimli açmak için QEMU’da VirtIO VGA, klavye ve fare aygıtlarını koruyun, görünür bir görüntü çıkışı seçin ve çekirdek komut satırına `console=ttyS0 nopenium=orbit` ekleyin. DPI için `nopenium.scale=1.25` veya `nopenium.scale=1.50` kullanın.

`--document-engine`, `arayüz.nbl`, `document-ayarlar.app` ve `document-dosyalar.app` paketlerini `/usr/share/nopenium/arayuz/` altında salt okunur yerleştirir. Vitrinlerin geliştirici makinesindeki giriş noktası `build/nopenium-preview --document` komutudur. [NopenEngine kullanım kılavuzu](https://github.com/nopenstudio/NopenEngine/blob/main/docs/arayuz-kullanim.md)

## Sisteme özgü denetimler

- `make test-cursor` NCP2 bütünlüğünü, 240 kareyi ve boşta/etkin/sallama davranışını doğrular. [NCP2 kılavuzu](ne-cursor-003.md)
- SIPAHI-001 için `make sipahi-qemu-probes NOPEN_SCRIPT_DIR=../NopenScript NET_LIBS="$net_libs"` çalıştırın. Yeni kökü aşamalandırırken `--sipahi-probes build`, QEMU testini çalıştırırken `--orbit --sipahi` ekleyin. Doğrulama iki ayrı grafik uygulamasının dinamik UID, ağ ad alanı ve `seccomp=2` durumlarını seri kayıttan denetler.
- `make ota-manifest-check` SDK manifestlerini doğrular. OTA, ayrı yetkilendirilmiş imaj yayın akışını kullanır. GitHub kaynak önizlemesinden yerel QEMU imajı yukarıdaki adımlarla hazırlanabilir.

## Ev, Not Defteri ve Üs

Ev, sistem sayaçları ile Not Defteri’nde tutulan görevleri gösterir. Başlatıcıdan NopenApps ve Görev Yöneticisi’ne erişilir. Üs, yönetim isteğini hazırlar ve ayrı root oturumu onayını bekler. [Yerel sunum, görevler ve Üs sözleşmesi](orbit-004b.md)

Varsayılan duvar kâğıdı `/Magma/assets/wallpapers/default-crimson.jpg` yolunda salt okunur durur. Kişisel JPEG yolu `/Kabuk/Kullanicilar/user-2100/wallpaper_path` dosyasında tutulabilir. `NOPENIUM_WALLPAPER_PATH` ortam değişkeni bu dosyaya göre önceliklidir. Hazırlama aracı alternatif kalın font için `--bold-font` alır.
