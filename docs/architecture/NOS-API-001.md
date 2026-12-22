# NopenOS sistem API'si v1

Bu sürüm [NOS-ARCH-001](NOS-ARCH-001.md) kapsamında, Linux-Zen üzerinde çalışan Magma kullanıcı alanının ilk API'sini ve `nopenruntime` init programını sağlar. İlk açılış hedefi seri konsollu x86-64 QEMU'dur. [NOS-ARCH-002](NOS-ARCH-002.md) ortak x86-64 ve ARM64 kaynak hedefini tanımlar.

## C sözleşmesi

Kullanıcı alanı programı `<nopenos/system.h>` başlığını içerir ve `libnopenos.a` ile bağlanır. Örneğin `cc -Iinclude program.c build/libnopenos.a -o program` komutu API'yi programa bağlar. Normal kullanıcı izinleri yeterlidir.

| İşlev | Sonuç |
| --- | --- |
| `nopenos_api_version()` | API sürüm numarası, bu sürümde `1` |
| `nopenos_get_system_info(&info)` | Çekirdek sürümü, çekirdeğin bildirdiği mimari, çevrimiçi mantıksal işlemci sayısı, çekirdeğin kullanabildiği toplam RAM (bayt) |
| `nopenos_list_devices(class, visit, context)` | Her aygıt adı için bir callback çağrısı |

Sorgular başarıda sıfır, hatada negatif Linux `errno` değeri döndürür. Örneğin sınıf dizini mevcut değilse `-ENOENT`, mevcut ancak boşsa sıfır döner ve callback çağrılmaz. Dizin okuma hatasından önce bazı adlar teslim edilmiş olabilir. Aygıt adı yalnız callback sırasında geçerlidir. Uygulama adı saklayacaksa kopyalar. Sıra tanımsızdır ve donanım değiştikçe sonuçlar değişebilir. Adlar Linux tarafından atanır ve yeniden başlatmalar arasında değişebilir. API çağrıları süreç içinde yapılır. Kalıcı aygıt kimliği ve olay aboneliği ayrı sözleşmeler gerektirir.

| Sınıf | Veri kaynağı ve kapsam |
| --- | --- |
| `NOPENOS_DEVICE_BLOCK` | `/sys/class/block`. Çekirdeğin gördüğü disk, bölüm ve sanal blok aygıtlarının adları |
| `NOPENOS_DEVICE_NETWORK` | `if_nameindex()`. Çağıran sürecin ağ ad alanındaki arayüzler, loopback dahil |
| `NOPENOS_DEVICE_INPUT` | `/sys/class/input` altındaki `eventN` adları. Giriş olayları okunmaz |

API, NopenScript Runtime'dan bağımsız bir C kütüphanesidir. NopenScript'in `nopen_embed.h` arayüzü mevcut `.app` biçimini çalıştırır. NopenScript içinden sistem sorgularına erişim için ileride bir yerel sağlayıcı ve ona ait manifest ile izin sözleşmesi gerekir.

## Açılış ve yetki sınırı

1. Linux-Zen, initramfs içindeki `/init` üzerinden `/sbin/nopenruntime` programını PID 1 olarak başlatır.
2. PID 1, `/dev` (devtmpfs), `/proc`, salt okunur `/sys` ve `/run` (tmpfs) bağlamalarını yapar. Temel sistem bilgisini ve üç aygıt sınıfının sayısını seri konsola yazar. Bağlama hatasında PID 1 hata kaydıyla ayakta kalır ve açılış paketini başlatmaz.
3. İsteğe bağlı `/etc/nopenos/boot.app` dosyası tek seferlik bir alt süreçte başlatılır. Alt süreç ek gruplarını bırakır, UID/GID 65534'e geçer ve `no_new_privs` etkinleştirir. Paketi bu kimlikle yükler ve doğrular. NopenScript'in varsayılan ret politikasıyla çalışır. Bu başlatıcı yerel sağlayıcı veya ek kütüphane yüklemez.
4. PID 1, sonlanan alt süreçleri toplar. Uygulamanın çıkış durumu seri konsola yazılır. Yetkili bir süreçten alınan `SIGTERM` kapatmayı, `SIGUSR1` yeniden başlatmayı ister.

Bu açılış profili RAM tabanlıdır. Kalıcı kök dosya sistemine geçiş, hizmet yönetimi ve bağımsız kurtarma ortamı sonraki aşamalardır.

## Temel donanım planı

| Öncelik | Linux-Zen profili | Kabul ölçütü |
| --- | --- | --- |
| 1 · CPU, RAM, konsol | QEMU x86-64, SMP, 8250 seri konsol. Çekirdekte ELF, harici gzip initramfs, devtmpfs, procfs, sysfs, tmpfs ve ağ yığını etkin | PID 1 açılır, API iki çevrimiçi CPU ve toplam RAM bildirir. Daha sonra aynı derleme ve açılış ARM64 QEMU `virt` üzerinde PL011 ile doğrulanır |
| 1 · Depolama | QEMU'da gömülü VirtIO PCI ve VirtIO Block. İlk fiziksel profilde NVMe ve AHCI, ardından USB depolama | Salt okunur sanal diskin adı görünür. Sonraki aşamada fiziksel disk ve bölüm adları, güvenli bağlama ve kalıcı kök doğrulanır |
| 1 · Temel giriş | QEMU'da i8042, AT klavye ve evdev. İlk fiziksel profilde xHCI, USB HID klavye ve fare | API `eventN` adlarını döndürür. Sonraki aşamada USB takıp çıkarmanın yeniden listelemeye yansıdığı doğrulanır |
| 2 · Kablolu ağ | Loopback, ardından gömülü VirtIO Net ve bir fiziksel PCIe Ethernet sürücüsü | Loopback görünür. Sonraki aşamada Ethernet arayüzü, bağlantı durumu, IP yapılandırması ve veri aktarımı doğrulanır |

QEMU 10.0.13 ve Arch Linux `7.3.9-zen1-1-zen` ile x86-64 üzerinde CPU, RAM, seri açılış, VirtIO Block, loopback ve evdev keşfi doğrulandı. `nopenruntime` ve `nopenctl` ARM64 için statik olarak derlendi. ARM64 açılışı ve fiziksel donanım doğrulaması bekliyor. İlk imajın gerek duyduğu sürücüler çekirdeğe gömülü olmalıdır. Sürücü modülleri, firmware dağıtımı, Wi-Fi ve güç yönetimi için ayrı donanım doğrulaması gerekir.
