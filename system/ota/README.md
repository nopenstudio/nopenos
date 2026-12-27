# NopenOS OTA A/B geliştirme dalı

Bu dal, imzalı güncelleme taşımasını, x86-64 UEFI önyükleme yolunu ve ikinci disk kurulum aracını içerir. Ev’in Güncelleme Odası ile ayrıcalıklı grafik IPC sözleşmesi henüz bağlı değildir. Bu nedenle fiziksel disk kurulumu için kabul tamamlanmamıştır.

## Paket ve güven zinciri

Üretim kaynağı GitHub’daki `nopenstudio/nopenos` deposunun `ota-stable` ve `ota-development` Release adresleridir. TLS sertifika ve alan adı doğrulaması API 3.5 tarafından yapılır. İzinli yönlendirme hedefi GitHub Release varlıklarının kullandığı `release-assets.githubusercontent.com` alanıdır. Test derlemesi izole HTTPS sunucusu için ayrı bir CA alabilir.

İmzalanan veri UTF-8 kullanır. İlk satır `NOPENOS-OTA-1` dizgesidir. Sonraki alanlar sırayla sürüm, kanal, UTC yayın tarihi, commit, bayt cinsinden boyut, küçük harfli SHA-256, paket adresi ve değişiklik notlarıdır. Alan ayracı LF baytıdır. Son alan dışındaki alanlar LF içeremez. Ed25519 imzası manifestte küçük harfli onaltılık biçimde tutulur. Güvenilir açık anahtar `/etc/nopenos/ota-ed25519.pem` dosyasından okunur.

İndirme birer MiB’lık HTTPS aralıkları kullanır. Aralık sınırları ve toplam boyut denetlenir. Geçici paket yalnızca `NOPEN_DATA/guncelleme` altında açılır. İmza, SHA-256 ve boyut doğrulaması tamamlanmadan pasif bölüm açılmaz. Hazırlama adımı imzayı ve geçici dosyayı yeniden doğrular. Pasif bölüm yazılıp eşzamanlandıktan sonra SHA-256 ile geri okunur.

`.nimg` başlığı sekiz bayt `NOPENIM1` ile başlar. İki adet little-endian 64 bit uzunluğu çekirdek ve initramfs izler. NopenOS bu sürümde initramfs kökünde çalışır. Runtime, Magma, Nopenium, kabuk paketleri ve sistem kütüphaneleri bu kök imajın parçasıdır.

`scripts/build-ota-bundle.py` sürüm notlarından, çekirdekten, hazır NopenOS initramfs’inden ve dağıtım anahtarından üç Release varlığı üretir. `ota-release.yml` bunları hazır kanal Release’ine yayımlar. Dağıtım yöneticisi `ota-release` ortamına Ed25519 özel anahtarını ve NopenOS imajına karşılık gelen açık anahtarı ekler. Test anahtarları kullanılmaz.

## UEFI, sağlık ve kalıcı veri

Disk imajında 512 MiB FAT32 `NOPEN_EFI`, iki eşit `NOPEN_A` / `NOPEN_B` yuvası ve ext4 `NOPEN_DATA` bulunur. İkinci disk UEFI aygıt menüsünden seçilebilir. Önyükleyici kopyaları EFI bölümünde yuvalara göre ayrılır. İndirilen orijinal imaj pasif sistem bölümünde aynı baytlarla saklanır.

Güncelleme sırasında çalışan yuvanın önyükleme girişi ve verileri korunur. Yeni yuva en son `+2.conf` sayımlı önyükleme girişi ile yayımlanır. systemd-boot her denemede sayacı azaltır. Magma PID 1 EFI ve veri bölümlerini bağlar. Nopenium, ilk gerçek Vulkan içeriği KMS sayfa çevirmesinde sunulduğunda miras aldığı özel sağlık kanalına bildirim yazar. `nopen-ota commit` çalışan yuva ve sürümü eşleştirip UEFI girişini kalıcı hale getirir. Yeni yuvada grafik açılmazsa PID 1 yeniden başlatılır. Sağlık denemesinin sayacı tükendiğinde systemd-boot önceki sağlam yuvayı seçer. Tam donanım kilitlenmesini kendi başına yeniden başlatacak donanım zamanlayıcısı bu dalda bulunmuyor.

Notlar `NOPEN_DATA/user-2100/notes.db` dosyasında kalır. OTA kodu bu bölümdeki kullanıcı dosyalarının içeriğini değiştirmez. Kablolu ağ kurulumu BusyBox udhcpc ve C11 olay işleyicisi kullanır. İmaj, derleme sırasında verilen sistem CA demetini alır. Fiziksel bilgisayarın çekirdek modülleri, aygıt yazılımı ve Vulkan ICD dosyaları ayrıca imaja dahil edilmelidir.

## Fedora’da disk denetimi ve imaj hazırlama

`make ota-installer` ile aracı derleyin. Fedora’da UEFI, GPT, FAT ve ext4 araçları için `gdisk`, `dosfstools`, `mtools` ve `e2fsprogs` gerekir. `disk_image.py` disk aygıtına dokunmadan belirtilen boyutta normal bir dosya üretir. Ana disk ve bağlı bölümler kapatılmadan ikinci aygıtı incelemek için şu önizleme kullanılabilir.

```sh
lsblk -o NAME,SIZE,MODEL,SERIAL,MOUNTPOINTS
ls -l /dev/disk/by-id/
sudo build/nopen-install --target-disk /dev/disk/by-id/HEDEF_KIMLIK --dry-run
```

Araç gerçek yolun bir bütün disk olmasını, aktif kök ve EFI bölümlerinin güvenli biçimde çözümlenebilmesini ve hedefin herhangi bir bağlı bölüm, takas alanı veya alt aygıt tutucusu içermemesini gerektirir. Gerçek yazma sırasında aygıtı çekirdeğin özel erişim kilidiyle tekrar açıp aynı kontrolleri yineler. Hedefin 512 bayt mantıksal sektör kullanması ve imajın bayt sayısına tam uyması gerekir. Hedefi belirlemek için `/dev/sda` gibi sıra adları kabul edilmez.

Doğrulanmış bir NopenOS initramfs’i, eklenecek C11 OTA aracı, Magma Runtime, kabuk paketleri, anahtar, CA demeti ve kernel modülleri `overlay.py --help` seçenekleriyle birleştirilebilir. Sisteme uygun UEFI çekirdeği, `systemd-bootx64.efi` ve aynı kaynaktan `.nimg` sağlandıktan sonra disk imajı normal dosyaya üretilir.

```sh
python3 system/ota/disk_image.py \
  --output nopenos-disk.img --bytes HEDEF_BAYT --version 1.0.0 \
  --vmlinuz vmlinuz-zen --initramfs nopenos-initramfs.cpio.gz \
  --slot-image nopenos-1.0.0-x86_64.nimg --boot-efi systemd-bootx64.efi
sha256sum nopenos-disk.img
```

Geliştirme aşamasında fiziksel kurulum yapılmadı. Kabul tamamlandığında, imaj ve SHA-256 doğrulandıktan sonra gerçek yazma için araca açıkça `--image DOSYA --image-sha256 ÖZET --yes-wipe-target-disk` verilir. Bu işlem yalnızca seçilen diskin bütün içeriğini değiştirir.

## Testler

```sh
make ota-test ota-sanitize ota-manifest-check
make ota-policy-test NOPEN_SCRIPT_DIR=../NopenScript
python3 scripts/ns-style-check.py --self-test
python3 scripts/ns-style-check.py
python3 system/ota/tests/qemu_boot.py --help
```

`ota-qemu-boot-test` UEFI deneme sayacı, gerçek Magma/Nopenium kontrolü, kalıcı yuva ve kullanıcı notu için önyükleme testi sunar. Aday imaj bu testte QEMU açılmadan önce test diskine yerleştirilir. HTTPS taşıma ve imza ayrı C11 testinde çalışır. Bu iki koşu, Grafik Güncelleme Odası üzerinden uçtan uca OTA kabulünün yerine geçmez.
