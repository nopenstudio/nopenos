# NA-004-R2 | R3–R5-A fiziksel açılış teşhisi

7 Aralık 2026, TRT. **R4-B PID1 REACHED / R5-A BUILD PASS / PHYSICAL TEST PENDING.** Kaptanın terminal çıktılarından ve fiziksel gözleminden derlenen checkpoint. Önceki [CHECKPOINT.md](CHECKPOINT.md) tarihsel R2.3 kaydıdır; bu rapor sonraki deneyleri kapsar. NopenOS masaüstü mimari sözleşmeleri kapsam dışıdır.

## Ortam ve deney sınırları
- Fedora, yerel kök `~/NopenAndroid/NA-004-R2`. Hedef SM-T507 (LOS recovery SM-T505/gta4l kimliği), bootloader T507JXS7CXG1, unlocked/orange. Android 10/API29 kullanıcı alanı + LOS Android16 kernel/DTB/DTBO. Cihazın seri numarası ve kişisel veriler kaydedilmedi.
- R3 cihaz boot ve R28 super readback hash'leri gözlendi. R4-B sadece boot değişikliğiyle fiziksel olarak çalıştı. R5-A flash/boot sonucu henüz alınmadı. Gerçek Android açılışı, recovery dışında ADB, SELinux enforcing, HAL, şifreleme ve performans henüz kabul edilmedi.
- Önceki 6 imaj yedeği CHECKPOINT.md'de; kişisel userdata yedeği değildir. Recovery'ye fiziksel dönüş R4-B sonrasında gözlendi; tam stok geri yükleme denenmedi. BL/CP/TEE/DTBO/vbmeta/recovery/EFS değiştirilmez; wipe ve otomatik format onaylanmaz. Android Q init normal açılışta kalıcı bölümlere erişebilir; özellikle metadata formattable ve FBE riski açık. AVB mevcut flags3, yeni bir güvenlik politikası değişikliği yapılmadı.

## R3: statik ve canlı denetimler
- `q/super.raw.img`, `candidate/super.raw.img`, `candidate/r28/super.raw.img`: lpdump slot0 metadata v10.0, 592 B, max65536, 2 slots; super 5754585088 B, readonly logical group qti_dynamic_partitions max5750390784. system 1407168512 B @2048 sectors; vendor 858562560 @2750464; product 458227712 @4427776; odm 4349952 @5322752. Slot1 ayrıca denetlenmedi. Canlı super SHA256 R28 ile eşleşti.
- Boot 100663296 B, vbmeta/vbmeta_samsung 65536 B. Canlı boot SHA256 R3 packaged ile aynı. Boot v2/page4096, kernel 18041007 B, DTB 4461825 B, Q ramdisk 926602 B; board SRPTC24A004, OS10/patch2020-12, LOS adresleri. Kernel ve DTB hash'leri LOS, ramdisk Q ile eşleşti. DTBO LOS16 fingerprint, 52 tablo girdisi, footer descriptor LOS vbmeta ile aynı; yalnız descriptor uyumu, tam DT overlay doğrulaması değil.
- Q kernel 4.19.95-perf-20288130 / Clang8 / 2020; aday ve recovery sürümü 4.19.325-cip132-st16-perf-g3d7a3051bc3c / Clang21 / 2026-07-12. Recovery config gözlemi aday config için destekleyici, bit düzeyinde eşitlik ispatı değil.
- R28 vendor 31 .ko; tüm vermagic değerleri aday kernel ile aynı; Q 30, LOS31. Sembol CRC, imza ve runtime yükleme test edilmedi. debugfs rdump chown uyarıları verdi; 31 vermagic okunabildi. Q system/vendor ve R28 vendor ext4 clean, block4096/inode256; clean bayrağı tam fsck değildir. Q system /init symlink -> /system/bin/init, her iki inode init_exec SELinux etiketi; system init 725992 B.
- Recovery DT fstab tek vendor girdisi disabled; Q ramdisk fstab.qcom mevcut. Recovery first stage mount atlanıyor; /dev/block/mapper yok, cihazda lpdump çalışmadı. Bu recovery gözlemi normal açılış başarısızlığını kanıtlamaz.
- Ana vbmeta LOS16 SHA256_RSA4096, rollback1782864000, flags3 (hashtree ve verification disabled); boot descriptor 24006656 B, system 1573474304 B ve product 2497404928 B Q kapasitelerini aşıyor. vbmeta_samsung flags0, rollback0, system3514531840/product1051308032 B; Q ile tutarsız. Normal bootloader davranışı kesin değil. Recovery dmesg: Invalid hash size, Failed to verify vbmeta digest, Returning avb_handle with status: VerificationDisabled; recovery devam etti. AVB sürüm tutarsızlığı doğrulanmış, kök neden değil.
- CONFIG_FS_ENCRYPTION=y, FS_ENCRYPTION_INLINE_CRYPT=y, DM_DEFAULT_KEY=y; F2FS_FS_ENCRYPTION ve CRYPTO_DEV_QCOM_ICE kapalı. Q fstab /data latemount fileencryption=ice; keydata/keyrefuge aynı şifreleme seçeneği. Ortak fscrypt desteği Samsung ICE/Keymaster uyumu kanıtı değil. Cgroup PIDS/DEVICE kapalı. CONFIG_DEVTMPFS kapalı, Android init /dev'yi kendisi hazırlayabilir. CONFIG_PANIC_ON_OOPS=y, PANIC_TIMEOUT=5.
- R3 gözlem: Samsung logo/uyarıları tekrarlanıyor, Android animasyonu yok. Ramoops recovery backend 1 MiB @0x71300000, record/console/pmsg her biri 256 KiB. İlk kurtarmalarda sadece 48 B pmsg, last_kmsg boş; Samsung alternatif proc kayıtları bulunamadı. Recovery dmesg 153104 B. R4-A yakalaması yalnız recovery gösterdi; normal açılış ADB/logcat kanıtı yok, zamanlama nedeniyle yokluk kesin başarısızlık delili değil.

## R4-B: bağımsız PID1 fiziksel deneyi
Fedora çapraz GCC kuruldu. Statik libc denemesi crt1.o/crti.o/-latomic_asneeded/-lc eksikliği nedeniyle FAIL. Freestanding ARM64 C ile libc kaldırıldı; -nostdlib -static -ffreestanding -fno-builtin -fno-stack-protector -fno-pie -no-pie -Os -s -Wl,-e,_start. ELF64 AArch64 EXEC, INTERP yok; giriş 0x4001d0; initramfs gzip1074 B. Kaynak cihaz sahibinin yerel `crash-R4/probe.N9LvVe/probe.c` dosyasında.
- Minimal /init /dev/kmsg cihazını oluşturur, NOPEN_R4B_PID1_REACHED yazar, sysfs bağlayıp pmsg0 üzerinden aynı işareti yazmayı dener; 5 saniyede bir NOPEN_R4B_ALIVE kernel işareti. Kalıcı disk bağlama, Android init, ADB ve framework yok. Sistem çağrılarının bütün dönüşleri kontrol edilmez; negatif sonuç tek başına kanıt değildir.
- mkbootimg v2, page4096, base0, kernel_offset0x8000, ramdisk_offset0x20000000, tags_offset0x01e00000, dtb_offset0x01f00000, second_offset0, board SRPTC24A004, OS10 patch2020-12; LOS kernel/DTB ve önceki cmdline korunur. unpack_bootimg + cmp üç bileşen PASS. AVB add_hash_footer boot/100663296/sha256/NONE; verify_image PASS (imzasız footer bütünlüğü, OEM imza onayı değil). R3 boot yedeği canlı bölümden alındı, candidate packaged ile cmp PASS. 
- Fiziksel R4-B boot: Samsung logosu ve warranty bit Vbmeta/Kernel/Dtbo uyarıları birkaç dakika sabit; R3 reboot döngüsünden farklı. Recovery dönüşü başarılı. console-ramoops-0 104963 B, kısmen bozuk; birden fazla NOPEN_R4B işareti, ALIVE benzeri bozuk metinler (yaklaşık 21 ve 76 saniye dahil) var. Tam PID1_REACHED dizisi yakalanmadı, fakat NOPEN_R4B yalnız tanısal kullanıcı alanı tarafından üretildiğinden PID1 yürütmesi güçlü pozitif kanıttır. Sürekli çalışma süresi bozuk timestamp nedeniyle kesinleştirilmedi. **R4-B minimal kullanıcı alanı PASS; normal Android boot PASS değildir.**
- Sonuç: bootloader/LOS kernel/DTB+DTBO/initramfs kombinasyonu en azından minimal ARM64 kullanıcı alanına ulaşabiliyor. Kernelin tüm sürücüleri/ABI'si sağlam sonucu çıkarılamaz. Q init zinciri ve mount/SELinux geçişi öncelikli şüpheli.

## R5-A: orijinal Android init ile fatal teşhisi
- Q ramdisk /init 2132496 B, statik ELF64 AArch64 Android29, entry0x26c000. /init imajı SHA256 aşağıda. Strings içinde init first stage started!, InitFatalReboot, Failed to mount required partitions early, selinux_setup, androidboot.init_fatal_reboot_target= mevcut. Bunlar çalışma zamanı hataları değil.
- R5-A, R3 bileşenlerini aynı tutup yalnız cmdline'a `panic=0 loglevel=7 androidboot.init_fatal_reboot_target=recovery` ekler. panic=0 otomatik kernel panic reboot'unu durdurmayı hedefler (watchdog ve doğrudan reboot'u değil); loglevel7 konsol ayrıntısı; fatal hedefinin Samsung init tarafından uygulanması runtime'da doğrulanmadı.
- `crash-R5/diagnostic.Oetax1/boot.img` üretildi; unpack_bootimg, kernel/DTB/ramdisk cmp PASS, parametreler header'da PASS. AVB NONE footer verify_image PASS, 100663296 B. **Fiziksel flash ve reboot sonucu PENDING.**
- Önerilen sonraki deney: önemli kişisel veriler yedekli ise, yalnız boot bölümüne kontrollü yazım (preflight root/recovery, boyut, kaynak ve rollback hash, canlı R4 hash, transfer hash, readback). Recovery dönüşünde pstore yeni dizine çekilir; init/fatal/panic/AVB/SELinux/first stage/mount/watchdog mesajları ve hash arşivlenir. R4-B ve R3 geri dönüş imajları korunur. Yeni fiziksel sonuç gelmeden R5-A başarı olarak işaretlenmez.

## SHA256 / yerel kanıt defteri
Tümü kullanıcı terminalinde gözlenmiş değerler; GitHub ajanı bu cihaz/yerel imajları bağımsız okuyamadı.
| Yerel yol / nesne | SHA256 |
|---|---|
| q/kernel | 24821b8785ddf2c564741ede2ccefb9a763e2174b77a874b075f8b7b3cdf08aa |
| q/dtb | 08df7f24d285101943b84a741f45c2b4ca80413f1e45a1ea32157bf3d828228e |
| q/ramdisk | dc8473f0888f5596adc5d5ac2d7a16e66b2dfa67f6869b8dbaf97a99a7adafe8 |
| los/kernel | 43abb9b3613c24af3820bc9b869b7fefa625d44aeb79a8adbd04b99c08d3c3f7 |
| los/dtb | 86ce145276a684dcaf05470c92074db745cab2b2e19b9c1ad57678a267bfda6a |
| q/super.raw.img | dd0f9188cd54b4e1aeb32e5651536fe948c23ab8e484722a3dcd8031bef509d0 |
| candidate/super.raw.img | e0f30f1ef96ef598bfce7d17f2a71aae74d3039fbb4c4415ed296c92168b0931 |
| candidate/r28/super.raw.img / live super | 114aef526506b4b4f99f0b5558ea434e0e321721bda74881fdf6885423ecc972 |
| candidate/r28/vendor.img | 18c7091bbb87a2c79e1527caf3bee77c6585cba13fe621a90e07f9f76a73f10a |
| crash-R3/integrity/dtbo.img | 6aacedf5f9d0deaa88902e0950f250e04584c76505fad72a24ddec0fb8ca8680 |
| candidate/packaged/boot.img / R3 rollback | aa8b51fabe1ede428d07599b8f612ed4bdc70637107235febbf9c4187f70a3f1 |
| crash-R4/probe.N9LvVe/boot.img | e43a2137827f8a151cee88e47b7fcfe04fdcbd13087e247e80ffad1a215a52c0 |
| crash-R4/probe.N9LvVe/packaged/boot.img | 0b9fe7813ef57e70c2014373267f065f57eca11e978e91b8dec261f0a72450f5 |
| crash-R4/result.YIeVmU/pstore/console-ramoops-0 | dd0c642ebd0beeed00410ead25357d8f4da050eb060bbe433c00bbf5c96df1b9 |
| crash-R5/init.q | 47660a3844f92a4a4e7e25cb68a3a60c7a96d605a9517b320087ee7cf00d45a5 |
| crash-R5/diagnostic.Oetax1/packaged/boot.img | 7bdba87f03869b1b52a951135041616c438596a6b9aeee7b04278a47400ac6eb |

## Açık durum
Kök neden UNCONFIRMED. First stage mount, SELinux, second stage init, FBE, framework, One UI (gereksinim olarak ayrıca doğrulanmalı; AOSP GSI One UI değildir), HAL ve performans açık. Hiçbir sürüm release-ready değildir. Ham firmware, cihaz kimlikleri, büyük imajlar, özel günlükler ve userdata depoya eklenmedi. Bu checkpoint önceki PAUSED durumunu tarihsel olarak korur; fiziksel testler kullanıcının sonraki açık komutlarıyla devam etmiştir.
