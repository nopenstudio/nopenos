# NA-004-R2 | Nopen Android — SM-T507
7 Aralık 2026, 21:26 TRT. **PAUSED / R2.3 STATIC PASS / NOT FLASH-READY.**
Kaptan talebi: çalışmaları ve Bash akışını arşivle, fiziksel yüklemeyi durdur.

Android çalışması NopenOS masaüstü mimari sözleşmelerinden bağımsız deneydir; NOS-ARCH-001/002 değişmez. Kayıt geliştiricinin terminal çıktılarından ve önceki oturum özetinden derlenmiştir. İmajlar ve yerel kaynak ağacı GitHub'dan bağımsız doğrulanmamıştır. Büyük imajlar, firmware, cihaz seri numarası, EFS ve kişisel dosyalar depoya eklenmez.

## Hedef ve aşamalar
SM-T507 üzerinde Android 10/API 29 açılışı; sonra minimum servis, RAM ve GPU ölçümü, Minecraft/Toca Boca/PK XD. 1.5 GiB boş RAM hedefi ölçülmüş sonuç değildir. NA-001 cihaz envanteri; NA-002 referans AOSP; NA-003 entegrasyon; NA-004 fiziksel açılış (aktif/PAUSED); NA-005 servis azaltma; NA-006 performans; NA-007 meşru Play/oyun desteği; NA-008 Home/Denetçi/Terminal. Nopen Terminal için NopenScript v6 ve yerel runtime fikri sonraki aşamadır, uygulanmadı.

## NA-001: cihaz ve referans
- Galaxy Tab A7 2020 LTE SM-T507 (LOS gta4l / SM-T505 kimliği), Snapdragon 662, Adreno 610, 3 GB RAM, 1200×2000, arm64 + 32 bit. İlk API 29.
- Mevcut LineageOS 23.2 Android 16, kernel 4.19.325-cip132-st16-perf-g3d7a3051bc3c (12 Temmuz 2026). Bootloader T507JXS7CXG1. Download Mode B7/K7/S7, OEM OFF(U), FRP OFF, Secure Boot/Secure Download ENABLE. Dinamik non-A/B, unlocked/orange.
- Başlangıç: MemTotal 2743484 kB; MemAvailable ~750000 kB; swap 2 GiB, ~755 MiB kullanım; ZRAM fiziksel 259340 kB; PSS 1253357 kB; kernel 616416 kB. Tek örnek, yeniden ölçüm gerekli.
- GLES 3.2 V@0502.0 (2021-10-08), Vulkan 1.1. LOS vendor API29, build SDK36, Samsung Android12 fingerprint, FCM7, sysSDK36, SELinux 202504.
- Windows/WSL2 Ubuntu22.04.5, Ryzen 7500F, 16 GB PC RAM, WSL 12 GB RAM/12 thread/16 GB swap. Fedora ayrı SSD; ~199 GiB boş. Fedora45 android-tools 37.0.0p1-2.fc45 kuruldu. mkbootimg, unpack_bootimg, lpunpack, lpdump, lpmake, simg2img mevcut.
- Batarya eski, yavaş şarj. Örnek %87, 4321 mV, 24.5 C, chargecounter 5094040 uAh, tasarım 7063000 uAh, limit 500 mA/5 V. Gerçek kapasite/arıza kanıtı değil.

## NA-002/003: WSL'deki üretim geçmişi
Yerel kök ~/NopenAndroid. Firmware: SAMFW.COM_SM-T507_TUR_T507JXU2ATL1_fac.zip (Q binary2) ve SAMFW.COM_SM-T507_TUR_T507JXS7CXG1_fac.zip (S binary7); yerel hash/envanter kontrolü, Samsung imza doğrulaması yok. Q CP ATL2. BL/CP/TEE/PIT/EFS değiştirilmez. S stok kurtarma paketi var ancak Odin yolu doğrulanmadı.
- Q açılmış bileşenler: firmware/extracted/q/{boot.img.lz4,dtbo.img.lz4,super.img.lz4,super.img,super.raw.img,partitions/}. Read-only mount firmware/mount/{system,vendor,product,odm}. FCM4 VNDK29, policy29.0, audio5/radio1.4/mapper3. Q ELF envanteri 181 ELF, 2413 referans, isim bazlı eksik 0; runtime kanıtı değil.
- S boot firmware/extracted/s-boot/, vendor firmware/extracted/s-vendor/partitions/vendor.img; S kernel 4.19.157-perf-26272441-abT507JXS7CXG1 (2024), Q kernel 4.19.95-perf-20288130 (2020). Q/S modül imzaları ve MODVERSIONS nedeniyle karıştırılmaz. Q/S config raporları reports/NA-003-C10.
- LOS20 kaynak referansı sources/lineage20: gta4l, gta4l-common, hardware/samsung, kernel/samsung/sm6115; Q portu değil.
- AOSP10 sources/aosp10, android-10.0.0_r47, 648 repo sync, pinned manifest. aosp_arm64-userdebug referans build PASS (6 Aralık), out ~94 GB; flash ürünü değil. libncurses5/libtinfo5, kesinti sonrası sıfır boyutlu Skia objeleri ve Python2.7 goldfish shebang düzeltildi.
- NA-003 C2 stock/hibrit VINTF statik PASS. C4 stock policy PASS; generic userdebug çoklu neverallow, user policy tek toolbox_29_0/system_data_file_29_0 unlink neverallow. R2 reports/NA-003-C4/plat_pub_versioned-R2.cil yalnız unlink iznini kaldırır; secilc PASS, -N yok, permissive yok. Tarihsel policy sonucu, yeni hibrit runtime sonucu değil.
- C13 gerçek gsi_arm64-user build PASS 6 Aralık 22:28 (son oturum 1h12m41, -j12, ~98k iş; OUT_DIR build/q-user-policy ~71 GB). system.img sparse, raw 1407168512 bayt, SHA256 8679c3a167cb5151439096ad7fb2bd4acfc0c006dc1aa65e16b8a5fe5830acd6. C14 raw/mount build/NA-003-C14, system-as-root /product -> /system/product.
- C15 GSI+Q vendor/odm+Samsung product VINTF PASS; Samsung product policy FAIL unresolved typeattributeset. GSI+Q vendor R2 CIL, Samsung product olmadan policy PASS; GSI product ayrı policy yok. Nihai AOSP product ile birleşik VINTF tekrar doğrulanmadı.
- R1 vendor ext4 boş alan yoktu: e2fsck, +64 MiB resize2fs, precompiled_sepolicy silindi, R2 CIL var olan inode/etiket korunarak yazıldı, cmp PASS. Boyut 858562560. Eski AVB footer/hashtree geçerli kabul edilmez.
- R1 product AOSP çıktısından mkuserimg_mke2fs/e2fsdroid ve file_contexts.bin ile 458227712 bayt. ODM 4349952. R1 Super raw 5754585088, metadata max65536 slots2, group qti_dynamic_partitions max5750390784. Sparse 2319203824 bayt. Geometri stok Q ve S ile eşleşir. lpmake raw input için sparse magic uyarısı verdi, çıktı doğrulandı.
- R1 boot Q ve dtbo Q: Samsung imzalı eski firmware; B7/K7 nedeniyle flash yasak. R1 vbmeta 4 KiB NONE flags3: kullanılmaz. Mevcut LOS vbmeta 64 KiB SHA256_RSA4096 rollback1782864000 flags3; AVB disable flags donanım rollback kontrolünü geçme garantisi değil.
- R1 Windows transfer C:/NopenAndroid-R1/{boot.img,dtbo.img,super.img,vbmeta.img} 7 Aralık 20:56; Fedora /mnt/windows salt okunur. R1 tar hash 0f8f1b2c8c29c35ef808445f538dd69874c073b911328a7fcdae81987c96dba8, ayrı deneysel vbmeta tar b401cab289d9d23a4b04601df7be6a7ff625b9ddca04b6a871160bcba74f0242. Bunlar flash onayı değildir.

## NA-004: USB ve kurtarma
Windows Samsung sürücüsü iki kez, farklı kablo/portlar ve Odin denendi. Download mode PnP/ID:COM yok. FastbootD bir kez Google android_winusb.inf (VID_18D1 PID_4EE0) sonrası çalıştı; partition-size:super=0x157000000, unlocked=yes, is-userspace=yes. Yeniden mod değişiminde tamamen kayboldu. Fedora lsusb ve dmesg -W de FastbootD'de cihaz görmedi. Sadece soket arızası sonucu çıkarılamaz. Recovery Advanced/Enable ADB üzerinden bağlantı çalıştı; sudo adb root ile uid0 u:r:su:s0. Mod değiştirmekten kaçınılacak.
Windows NTFS nvme1n1p2 /mnt/windows ro, Fedora nvme0n1p3. Recovery /proc/mounts yalnız ramdisk/virtual fs, /dev/block/mapper yok, /proc/modules boş. blockdev --getro super=0, --getsize64=5754585088. Yazma testi yapılmadı. İlk shell uid2000 nedeniyle boot hash'i hatalıydı, root ile düzeltildi.
5.36 GiB Super yedeği 209.041 saniye, 27.5 MB/s, iki uç SHA256 aynı. Diğer 5 imaj Windows'tan kopyalanıp cihazla ayrı ayrı karşılaştırıldı. ~/NopenBackup, 5.6 GiB, SHA256SUMS 6/6 PASS. Boot hash aeef9150443631adaea886032cdce566bd54c9e4e9dc9d75407ddbf16f40bac2; Super hash 93ba1f5901517233da73ee72c88502eab34eaa0ccd5e49f53a5f421a7fd32788. DTBO/recovery/vbmeta/vbmeta_samsung hash değerleri yerel SHA256SUMS'ta, transkriptte yazmadığı için uydurulmadı. Recovery root tekrar erişildi; fiziksel kapat/tuş provası kullanıcının komut çıktısından tek başına kanıtlanmaz. Gerçek geri yükleme denenmedi. Kullanıcı verisi, oyun kayıtları, EFS bu arşivde yok.

## NA-004-R2: yeni hibrit
Yerel Fedora kökü ~/NopenAndroid/NA-004-R2. R1 Q boot ile çalışan LOS boot unpack_bootimg ile ayrıldı.
| Bileşen | LOS | Q |
|---|---|---|
| Kernel bytes | 18041007 | 11991170 |
| Ramdisk bytes | 1492835 | 926602 |
| DTB bytes | 4461825 | 1036938 |
| Ramdisk adresi | 0x20000000 | 0x02000000 |
| Header/page | 2/4096 | 2/4096 |
| Board | SRPTC24A004 | SRPTD22C002 |
| OS/patch | 16/2026-07 | 10/2020-12 |
Kernel cmdline aynı. LOS fstab system/etc/fstab.emmc, Q fstab.qcom. R2 kernel+DTB+adresler LOS, Q ramdisk, header OS10 patch2020-12. DTBO cihazda LOS olarak korunacak. Repack üç bileşen cmp PASS; AVB footer/bootloader uyumluluğu hâlâ açık.
R2.2: LOS 31 .ko, Q 30; 29 ortak isim. LOS rmnet_perf/rmnet_shs, Q rdbg. Q init/netmgrd.rc rmnet modüllerini çağırıyor, Q init.target.rc ses/WLAN yükler. 31 LOS .ko ve modules.alias/dep/load/softdep kopyalandı, her dosya cmp PASS; rdbg çıkarıldı (tüm kullanım yolları kanıtlanmadı). Mevcut dosya inode/etiketlerini korumak için içerik üzerine yazıldı; yeni dosyalar rdbg/mod.dep şablonundan oluşturuldu. Etiket/doğru izin/bağımlılık denetimi açık. Vermagic yalnız LOS 4.19.325-cip132-st16-perf-g3d7a3051bc3c SMP preempt mod_unload modversions aarch64. Q HAL ve yeni modüllerin ABI/ioctl/firmware uyumu runtime'da bilinmiyor.
R2.3 (21:26:41): e2fsck -fn vendor PASS 2594/3136 files, 171467/209610 blocks. lpmake raw super üretildi. Dört sparse magic uyarısı raw input nedeniyle, çıkış ve yeniden çıkarma PASS. Dört bölüm cmp PASS.
| Bölüm | Bayt | Fiziksel başlangıç sektörü |
|---|---:|---:|
| system | 1407168512 | 2048 |
| vendor | 858562560 | 2750464 |
| product | 458227712 | 4427776 |
| odm | 4349952 | 5322752 |
Metadata v10.0, 592 bytes, max65536, 2 slots, no header flags, readonly logical partitions, super 5754585088, group qti_dynamic_partitions 5750390784.
Aday dosyalar SHA256:
- candidate/boot.img: daee64471b3c383a8be33645ff76be751f9904ead782dcc629c7ca729882b9bb
- candidate/vendor.img: 3b833cc4b5c1bd298246a139b947d05b3ea6ec6dfbf362a883fc85f039a79e11
- candidate/super.raw.img: e0f30f1ef96ef598bfce7d17f2a71aae74d3039fbb4c4415ed296c92168b0931
**Bu hash'ler terminalde gözlendi; fiziksel açılış veya güvenli flash sertifikası değildir.**

## Açık riskler ve durma koşulları
1. Q fstab: logical system/product/vendor/odm AVB, system avb_keys Q/R/S GSI keys; prism/optics AVB nofail; metadata ext4 first_stage_mount formattable; data f2fs fileencryption=ice quota checkpoint=fs; persist/EFS/sec_efs/keydata/keyrefuge rw. Android16'dan Q'ya FBE/Keymaster geçişi, DT fstab önceliği, yeni kernel eski init/SELinux policy ABI ve boot header OS/patch rollback incelenmeli. Otomatik format veya veri/anahtar migrasyonu kabul edilmez. Kişisel veriler ayrıca yedeklenmeli, temiz kurulum için açık karar alınmalı.
2. Modül imzası/bağımlılıkları, rdbg ve diğer eksik opsiyonel modüller, SELinux xattr'lar, HAL ABI ve Q/S firmware uyuşması denetlenmeli. Nihai VINTF+policy tekrar; enforcing korunacak.
3. AVB, boot footer, B7/K7 kontrolü ve fiziksel Recovery giriş provası; geri yükleme rotası (USB koparsa alternatif) doğrulanmalı. Mevcut bootloader, modem, recovery, DTBO, vbmeta, EFS korunur. DSU eski sürüm desteği belirsiz, seçilmedi. Ham fiziksel super yazılmadan önce mapper/mount/size doğrulanır. Bu checkpoint'te flash komutu yok.
4. Sadece statik PASS olan adımlar kapatıldı. Cihazda kalıcı bölüm yazımı yapılmadı. Kullanıcı dur dedi; yeni test/flash başlatılmayacak.
5. Bir sonraki adım yeniden Android derlemek değil; kalan güvenlik/uyumluluk sorunlarını çözmek, geri yükleme planı ve açık onay sonrası kontrollü deney. Başarı: boot_completed=1/API29, enforcing, ekran/dokunmatik, ADB, Wi-Fi, ses, GPU ve veri güvenliği; ardından performans.

## Tekrar üretim
- [WSL çalışma haritası](WSL-HISTORY.md)
- [Fedora komutları](reproduce-fedora.sh) — aşama seçmeli, yalnız host imaj üretimi veya cihazdan okuma. Orijinal komutlardan güvenlik için düzenlendi; yeni betik cihazda çalıştırılmadı.
- [Kontrol / hash kaydı](EVIDENCE.md)
