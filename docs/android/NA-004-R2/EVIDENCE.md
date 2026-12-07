# NA-004-R2 | Evidence ledger
Tarih: 2026-12-07 TRT. Kaynak: kullanıcının paylaştığı terminal çıktıları. Bu belge ham logların tamamı değil, denetlenebilir seçilmiş sonuçların transkripsiyonudur.

## 1. Recovery ve yedek
    uid=0(root) ... context=u:r:su:s0
    boot SHA256: aeef9150443631adaea886032cdce566bd54c9e4e9dc9d75407ddbf16f40bac2
    5754585088 bytes copied, 209.041 s, 27.5 MB/s
    super SHA256 (local == remote): 93ba1f5901517233da73ee72c88502eab34eaa0ccd5e49f53a5f421a7fd32788
    boot: PASS
    dtbo: PASS
    recovery: PASS
    vbmeta: PASS
    vbmeta_samsung: PASS
    boot.img: Tamam
    dtbo.img: Tamam
    recovery.img: Tamam
    super.img: Tamam
    vbmeta.img: Tamam
    vbmeta_samsung.img: Tamam
    5.6G ~/NopenBackup
    blockdev --getro super: 0
    blockdev --getsize64 super: 5754585088
    uname: Linux 4.19.325-cip132-st16-perf-g3d7a3051bc3c aarch64
    ro.boot.bootloader: T507JXS7CXG1

## 2. R2.1 boot
    HIBRID BOOT COMPONENTS: PASS
    daee64471b3c383a8be33645ff76be751f9904ead782dcc629c7ca729882b9bb  candidate/boot.img
    kernel_size: 18041007
    ramdisk size: 926602
    ramdisk load address: 0x20000000
    dtb size: 4461825
    boot image header version: 2
    os version: 10.0.0
    os patch level: 2020-12
    product name: SRPTC24A004

## 3. R2.2 vendor
    31/31 .ko: cmp PASS
    modules.alias: PASS
    modules.dep: PASS
    modules.load: PASS
    modules.softdep: PASS
    FINAL VERMAGIC:
    4.19.325-cip132-st16-perf-g3d7a3051bc3c SMP preempt mod_unload modversions aarch64
    FINAL MODULE COUNT: 31
    3b833cc4b5c1bd298246a139b947d05b3ea6ec6dfbf362a883fc85f039a79e11  candidate/vendor.img

## 4. R2.3 super
    e2fsck 1.47.4 (6-Mar-2025)
    vendor: 2594/3136 files (0.2% non-contiguous), 171467/209610 blocks
    21:26:41.697 lpmake resize system 1407168512
    21:26:41.697 lpmake resize vendor 858562560
    21:26:41.697 lpmake resize product 458227712
    21:26:41.697 lpmake resize odm 4349952
    Invalid sparse file format at header magic (4 occurrences)
    Metadata version: 10.0
    Metadata size: 592 bytes
    Metadata max size: 65536 bytes
    Metadata slot count: 2
    Header flags: none
    system: 0 .. 2748375 linear super 2048
    vendor: 0 .. 1676879 linear super 2750464
    product: 0 .. 894975 linear super 4427776
    odm: 0 .. 8495 linear super 5322752
    super size: 5754585088 bytes
    qti_dynamic_partitions max size: 5750390784 bytes
    system: PASS
    product: PASS
    odm: PASS
    vendor: PASS
    daee64471b3c383a8be33645ff76be751f9904ead782dcc629c7ca729882b9bb  candidate/boot.img
    e0f30f1ef96ef598bfce7d17f2a71aae74d3039fbb4c4415ed296c92168b0931  candidate/super.raw.img

## 5. Sınırlar
- Raw Super yeniden çıkarma ve cmp PASS, sparse uyarısı işlemi engellemedi.
- 6/6 yedek hash eşleşmesi, gerçek geri yükleme testi değildir.
- Boot / vendor / super üretimi host-only. Fiziksel flash yapılmadı.
- AVB, K7, FBE, final SELinux/VINTF, kernel/HAL runtime, veri güvenliği ve recovery rollback yolu açık.
- Bu checkpoint PAUSED, NO FLASH.
