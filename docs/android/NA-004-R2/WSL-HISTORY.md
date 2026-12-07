# WSL üretim haritası | NA-002 / NA-003

Geçmiş çalışmanın özetinden yeniden kurulmuş komut haritası. Tam terminal geçmişi, orijinal build manifesti, CIL dosyası ve cihazdan alınan ikili imajlar yerel WSL'dedir. Bu belge birebir orijinal shell geçmişi veya sıfırdan tek komutla tekrar üretim garantisi değildir. Başarılı R2 dosyaları mevcutsa bu aşamaları tekrar çalıştırma.

## 1. Kaynak ve build
```bash
N="$HOME/NopenAndroid"
mkdir -p "$N"/{sources,firmware,tools,build,reports}
cd "$N/sources/aosp10"
# Mevcut ağaç: android-10.0.0_r47, pinned manifest 648 repository.
# Yeni boş ağaç için tarihsel referans, mevcut ağacı yeniden sync etme:
# repo init -u https://android.googlesource.com/platform/manifest -b android-10.0.0_r47
# repo sync
repo manifest -r > "$N/reports/aosp10-pinned-manifest.xml"
source build/envsetup.sh
# Referans: aosp_arm64-userdebug, out ~94 GB. Yeniden çalıştırma gerekmiyor.
# lunch aosp_arm64-userdebug
# m -j12
export OUT_DIR="$N/build/q-user-policy"
# Gerçek GSI hedefi, ayrı OUT_DIR ~71 GB:
# lunch gsi_arm64-user
# m -j12
P="$OUT_DIR/target/product/gsi_arm64"
sha256sum "$P/system.img"
```
Beklenen GSI SHA256: 8679c3a167cb5151439096ad7fb2bd4acfc0c006dc1aa65e16b8a5fe5830acd6. Tam derleme tekrar edilmemeli. Eski host uyumluluğu: libncurses5/libtinfo5, Python2.7 goldfish shebang, kesinti sonucu boş Skia objeleri. Düzeltmelerin tam kaynak diff'i bu arşivde yok.

## 2. Stok firmware ve statik inceleme
Q: T507JXU2ATL1, S: T507JXS7CXG1. AP/CP farklı son ekler taşıyabilir. Paketleri yalnız host üzerinde aç. BL, CP, PIT, TEE, EFS cihaz üzerinde değiştirilmez.
```bash
N="$HOME/NopenAndroid"
T="$N/sources/aosp10/out/host/linux-x86/bin"
Q="$N/firmware/extracted/q"
# AP içinden .lz4 dosyaları çıkarılmış olmalı.
# lz4 -d "$Q/super.img.lz4" "$Q/super.img"
# "$T/simg2img" "$Q/super.img" "$Q/super.raw.img"
# mkdir -p "$Q/partitions"
# "$T/lpunpack" "$Q/super.raw.img" "$Q/partitions"
# "$T/lpdump" "$Q/super.raw.img"
# Boot, dtbo, vbmeta AVB bilgi incelemesi (değişiklik yok):
# python2.7 "$N/sources/aosp10/external/avb/avbtool" info_image --image "$N/build/NA-003-boot-q/boot.img"
```
Eski Q boot header 2/page4096, 96 MiB, kernel 4.19.95, DTBO 24 MiB. S kernel 4.19.157, aynı modül isimlerinden ABI sonucu çıkarılmaz. Q AVB RSA4096 rollback0. Mevcut LOS vbmeta flags3, rollback1782864000. K7 ayrıca donanım/boot zinciri riskidir.

## 3. C4/C15 SELinux ve VINTF
Yerel artefaktlar: reports/NA-003-C4/plat_pub_versioned-R2.cil, build/NA-003-C14/mount, build/q-user-policy. AOSP host araçları checkvintf, secilc, sepolicy-analyze. Birleşik policy derlemesinin tüm argümanları ve checkvintf dirmap eşlemeleri yerel raporlarda aranmalı; burada uydurulmaz.
Yapılan tek normatif uyarlama: toolbox_29_0 system_data_file_29_0 file (getattr unlink) allow içinden unlink kaldırıldı, getattr korundu. -N veya permissive ile bypass yapılmadı. Stok Samsung product policy GSI ile uyumsuz; AOSP product kullanıldı. Nihai birleşik VINTF yeniden denetlenecek.

## 4. R1 vendor düzenlemesi
Geçmiş yöntem: yalnız host üzerindeki kopya. İlk denemede ENOSPC, +64 MiB ile çözüldü. Aşağıdaki komutlar tarihsel yöntemi temsil eder; mevcut R1 imajı varsa tekrar uygulama. Orijinal vendor imajına değil yeni dosyaya uygulanır.
```bash
N="$HOME/NopenAndroid"
V="$N/build/NA-BOOT-R1/vendor.img"
M="$N/build/NA-BOOT-R1/vendor-mount"
# cp "$N/firmware/extracted/q/partitions/vendor.img" "$V"
# sudo e2fsck -f -p "$V"
# truncate -s +64M "$V"
# sudo resize2fs "$V"
# mkdir -p "$M"; sudo mount -o loop,rw "$V" "$M"
# sudo rm "$M/etc/selinux/precompiled_sepolicy"
# sudo sh -c 'cat "$1" > "$2"' _ "$N/reports/NA-003-C4/plat_pub_versioned-R2.cil" "$M/etc/selinux/plat_pub_versioned.cil"
# sudo cmp "$N/reports/NA-003-C4/plat_pub_versioned-R2.cil" "$M/etc/selinux/plat_pub_versioned.cil"
# sync; sudo umount "$M"
```
R1 product, GSI P/system/product (~310 MiB) ve file_contexts.bin ile mkuserimg_mke2fs/e2fsdroid -a /product kullanılarak 458227712 bayt oluşturuldu. Tam argüman geçmişi elde değil. R1 vendor 858562560 bayt, system raw 1407168512, odm 4349952.

## 5. R1 Super üretimi ve Windows aktarımı
Geometri R2 ile aynı; Fedora betiğindeki super aşaması tam lpmake argümanlarını kaydeder. R1 farkı: Q vendor (R2 CIL yaması ile), sparse çıktı (--sparse), Q boot/DTBO. R1 imajı zaten var. Yeniden paketlemeye ihtiyaç yok.
```bash
N="$HOME/NopenAndroid"
D="$N/build/NA-BOOT-R1"
ls -lh "$D"
# Windows C:/NopenAndroid-R1 kopyası mevcut:
# mkdir -p /mnt/c/NopenAndroid-R1
# cp "$D"/{boot.img,dtbo.img,super.img,vbmeta.img} /mnt/c/NopenAndroid-R1/
```
Eski Q boot ve deneysel vbmeta hiçbir koşulda bu checkpoint üzerinden flash edilmez. R2, bunların yerine yeni host adayı üretir. R2 script cihazda bölüm yazmaz.

## 6. Fedora geçişi
```bash
# Windows PowerShell: wsl --shutdown ; shutdown /s /t 0
# Fedora:
lsblk -f
# sudo mkdir -p /mnt/windows
# sudo mount -o ro /dev/nvme1n1p2 /mnt/windows
ls -lh /mnt/windows/NopenAndroid-R1 /mnt/windows/NopenBackup
# sudo dnf install android-tools -y
lsusb
# sudo dmesg -W | grep --line-buffered -Ei 'usb|xhci'
```
Disk adı yalnız bu PC'de doğrulandı; başka makinede lsblk ile doğrula. Recovery ADB çalışır; Download/FastbootD kesintili. USB sürücüsünü tekrar tekrar kurma.
