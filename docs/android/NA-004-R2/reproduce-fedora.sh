#!/usr/bin/env bash
# NA-004 R2 reproduction, host-only image build + read-only ADB backup.
# Reconstructed from observed commands. This consolidated script is NOT device-tested.
# Never writes a device partition; no flash stage. Run individual stages in order.
set -euo pipefail
D="${NA_WORK:-$HOME/NopenAndroid/NA-004-R2-replay}"
B="${NA_BACKUP:-$HOME/NopenBackup}"
W="${NA_WINDOWS:-/mnt/windows}"
R="$W/NopenAndroid-R1"
K="4.19.325-cip132-st16-perf-g3d7a3051bc3c SMP preempt mod_unload modversions aarch64"
BOOT_HASH=aeef9150443631adaea886032cdce566bd54c9e4e9dc9d75407ddbf16f40bac2
SUPER_HASH=93ba1f5901517233da73ee72c88502eab34eaa0ccd5e49f53a5f421a7fd32788
check_hash() { printf "%s  %s\n" "$1" "$2" | sha256sum -c -; }
remote_hash() { sudo adb shell sha256sum "/dev/block/by-name/$1" | tr -d "\r" | awk '{print $1}'; }
root_check() {
  sudo adb devices; sudo adb shell id
  sudo adb shell id | grep -q "uid=0(root)"
  test "$(sudo adb shell getprop ro.boot.bootloader | tr -d "\r")" = T507JXS7CXG1
  test "$(sudo adb shell blockdev --getsize64 /dev/block/by-name/super | tr -d "\r")" = 5754585088
  test "$(remote_hash boot)" = "$BOOT_HASH"
}
mkdir -p "$D"
case "${1:-help}" in
  probe)
    lsblk -f; lsusb; sudo adb devices
    command -v adb fastboot unpack_bootimg mkbootimg lpunpack lpdump lpmake simg2img cpio modinfo
    ;;
  recovery-check)
    # Device must already be in Lineage Recovery, Advanced > Enable ADB.
    sudo adb root; root_check
    sudo adb shell cat /proc/mounts
    sudo adb shell ls -l /dev/block/mapper || true
    sudo adb shell cat /proc/modules
    sudo adb shell blockdev --getro /dev/block/by-name/super
    sudo adb shell uname -a
    ;;
  backup)
    root_check; mkdir -p "$B"
    # Existing backup never overwritten; run verify-backup instead if already present.
    for p in boot dtbo recovery vbmeta vbmeta_samsung super; do test ! -e "$B/$p.img"; done
    test ! -e "$B/SHA256SUMS"
    test ! -e "$B/super.img.partial"
    sudo adb exec-out cat /dev/block/by-name/super | dd of="$B/super.img.partial" bs=4M status=progress
    test "$(stat -c%s "$B/super.img.partial")" = 5754585088
    check_hash "$(remote_hash super)" "$B/super.img.partial"
    mv "$B/super.img.partial" "$B/super.img"
    for p in boot dtbo recovery vbmeta vbmeta_samsung; do
      cp "$W/NopenBackup/$p.img" "$B/$p.img"
      check_hash "$(remote_hash "$p")" "$B/$p.img"
    done
    (cd "$B"; sha256sum boot.img dtbo.img recovery.img super.img vbmeta.img vbmeta_samsung.img > SHA256SUMS; sha256sum -c SHA256SUMS)
    ;;
  verify-backup)
    (cd "$B"; sha256sum -c SHA256SUMS)
    check_hash "$BOOT_HASH" "$B/boot.img"; check_hash "$SUPER_HASH" "$B/super.img"
    ;;
  unpack)
    check_hash "$BOOT_HASH" "$B/boot.img"; check_hash "$SUPER_HASH" "$B/super.img"
    cd "$D"; mkdir -p los/parts q/parts los/vendor q/vendor candidate
    test ! -e q/super.raw.img
    unpack_bootimg --boot_img "$B/boot.img" --out los
    unpack_bootimg --boot_img "$R/boot.img" --out q
    for p in los q; do
      file "$p"/{kernel,dtb,ramdisk}
      gzip -dc "$p/ramdisk" | cpio -it --quiet > "$p/ramdisk-files.txt"
      grep -E "fstab|modules|\.ko$|init|ueventd" "$p/ramdisk-files.txt" || true
    done
    simg2img "$R/super.img" q/super.raw.img
    lpunpack -p vendor "$B/super.img" los/parts
    lpunpack -p vendor q/super.raw.img q/parts
    ;;
  inspect|vendor)
    cd "$D"
    # Mount extracted images only, never physical device partitions.
    for p in los q; do if mountpoint -q "$p/vendor"; then echo "Unmount $p/vendor first"; exit 1; fi; done
    sudo mount -o loop,ro,noload los/parts/vendor.img los/vendor
    trap 'sudo umount los/vendor' EXIT
    sudo mount -o loop,ro,noload q/parts/vendor.img q/vendor
    trap 'sudo umount q/vendor; sudo umount los/vendor' EXIT
    for p in los q; do
      sudo find "$p/vendor/lib/modules" -name "*.ko" -printf "%f\n" | sort > "$p/modules.txt"
      wc -l "$p/modules.txt"
      sudo find "$p/vendor/lib/modules" -name "*.ko" -exec modinfo -F vermagic {} \; | sort -u
      sudo grep -rInE "insmod|modprobe|rdbg|rmnet_perf|rmnet_shs" "$p/vendor/etc/init" || true
    done
    diff -u los/modules.txt q/modules.txt || true
    if [ "$1" = vendor ]; then
      test ! -e candidate/vendor.img
      mkdir -p candidate/vendor-mount
      cp --reflink=auto --sparse=always q/parts/vendor.img candidate/vendor.img
      sudo mount -o loop,rw candidate/vendor.img candidate/vendor-mount
      trap 'sudo umount candidate/vendor-mount; sudo umount q/vendor; sudo umount los/vendor' EXIT
      SRC="$PWD/los/vendor/lib/modules"; DST="$PWD/candidate/vendor-mount/lib/modules"
      for f in "$SRC"/*.ko; do
        NAME=$(basename "$f")
        if ! sudo test -f "$DST/$NAME"; then sudo cp -a "$DST/rdbg.ko" "$DST/$NAME"; fi
        sudo sh -c 'cat "$1" > "$2"' _ "$f" "$DST/$NAME"; sudo cmp "$f" "$DST/$NAME"
      done
      sudo rm "$DST/rdbg.ko"
      for f in "$SRC"/modules.*; do
        [ -f "$f" ] || continue; NAME=$(basename "$f")
        if ! sudo test -f "$DST/$NAME"; then sudo cp -a "$DST/modules.dep" "$DST/$NAME"; fi
        sudo sh -c 'cat "$1" > "$2"' _ "$f" "$DST/$NAME"; sudo cmp "$f" "$DST/$NAME"
      done
      test "$(sudo find "$DST" -name "*.ko" | wc -l)" = 31
      test "$(sudo find "$DST" -name "*.ko" -exec modinfo -F vermagic {} \; | sort -u)" = "$K"
      sync; sudo umount candidate/vendor-mount
      trap 'sudo umount q/vendor; sudo umount los/vendor' EXIT
      sudo e2fsck -fn candidate/vendor.img; sha256sum candidate/vendor.img
    fi
    ;;
  boot)
    cd "$D"; test ! -e candidate/boot.img
    mkbootimg --header_version 2 --pagesize 4096 --base 0x0 \
      --kernel_offset 0x00008000 --ramdisk_offset 0x20000000 --second_offset 0x0 \
      --tags_offset 0x01e00000 --dtb_offset 0x01f00000 \
      --kernel los/kernel --dtb los/dtb --ramdisk q/ramdisk \
      --board SRPTC24A004 --os_version 10.0.0 --os_patch_level 2020-12 \
      --cmdline "console=ttyMSM0,115200n8 earlycon=msm_geni_serial,0x4a90000 androidboot.console=ttyMSM0 androidboot.hardware=qcom androidboot.memcg=1 lpm_levels.sleep_disabled=1 video=vfb:640x400,bpp=32,memsize=3072000 msm_rtb.filter=0x237 service_locator.enable=1 swiotlb=2048 loop.max_part=7 firmware_class.path=/vendor/firmware_mnt/image" \
      --output candidate/boot.img
    unpack_bootimg --boot_img candidate/boot.img --out candidate/check
    for p in kernel dtb; do cmp "los/$p" "candidate/check/$p"; done
    cmp q/ramdisk candidate/check/ramdisk
    sha256sum candidate/boot.img
    gzip -dc q/ramdisk | cpio -i --to-stdout --quiet fstab.qcom
    ;;
  super)
    cd "$D"; test ! -e candidate/super.raw.img
    if mountpoint -q candidate/vendor-mount; then echo "Vendor still mounted"; exit 1; fi
    sudo e2fsck -fn candidate/vendor.img
    for p in system product odm; do lpunpack -p "$p" q/super.raw.img q/parts; done
    test "$(stat -c%s q/parts/system.img)" = 1407168512
    test "$(stat -c%s candidate/vendor.img)" = 858562560
    test "$(stat -c%s q/parts/product.img)" = 458227712
    test "$(stat -c%s q/parts/odm.img)" = 4349952
    G=qti_dynamic_partitions
    lpmake --metadata-size 65536 --metadata-slots 2 --super-name super \
      --device super:5754585088 --group "$G:5750390784" \
      --partition "system:readonly:1407168512:$G" --partition "vendor:readonly:858562560:$G" \
      --partition "product:readonly:458227712:$G" --partition "odm:readonly:4349952:$G" \
      --image system=q/parts/system.img --image vendor=candidate/vendor.img \
      --image product=q/parts/product.img --image odm=q/parts/odm.img \
      --output candidate/super.raw.img
    test "$(stat -c%s candidate/super.raw.img)" = 5754585088
    lpdump candidate/super.raw.img; mkdir -p candidate/verify-parts
    lpunpack candidate/super.raw.img candidate/verify-parts
    for p in system product odm; do cmp "q/parts/$p.img" "candidate/verify-parts/$p.img"; echo "$p: PASS"; done
    cmp candidate/vendor.img candidate/verify-parts/vendor.img; echo "vendor: PASS"
    sha256sum candidate/boot.img candidate/vendor.img candidate/super.raw.img
    echo "STATIC CANDIDATE ONLY — DO NOT FLASH"
    ;;
  *) echo "Usage: bash reproduce-fedora.sh {probe|recovery-check|backup|verify-backup|unpack|inspect|boot|vendor|super}";;
esac
