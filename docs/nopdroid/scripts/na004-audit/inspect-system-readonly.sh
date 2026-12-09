#!/usr/bin/env bash
# Inspect an existing raw ext4 image without writing to it.
set -euo pipefail
umask 077
if [[ $# -ne 1 ]]; then echo "Usage: bash $0 RAW_EXT4_SYSTEM_IMAGE" >&2; exit 2; fi
image=$(realpath "$1")
[[ -f "$image" ]] || exit 2
sha256sum "$image"
for p in /init.rc /system/bin/init /system/etc/selinux/plat_sepolicy.cil; do
    echo "=== $p ==="
    debugfs -R "stat $p" "$image"
done
echo '=== filesystem read-only check ==='
e2fsck -fn "$image"
echo 'Filesystem check is not a signature or deployment test.'
