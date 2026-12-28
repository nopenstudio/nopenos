#!/bin/busybox sh
set -eu

attempt=0
while [ ! -S /run/nopenium/admin ]; do
    if [ "$attempt" -ge 80 ]; then
        echo "FAIL SIPAHI-001 Us admin socket unavailable"
        exit 1
    fi
    attempt=$((attempt + 1))
    busybox sleep .25
done

probe=/Kabuk/Kopru/sipahi-001-us-elf
trap 'busybox rm -f "$probe"' EXIT
busybox cp /Cekirdek/nopenctl "$probe"
busybox chmod 0755 "$probe"
printf 'ortam durum\nçıkış\n' |
    /Magma/sipahi-us-runtime run --console --terminal --us /Magma/kabuk-us.app
