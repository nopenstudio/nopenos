#!/usr/bin/env bash
# Offline single-partition integrity check, not device trust verification.
set -euo pipefail
umask 077
if [[ $# -ne 2 ]]; then echo "Usage: bash $0 AVBTOOL SYSTEM_IMAGE" >&2; exit 2; fi
tool=$(realpath "$1")
image=$(realpath "$2")
[[ -x "$tool" && -f "$image" ]] || exit 2
w=$(mktemp -d)
trap 'rm -f -- "$w/system.img"; rmdir -- "$w"' EXIT
ln -s -- "$image" "$w/system.img"
sha256sum "$image"
"$tool" info_image --image "$w/system.img"
echo 'Local embedded-key check only; device trust is NOT established.'
timeout -k 3 120 "$tool" verify_image --image "$w/system.img"
