#!/bin/sh
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BASE="${XDG_DATA_HOME:-$HOME/.local/share}/icons/Nopenium"
mkdir -p "$BASE/cursors"
cp "$HERE/Nopenium/index.theme" "$BASE/index.theme"
cp "$HERE/Nopenium/cursors/left_ptr" "$BASE/cursors/left_ptr"
ln -sf left_ptr "$BASE/cursors/default"
ln -sf left_ptr "$BASE/cursors/arrow"
printf 'Nopenium cursor theme installed in %s\n' "$BASE"
printf 'Select Nopenium in desktop pointer settings, then log out/in if needed.\n'
