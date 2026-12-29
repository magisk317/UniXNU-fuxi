#!/bin/sh
# build-efi-apps.sh - compile the two loader tools (apps/*/main.c) into PE32+
# EFI applications on a macOS build host and refresh the committed blobs at
# apps/<app>/<app>.efi. Objects are COFF (aarch64-pc-windows-msvc); lld-link
# emits the EFI application subsystem. Headers come from the firmware tree's
# Mu-vendored MdePkg. Run from anywhere; rebuilds belong to an owner build
# window. After touching gpt_flip.h, re-run the fixture test:
#   cc -o /tmp/host_gpt_flip tests/host_gpt_flip.c && \
#   /tmp/host_gpt_flip tests/gpt-flip/g0-sde-head.bin tests/gpt-flip/g1-sde-head.bin
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LLVM=/opt/homebrew/opt/llvm/bin
CLANG="$LLVM/clang"
LDLINK="$LLVM/lld-link"
[ -x "$LDLINK" ] || LDLINK=/opt/homebrew/opt/lld/bin/lld-link
INC="${FUXI_UEFI_MDEPKG:-$HOME/uefi-fuxi/Mu_Basecore/MdePkg/Include}"
OUT="$ROOT/.build-efi"

[ -d "$INC" ] || { echo "missing MdePkg include dir: $INC" >&2; exit 1; }
mkdir -p "$OUT"

CFLAGS="--target=aarch64-pc-windows-msvc -std=gnu11 -ffreestanding -fno-stack-protector"
CFLAGS="$CFLAGS -fno-builtin -fno-common -mgeneral-regs-only -O2 -Wall -Wextra"
CFLAGS="$CFLAGS -D__GNUC__=13 -DMDE_CPU_AARCH64 -Wno-macro-redefined"
CFLAGS="$CFLAGS -I$INC -I$INC/AArch64 -I$ROOT/apps"

for app in fuxi-hyperos fuxi-boot-fastboot; do
  echo "== compile $app"
  $CLANG $CFLAGS -c "$ROOT/apps/$app/main.c" -o "$OUT/$app.o"
  echo "== link $app"
  ( cd "$OUT" && $LDLINK /NOLOGO /ENTRY:EfiMain /SUBSYSTEM:EFI_APPLICATION \
      /OUT:"$app.efi" "$app.o" )
  cp "$OUT/$app.efi" "$ROOT/apps/$app/$app.efi"
done

echo "== identity: headers of the produced images"
for app in fuxi-hyperos fuxi-boot-fastboot; do
  echo "-- $app.efi"
  "$LLVM/llvm-readobj" --headers "$ROOT/apps/$app/$app.efi"
  ls -l "$ROOT/apps/$app/$app.efi"
  shasum -a 256 "$ROOT/apps/$app/$app.efi"
done
