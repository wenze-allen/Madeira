#!/bin/bash
# Build this port's ir50_32.dll (build/wine-i386/ir50_32), the Video for Windows decoder of Indeo 3/4/5 and MPEG-4,
# as a 32-bit PE with llvm-mingw and ship it as app/Madeira/i386-windows/ir50_32.dll. What it is for and how it
# decodes: the top of ir50_32.c, and docs/MEDIA.md.
#
# It has the name of Wine's Indeo 5 driver, which build.sh skips (that one needs GStreamer and knows one codec):
# system.ini of every prefix names the driver so, and games look for it by that name.
#
# Any failure leaves the farm without the DLL, as it was before it existed, and exits 1 with a ::warning::.
#
#   IR50_OUT=<dir>   work directory (default wine/build-i386/ir50_32)
#   IR50_NO_SHIP=1   build and check, but do not copy into the bundle
#   SHIP_DIR=<dir>   where the i386 farm is (default app/Madeira/i386-windows)
#   MINGW=<dir>      llvm-mingw bin directory (default: the CI toolchain)
set -eu
R="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MINGW="${MINGW:-$R/toolchains/llvm-mingw-20260421-ucrt-macos-universal/bin}"
SRC="$R/build/wine-i386/ir50_32"
SHIP="${SHIP_DIR:-$R/app/Madeira/i386-windows}"
OUT="${IR50_OUT:-$R/wine/build-i386/ir50_32}"
CC="$MINGW/i686-w64-mingw32-clang"
READOBJ="$MINGW/llvm-readobj"

fail() {
    echo "::warning::ir50_32.dll NOT built ($*). Games that play Indeo or MPEG-4 AVI movies through MCI or Video for Windows will not show them."
    exit 1
}

[ -x "$CC" ] || fail "no i686 clang at $CC: llvm-mingw missing"
[ -d "$SHIP" ] || [ "${IR50_NO_SHIP:-0}" = 1 ] || fail "$SHIP does not exist"

rm -rf "$OUT"
mkdir -p "$OUT"
# File alignment 4096 like every DLL of the i386 farm; the C runtime comes through api-ms-win-crt-*.
"$CC" -std=c99 -O2 -Wall -Wextra -Werror -shared -o "$OUT/ir50_32.dll" "$SRC/ir50_32.c" "$SRC/ir50_32.def" \
    -Wl,--enable-stdcall-fixup -Wl,--no-insert-timestamp -Wl,--file-alignment=4096 2> "$OUT/build.err" \
    || { cat "$OUT/build.err"; fail "compiling failed"; }
"$MINGW/i686-w64-mingw32-strip" --strip-debug "$OUT/ir50_32.dll" || fail "strip failed"

# The result: a 32-bit image that exports DriverProc and imports system and UCRT DLLs only (winegstreamer and mfplat
# are loaded when a movie needs them).
"$READOBJ" --file-headers "$OUT/ir50_32.dll" | grep -q "IMAGE_FILE_MACHINE_I386" || fail "the result is not an i386 image"
exports="$("$READOBJ" --coff-exports "$OUT/ir50_32.dll" | awk '$1 == "Name:" && $2 != "" { print $2 }')"
[ "$exports" = DriverProc ] || fail "it exports '$exports', not DriverProc"
bad="$("$READOBJ" --coff-imports "$OUT/ir50_32.dll" | awk '$1 == "Name:" { print tolower($2) }' \
    | grep -vE '^kernel32\.dll$|^api-ms-win-crt-[a-z-]+-l1-1-0\.dll$' || true)"
[ -z "$bad" ] || fail "it imports $bad"

if [ "${IR50_NO_SHIP:-0}" = 1 ]; then
    echo "ir50_32.dll built at $OUT/ir50_32.dll (not shipped, IR50_NO_SHIP=1)"
    exit 0
fi
cp "$OUT/ir50_32.dll" "$SHIP/ir50_32.dll.tmp" && mv -f "$SHIP/ir50_32.dll.tmp" "$SHIP/ir50_32.dll" || fail "copying into the bundle failed"
echo "::notice::ir50_32.dll (Indeo 3/4/5, MPEG-4) built for i386 ($(wc -c < "$SHIP/ir50_32.dll" | tr -d ' ') bytes)"
