#!/usr/bin/env bash
# Build src/ under every optimisation setting and every installed gccgo. Run in WSL as root:
#   wsl -d Ubuntu -u root -- bash /mnt/e/QClairVoyance/binary_analyzer/experiment_optimization_do/build.sh
# Writes bin/<variant> (ELF x86-64), facts/<variant>.nm (defined symbols, empty when stripped),
# facts/<variant>.sections (readelf -S), and build_log.tsv
# (variant, compiler, flags, status, run output, ground-truth entries the build cannot contain).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
W=/root/optexp_build
rm -rf "$W" "$HERE/bin" "$HERE/facts"
mkdir -p "$W" "$HERE/bin" "$HERE/facts"
cp "$HERE"/src/*.go "$W/"
printf 'module optexp\n\ngo 1.18\n' > "$W/go.mod"
LOG="$HERE/build_log.tsv"
printf 'variant\tcompiler\tflags\tstatus\trun_output\tgt_exclude\n' > "$LOG"

GOROOT_=/root/gos/go1.23.12/go
GC_VER="$($GOROOT_/bin/go version)"

record() {  # variant compiler flags status gt_exclude
  local out="$HERE/bin/$1" run=""
  if [ "$4" = ok ]; then
    run="$(timeout 120 "$out" 2>&1 | head -1)"
    nm --defined-only "$out" > "$HERE/facts/$1.nm" 2>/dev/null || true
    readelf -SW "$out" > "$HERE/facts/$1.sections" 2>/dev/null || true
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$run" "$5" >> "$LOG"
  echo "$1: $4 $run"
}

gc_build() {  # variant gcflags ldflags
  ( cd "$W" && env PATH="$GOROOT_/bin:$PATH" GOROOT="$GOROOT_" GOPATH=/root/gopath_bench GOCACHE=/root/gocache/optexp \
      GOTOOLCHAIN=local GOFLAGS=-mod=mod CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
      go build -trimpath -gcflags="$2" -ldflags="$3" -o "$HERE/bin/$1" . ) \
    && record "$1" "$GC_VER" "-gcflags='$2' -ldflags='$3'" ok "" \
    || record "$1" "$GC_VER" "-gcflags='$2' -ldflags='$3'" FAIL ""
}

# gccgo is driven directly, so it applies no build constraints: pick the file
# ed25519_use.go's constraint would. GCC 9's libgo is Go 1.12, before crypto/ed25519.
gccgo_build() {  # compiler variant flags...
  local cc="$1" v="$2"; shift 2
  local ver files exclude=""
  ver="$("$cc" --version | head -1)"
  if [ "$("$cc" -dumpversion | cut -d. -f1)" -lt 10 ]; then
    files="main.go ed25519_absent.go"; exclude="Ed25519"
  else
    files="main.go ed25519_use.go"
  fi
  # shellcheck disable=SC2086 # $files is a word list on purpose
  ( cd "$W" && "$cc" "$@" -o "$HERE/bin/$v" $files ) \
    && record "$v" "$ver" "$*" ok "$exclude" || record "$v" "$ver" "$*" FAIL "$exclude"
}

# gc: no -O levels exist. -N disables optimisation, -l disables inlining (closest to -O0).
# The default build is gc's only optimised mode; the linker always drops unreachable functions.
gc_build gc_N_l          "all=-N -l" ""
gc_build gc_N_l_s_w      "all=-N -l" "-s -w"
gc_build gc_default      ""          ""
gc_build gc_default_s_w  ""          "-s -w"

# gccgo 13: the full optimisation matrix. The GCC back end, so the literal -O0/-O2/-O3/-Os/-flto
# flags apply. -static-libgo puts the Go runtime and crypto/* inside the binary (libgo.a is GCC's
# prebuilt -O2 build).
for O in O0 O2 O3 Os; do
  gccgo_build gccgo-13 "gccgo_${O}"        -$O -static-libgo
  gccgo_build gccgo-13 "gccgo_${O}_lto"    -$O -static-libgo -flto
  gccgo_build gccgo-13 "gccgo_${O}_lto_s"  -$O -static-libgo -flto -s
done
# Default gccgo linking: crypto/* stays in the shared libgo.so, not in the binary.
gccgo_build gccgo-13 gccgo_O0_dynlibgo -O0
gccgo_build gccgo-13 gccgo_O2_dynlibgo -O2
# Most aggressive size build: LTO plus per-function sections and linker garbage collection, stripped.
gccgo_build gccgo-13 gccgo_Os_lto_gcsections_s -Os -static-libgo -flto -ffunction-sections -fdata-sections -Wl,--gc-sections -s

# Other GCC releases: the shapes that exercise different readers — static with symbols, static
# stripped (export data only), and libgo.so (imports only). GCC 9 and 10 mangle names the old way
# (`crypto..z2frsa`), 12 and 14 the current way (`crypto_1rsa`) — measured, the switch is GCC 11.
for G in 9 10 12 14; do
  if ! command -v "gccgo-$G" >/dev/null; then
    echo "gccgo-$G not installed; skipping"
    continue
  fi
  gccgo_build "gccgo-$G" "gccgo${G}_O0"        -O0 -static-libgo
  gccgo_build "gccgo-$G" "gccgo${G}_O2"        -O2 -static-libgo
  gccgo_build "gccgo-$G" "gccgo${G}_O2_s"      -O2 -static-libgo -s
  gccgo_build "gccgo-$G" "gccgo${G}_O2_dynlibgo" -O2
done

ls -l "$HERE/bin"
