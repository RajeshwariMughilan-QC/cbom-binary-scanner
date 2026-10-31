set -e
export PATH="/usr/local/go/bin:/usr/bin:/bin" GOTOOLCHAIN=local GOFLAGS=-mod=mod GOPROXY=off
D="$(dirname "$0")"; OUT="$D/out"; mkdir -p "$OUT"
cd "$D/cgo"; [ -f go.mod ] || printf 'module cgotest\n\ngo 1.22\n' > go.mod
CGO_ENABLED=1 go build -o "$OUT/cgo_openssl" . && echo "built cgo dynamic"
CGO_ENABLED=1 go build -ldflags "-s -w" -o "$OUT/cgo_openssl_stripped" . && echo "built cgo stripped"
CGO_ENABLED=1 go build -ldflags '-linkmode external -extldflags "-static"' -o "$OUT/cgo_openssl_static" . 2>/dev/null && echo "built cgo static" || echo "static cgo failed"
ls -la "$OUT"
