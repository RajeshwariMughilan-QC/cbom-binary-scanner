#!/bin/bash
# Pinned Go toolchains (spec 5.5: 1.15, 1.18, 1.21, 1.23, latest) into /root/gos/<ver>, and cbomkit-theia built with the newest.
set -u
mkdir -p /root/gos /root/benchtools/bin
for v in go1.15.15 go1.18.10 go1.21.13 go1.23.12 go1.26.8; do
  if [ ! -x /root/gos/$v/go/bin/go ]; then
    mkdir -p /root/gos/$v && curl -sfL https://go.dev/dl/$v.linux-amd64.tar.gz | tar -C /root/gos/$v -xz && echo "installed $v" || echo "FAILED $v"
  fi
done
if [ ! -x /root/benchtools/bin/cbomkit-theia ]; then
  export GOPATH=/root/gopath GOBIN=/root/benchtools/bin PATH=/root/gos/go1.26.8/go/bin:$PATH GOTOOLCHAIN=local
  go install github.com/cbomkit/cbomkit-theia@latest 2>&1 | tail -5
  ls -la /root/benchtools/bin/
fi
echo GO_DONE
