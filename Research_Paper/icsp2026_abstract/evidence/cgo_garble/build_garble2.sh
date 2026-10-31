set -e
G="$HOME/sdk/go1.25.3"
if [ ! -x "$G/bin/go" ]; then
  mkdir -p "$HOME/sdk" && cd "$HOME/sdk"
  curl -sfL -o go1.25.3.tgz https://go.dev/dl/go1.25.3.linux-amd64.tar.gz
  tar -xzf go1.25.3.tgz && mv go go1.25.3 && rm go1.25.3.tgz
fi
export PATH="$G/bin:$HOME/go/bin:/usr/bin:/bin" GOTOOLCHAIN=local
go version
go install mvdan.cc/garble@v0.15.0
D="$(dirname "$0")"; OUT="$D/out"; cd "$D/garble"
go build -o "$OUT/p01_plain" . && echo "built plain"
garble build -o "$OUT/p01_garble" . && echo "built garble"
garble -literals -tiny build -o "$OUT/p01_garble_literals_tiny" . && echo "built garble -literals -tiny"
ls -la "$OUT" | grep p01
