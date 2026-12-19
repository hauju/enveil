#!/usr/bin/env bash
# oxidt-ci's release build (.oxidt/ci.toml, step "Release", main only), as the
# directory [deploy] ships:
#
#   release/enveil/server               the fullstack server (x86-64)
#   release/enveil/public/              the WASM client and assets
#   release/enveil/ca-certificates.crt  CA roots; debian:trixie-slim has none
#
# Runs in rust:1.99.0-trixie on x86-64 or aarch64 workers and always builds an
# x86-64 server. Same glibc as the deploy image (trixie), so on aarch64
# Debian's cross gcc is enough.
set -euo pipefail
cd "$(dirname "$0")/.."

TARGET=x86_64-unknown-linux-gnu
DX=0.7.10 # must track the dioxus version Cargo.lock resolved to
BUN=1.3.5
OUT="$PWD/release/enveil"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq unzip >/dev/null
case "$(uname -m)" in
x86_64)
    dx_sum=4363e4ed2a3f1eb7f4d38d2d59aed59ce43271c44c16b425e92c89a64761fbe7
    bun_arch=x64-baseline bun_sum=6bddacd6a65855698b9816f2d74871eda4dd0b7fa921140c6445248f94a742fd
    ;;
aarch64)
    dx_sum=8f1a17d3218700ffbe15e6540d936a178b2556fc801121a31082e3ba4ab9ef55
    bun_arch=aarch64 bun_sum=ed01000f85bd97785228ad2845dc92a1860b8054856826d7317690ac8f8ee74b
    apt-get install -y -qq gcc-x86-64-linux-gnu g++-x86-64-linux-gnu libc6-dev-amd64-cross >/dev/null
    export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc
    export CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc
    export CXX_x86_64_unknown_linux_gnu=x86_64-linux-gnu-g++
    ;;
*) echo "unsupported machine $(uname -m)" >&2 && exit 1 ;;
esac

# Release builds stay out of the cached target/ (debug, for Clippy and tests).
export CARGO_TARGET_DIR=/tmp/release-target

tools=$(mktemp -d)
echo "--- tools ($(uname -m))"
curl -fsSL "https://github.com/DioxusLabs/dioxus/releases/download/v$DX/dx-$(uname -m)-unknown-linux-gnu.tar.gz" -o "$tools/dx.tar.gz"
echo "$dx_sum  $tools/dx.tar.gz" | sha256sum -c --quiet -
tar -xzf "$tools/dx.tar.gz" -C "$tools"
curl -fsSL "https://github.com/oven-sh/bun/releases/download/bun-v$BUN/bun-linux-$bun_arch.zip" -o "$tools/bun.zip"
echo "$bun_sum  $tools/bun.zip" | sha256sum -c --quiet -
unzip -qj "$tools/bun.zip" -d "$tools"
rustup target add "$TARGET" >/dev/null
export PATH="$tools:$PATH"

cd app
echo "--- css"
bun install --frozen-lockfile
bun run --bun styles

echo "--- bundle (server $TARGET)"
# An explicit @server gets no platform from dx, which then turns the `web`
# feature on whatever --no-default-features says; --server pins it.
dx bundle --web --release \
    @client \
    @server --server --target "$TARGET" --no-default-features --features server

bundle=$(dirname "$(find "$CARGO_TARGET_DIR/dx/enveil-server/release/web" -maxdepth 2 -type f -name server | head -1)")
rm -rf "$OUT" && mkdir -p "$OUT"
cp -R "$bundle/." "$OUT/"
test -x "$OUT/server" -a -d "$OUT/public" || { echo "release lacks server or public/" >&2; ls -la "$OUT" >&2; exit 1; }
# gloo-timers is a web-only dependency: its path in the server means the
# browser half got linked after all.
if grep -aq 'gloo-timers' "$OUT/server"; then
    echo "server was built with the web feature" >&2 && exit 1
fi
cp /etc/ssl/certs/ca-certificates.crt "$OUT/ca-certificates.crt"
echo "built $OUT"
