#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
PREFIX="$(pwd)/third_party/win64"
SRC="$(pwd)/third_party/src"
mkdir -p "$SRC" "$PREFIX"

if [ ! -f "$SRC/libsodium-1.0.20/configure" ]; then
  curl -L --fail -o /tmp/libsodium-1.0.20.tar.gz \
    https://github.com/jedisct1/libsodium/releases/download/1.0.20-RELEASE/libsodium-1.0.20.tar.gz
  tar xzf /tmp/libsodium-1.0.20.tar.gz -C "$SRC"
fi
cd "$SRC/libsodium-1.0.20"
./configure --host=x86_64-w64-mingw32 --prefix="$PREFIX" --disable-shared --enable-static CFLAGS="-O2"
make -j"$(nproc)"
make install

if [ ! -f "$SRC/openssl-3.5.4/Configure" ]; then
  curl -L --fail -o /tmp/openssl-3.5.4.tar.gz \
    https://github.com/openssl/openssl/releases/download/openssl-3.5.4/openssl-3.5.4.tar.gz
  tar xzf /tmp/openssl-3.5.4.tar.gz -C "$SRC"
fi
cd "$SRC/openssl-3.5.4"
./Configure mingw64 no-shared no-tests no-legacy \
  --cross-compile-prefix=x86_64-w64-mingw32- \
  --prefix="$PREFIX" --openssldir="$PREFIX/ssl"
make -j"$(nproc)"
make install_sw
echo "dependencies: $PREFIX"
