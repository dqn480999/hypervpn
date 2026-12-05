#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [ ! -f third_party/win64/lib/libsodium.a ] || [ ! -f third_party/win64/lib64/libssl.a ]; then
  ./scripts/build-deps-windows.sh
fi
cmake -S . -B build-win \
  -DCMAKE_TOOLCHAIN_FILE=cmake/mingw-w64.cmake \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-win -j"$(nproc)"
mkdir -p release/windows
cp build-win/hvpn-client.exe release/windows/
if [ ! -f third_party/wintun/wintun/bin/amd64/wintun.dll ]; then
  ./scripts/fetch-wintun.sh || true
fi
if [ -f third_party/wintun/wintun/bin/amd64/wintun.dll ]; then
  cp third_party/wintun/wintun/bin/amd64/wintun.dll release/windows/
  cp third_party/wintun/wintun/LICENSE.txt release/windows/WINTUN-LICENSE.txt
fi
echo "client: $(pwd)/release/windows/hvpn-client.exe"
