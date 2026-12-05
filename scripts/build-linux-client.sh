#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
mkdir -p release/linux
cp build/hvpn-client release/linux/
strip release/linux/hvpn-client 2>/dev/null || true
echo "client: $(pwd)/release/linux/hvpn-client"
