#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p third_party/wintun release/windows
if [ ! -f third_party/wintun/wintun/bin/amd64/wintun.dll ]; then
  curl -L --fail -o /tmp/wintun.zip https://www.wintun.net/builds/wintun-0.14.1.zip
  unzip -o /tmp/wintun.zip -d third_party/wintun
fi
cp third_party/wintun/wintun/bin/amd64/wintun.dll release/windows/
cp third_party/wintun/wintun/LICENSE.txt release/windows/WINTUN-LICENSE.txt
echo "wintun.dll: release/windows"
