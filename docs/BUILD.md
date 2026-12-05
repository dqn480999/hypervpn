# Building the client

## Linux

Packages on Debian or Ubuntu:

```bash
sudo apt install build-essential cmake pkg-config libsodium-dev libssl-dev qt6-base-dev
```

Build:

```bash
./scripts/build-linux-client.sh
```

The result is `release/linux/hvpn-client`.

The binary is dynamically linked to Qt 6, libsodium, and OpenSSL. A system
without those libraries cannot run it.

## Windows cross-build

Build dependencies once:

```bash
sudo apt install g++-mingw-w64-x86-64 binutils-mingw-w64-x86-64 unzip perl
./scripts/build-deps-windows.sh
```

Build the client:

```bash
./scripts/build-windows-client.sh
./scripts/fetch-wintun.sh
```

The result is `release/windows/hvpn-client.exe`, a static build apart from
Windows system DLLs. `wintun.dll` is a separate driver and must be shipped
next to the executable.

## Native Windows build

Use MSYS2 with the `mingw-w64-x86-64` toolchain and the corresponding
`libsodium`, `openssl`, and `cmake` packages:

```bash
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

The CMake project selects the Win32 interface automatically when `WIN32` is
defined.

## Checksums

Create release checksums after building:

```bash
cd release
sha256sum windows/* linux/* > SHA256SUMS.txt
```
