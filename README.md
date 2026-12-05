# HyperVPN Client

A desktop client for a small private LAN over the internet. It is built for
players who want a fixed, self-hosted relay instead of a public VPN service.

The relay address is compiled into the client and is not shown in the
interface. You only enter the network name and the password from the network
owner. The login is generated automatically from the local identity, so there
is no account to create.

The client does not ask for a server, port, region, or protocol.

The desktop interface is currently in Russian. This documentation is in
English.

- Website and guide: https://dqn480999.github.io/hypervpn/
- Downloads: https://github.com/dqn480999/hypervpn/releases

## Download

| Platform | Package |
| --- | --- |
| Windows 10/11 x64 | `release/HyperVPN-1.0.1-windows-x64.zip` |
| Linux x86-64, Qt 6 | `release/HyperVPN-1.0.1-linux-x64.tar.gz` |

Direct files: [Windows .exe](https://github.com/dqn480999/hypervpn/releases/download/v1.0.1/HyperVPN-1.0.1-windows-x64.exe),
[wintun.dll](https://github.com/dqn480999/hypervpn/releases/download/v1.0.1/wintun.dll),
[Linux binary](https://github.com/dqn480999/hypervpn/releases/download/v1.0.1/HyperVPN-1.0.1-linux-x64).

Every release also has a SHA-256 list. Verify it before running a binary.

## Connect

### Windows

1. Unpack the archive. Keep `wintun.dll` next to `hvpn-client.exe`.
2. Start `hvpn-client.exe` as administrator. Windows asks for elevation
   because the client creates a virtual adapter and routes.
3. Enter the network name and password from the owner.
4. Press connect.

### Linux

```bash
tar xzf HyperVPN-1.0.1-linux-x64.tar.gz
cd linux
sudo -E ./hvpn-client
```

The client needs Qt 6 Widgets and `libsodium`. It creates a TUN interface,
then drops root privileges back to your user.

After connecting, the client shows a virtual address like `10.77.12.34`.
Other members see the same address. To join a game hosted by another member,
use that member's virtual address.

## Features

- One fixed relay, no server picker.
- Only the network name and password are entered.
- Virtual IPv4 addresses from `10.77.0.0/16`.
- Peer list with virtual IP, round-trip time, and traffic counters.
- Upload and download limits in kbps. The default is 10,000 kbps in each
  direction, enough for games. The server enforces a hard maximum.
- Automatic reconnect after a dropped connection.
- Windows uses Wintun. Linux uses the kernel TUN driver.
- A small local log for diagnostics.

## Security

The public network is not a plain tunnel:

- Transport: TLS 1.3 with certificate verification and a hybrid
  `X25519MLKEM768` key exchange when the library supports it.
- Peer traffic: end-to-end encryption with X25519 plus ML-KEM-768 and
  XChaCha20-Poly1305. The relay forwards ciphertext and cannot read game
  packets.
- Identity: Ed25519 keys. The client remembers peer keys on first contact and
  warns if a key changes.
- Authentication: Argon2id password hash on the server, per-IP login limits,
  and a server-side cap on sessions from one address.

The relay still sees metadata: external IP addresses, logins, virtual IP
addresses, connection times, and traffic volume. Read [docs/SECURITY.md](docs/SECURITY.md)
for the complete model and its limits.

## Speed limits

The default limit is 10,000 kbps up and 10,000 kbps down. Gaming traffic is
small; the limit mainly prevents one peer from saturating the relay. The
server caps the value, so editing the client cannot raise it beyond the
network policy. A value of `0` means "up to the server maximum".

## Build from source

Linux:

```bash
sudo apt install build-essential cmake pkg-config libsodium-dev libssl-dev qt6-base-dev
./scripts/build-linux-client.sh
```

Windows cross-build from Linux:

```bash
sudo apt install g++-mingw-w64-x86-64 binutils-mingw-w64-x86-64 unzip perl
./scripts/build-deps-windows.sh
./scripts/build-windows-client.sh
./scripts/fetch-wintun.sh
```

The Windows build produces a self-contained executable apart from the Wintun
driver and the normal Windows system DLLs.

## Release contents

```
release/
├── HyperVPN-1.0.1-windows-x64.zip
├── HyperVPN-1.0.1-linux-x64.tar.gz
├── SHA256SUMS.txt
├── README.txt
├── DISCLAIMER.txt
├── windows/
│   ├── hvpn-client.exe
│   ├── wintun.dll
│   └── WINTUN-LICENSE.txt
└── linux/
    └── hvpn-client
```

## Disclaimer

This software is provided as is, without warranty of any kind. The authors
and the relay operator are not responsible for data loss, account or game
bans, service interruptions, hardware problems, or any damage caused by use
or misuse of the software. You are responsible for following the laws of your
country and the rules of the games and services you use. See
[docs/DISCLAIMER.md](docs/DISCLAIMER.md).

## License

The client source is MIT licensed. Wintun is distributed under the WireGuard
LLC prebuilt binary license. See [LICENSE](LICENSE) and
[THIRD_PARTY.md](THIRD_PARTY.md).
