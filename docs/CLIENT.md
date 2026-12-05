# Client guide

## Server settings

The client ships with fixed settings:

```
host:    daqn4809aa.ru
port:    2053
network: main
```

There is no server list and no port field. If the operator changes the relay,
a new client build is published.

## Windows

Requirements: Windows 10 or 11, 64-bit, administrator rights.

1. Extract the whole archive, not only the executable.
2. Confirm that `hvpn-client.exe` and `wintun.dll` are in the same folder.
3. Run `hvpn-client.exe`. Accept the elevation prompt.
4. Enter a unique login and the network password.
5. Press the connect button.

The client creates a network adapter named `hvpn`, assigns a `10.77.x.y`
address, and adds a route for `10.77.0.0/16`. Closing the client removes the
adapter and its routes.

If the elevation prompt is canceled, the client opens but cannot create the
adapter.

## Linux

Requirements: x86-64 Linux, Qt 6 Widgets, libsodium, and root access for the
TUN setup.

```bash
tar xzf HyperVPN-1.0.0-linux-x64.tar.gz
cd linux
sudo -E ./hvpn-client
```

`-E` keeps `DISPLAY`, `XAUTHORITY`, and the user session variables. After the
interface and routes are ready, the client drops privileges to the invoking
user when `SUDO_UID` is available.

The interface is named `hvpn0`. The client adds `10.77.0.0/16` and a route for
limited broadcast through the tunnel.

## Connecting

Fields:

- **Login**: unique inside the network. Use letters, digits, `_`, `-`, and
  `.`, up to 32 characters.
- **Password**: the network password from the operator. It is not stored on
  disk.

The server keeps the IP address tied to the login. Reconnecting normally
returns the same `10.77.x.y` address.

## Peers

The table shows:

- login;
- virtual IP;
- round-trip time to the peer;
- bytes received and sent;
- a short identity fingerprint.

A red row with the changed-key marker means the peer's identity key changed. Do not send
data to that peer until you confirm the change with them. Delete the local
`known_peers` file only after confirmation.

## Limits

The two fields control upload and download in kbps. The client applies its
own limit and the server applies the network cap. The final value is the
smaller of the two.

Recommended values:

| Use | Limit |
| --- | --- |
| One game, voice chat | 5,000 kbps |
| Several games or file transfer | 10,000-25,000 kbps |
| No local limit, server policy only | 0 |

The default is 10,000 kbps. A game session usually uses far less than
1,000 kbps.

## Hosting a game

1. Start the game server on your computer and allow it through the local
   firewall.
2. Find your virtual IP in the client.
3. Send that IP and the game port to the other members.
4. They connect to `10.77.x.y:<port>`.

LAN discovery through broadcast is not guaranteed on every game and operating
system. Direct connection by virtual IP is the reliable path.

## Logs and local data

| Path | Contents |
| --- | --- |
| `%APPDATA%\hvpn\` (Windows) | identity key, trusted peer keys, settings |
| `~/.config/hvpn/` (Linux) | identity key, trusted peer keys, settings |

The network password is never written to these files.

## Troubleshooting

### Cannot connect

- Confirm the client is version 1.0.0 or newer.
- Confirm the relay is online and TCP port 2053 is open.
- Check the system clock. TLS certificate checks fail when the clock is far
  off.
- Try another network if the current one blocks unusual ports.

### Connected, but peers do not appear

- Every member must use the same network name and password.
- The login must be unique.
- Wait for the peer list to refresh, or reconnect.

### Connected, but the game does not see the host

- Use the virtual IP, not the host's home LAN address.
- Allow the game port in the host firewall.
- Some games require the host to bind `0.0.0.0` instead of `127.0.0.1`.

### "tun: permission denied"

Start the client with `sudo -E` on Linux or as administrator on Windows.

### "identity key changed"

The peer reinstalled the client or changed devices. Confirm the new
fingerprint with the peer, then remove the old entry from `known_peers` and
reconnect.
