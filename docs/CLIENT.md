# Client guide

## Connection fields

The relay address is compiled in and hidden. The window only asks for:

- **Network**: the name given by the network owner.
- **Password**: the network password.

No account is created. The client derives a stable login from its local
Ed25519 identity and keeps it across restarts.

## Windows

Requirements: Windows 10 or 11, 64-bit, administrator rights.

1. Extract the whole archive, not only the executable.
2. Confirm that `hvpn-client.exe` and `wintun.dll` are in the same folder.
3. Run `hvpn-client.exe`. Accept the elevation prompt.
4. Enter the network name and the network password.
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
tar xzf HyperVPN-1.0.2-linux-x64.tar.gz
cd linux
./hvpn-client
```

The client asks for administrator rights at startup through pkexec. If the
system has no polkit agent, run `sudo -E ./hvpn-client`. After the interface
and routes are ready, the client drops privileges to the invoking user.

The interface is named `hvpn0`. The client adds `10.77.0.0/16` and a route for
limited broadcast through the tunnel.

## Connecting

Fields:

- **Network**: the network name from the operator, for example `main`.
- **Password**: the network password. It is not stored on disk.

The login is generated from the local Ed25519 key and is stable for this
installation. The server keeps the IP address tied to that login.
Reconnecting normally returns the same `10.77.x.y` address.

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
4. They connect to your virtual IP and the game port.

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

- Confirm the network name and password with the owner.
- Confirm the relay is online.
- Check the system clock. TLS certificate checks fail when the clock is far
  off.
- Try another network if the current one blocks the connection.

### Connected, but peers do not appear

- Every member must use the same network name and password.
- Each installation has a distinct local identity.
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
