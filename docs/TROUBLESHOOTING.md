# Troubleshooting

## The client cannot reach the server

Confirm the network name and password with the owner. The relay address and
port are built into the client and are not configurable from the window.

If other members are also offline, the relay is stopped or its port is not
forwarded. The client uses a single TCP port.

## TLS errors

- `certificate verify failed`: check the system date and time, update the
  operating system certificate store, and confirm the domain resolves to the
  relay.
- `wrong version number`: something other than the HyperVPN relay is listening
  on the port.

## Windows adapter errors

- `wintun.dll not found`: extract the entire archive.
- `WintunCreateAdapter failed`: run as administrator and close other copies of
  the client.
- No internet after closing the client: remove the `hvpn` adapter in Network
  Connections if Windows left it behind after a crash.

## Linux interface errors

- `open /dev/net/tun: Permission denied`: run with `sudo -E`.
- `ip addr failed`: make sure the `ip` command from iproute2 is installed.
- The interface disappears after exit: this is expected. The TUN device is not
  persistent.

## Peers appear offline

The relay removes a peer after 45 seconds without traffic. A client behind a
strict firewall may be unable to keep the connection open. Try another
network.

## Speed is lower than expected

The effective limit is the smaller of the client limit and the network
maximum. The relay operator can inspect the current value in the admin panel.
A limit of 10,000 kbps is enough for normal play; a lower value may increase
latency during updates or downloads.

## Identity change warning

The peer's Ed25519 key is different from the stored key. Confirm the change
with the peer in person or through another channel. Then remove the old line
from:

- Windows: `%APPDATA%\hvpn\known_peers`
- Linux: `~/.config/hvpn/known_peers`

Reconnect. The new key is stored on first contact.
