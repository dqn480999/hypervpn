HyperVPN client 1.0.0
=====================

A private LAN client for small groups. The relay address and port are built
in:

    daqn4809aa.ru:2053
    network: main

You need a login and the network password from the network owner.

WINDOWS
-------
1. Extract the entire archive.
2. Keep wintun.dll next to hvpn-client.exe.
3. Run hvpn-client.exe as administrator.
4. Enter a unique login and the network password.
5. Press the connect button.

The client creates a virtual adapter named "hvpn" and a route for
10.77.0.0/16. Closing the client removes them.

LINUX
-----
1. Extract the archive and enter the linux directory.
2. Run: sudo -E ./hvpn-client
3. Enter a unique login and the network password.

The client needs Qt 6 Widgets and libsodium. It creates a TUN interface named
hvpn0, then drops root privileges back to your user.

USING THE NETWORK
-----------------
The client shows your virtual address, for example 10.77.12.34. To connect to
a game hosted by another member, use that member's virtual address and the
game port: 10.77.x.y:port.

The default speed limit is 10,000 kbps up and down. For games 5,000-10,000
kbps is enough. A value of 0 means "up to the server maximum".

VERIFY
------
Compare files with SHA256SUMS.txt:

    sha256sum -c SHA256SUMS.txt

DISCLAIMER
----------
Provided as is, without warranty. The authors and relay operator are not
responsible for data loss, game or account bans, outages, lag, hardware
damage, or any other loss. You must follow the laws of your country and the
rules of the games and services you use. Read DISCLAIMER.txt for the full
text.
