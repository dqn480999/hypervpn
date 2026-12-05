HyperVPN client 1.0.3
=====================

A private LAN client for small groups. The relay address is built into the
client and is not shown in the window.

You need two values from the network owner:

    network name
    network password

The login is generated automatically from the local identity. There is no
account to create.

WINDOWS
-------
1. Extract the entire archive.
2. Keep wintun.dll next to hvpn-client.exe.
3. Run hvpn-client.exe as administrator.
4. Enter the network name and password.
5. Press the connect button.

The client creates a virtual adapter named "hvpn" and a route for
10.77.0.0/16. Closing the client removes them.

LINUX
-----
1. Extract the archive and enter the linux directory.
2. Run: ./hvpn-client
   The client asks for administrator rights through pkexec.
3. Enter the network name and password.

The client needs Qt 6 Widgets and libsodium. It creates a TUN interface named
hvpn0, then drops root privileges back to your user.

USING THE NETWORK
-----------------
The client shows your virtual address, for example 10.77.12.34. To connect to
a game hosted by another member, use that member's virtual address and the
game port: use your virtual IP and the game's port.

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
