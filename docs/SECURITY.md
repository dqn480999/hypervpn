# Security model

## Scope

HyperVPN protects traffic between clients and the relay, and between clients.
It does not hide the fact that a connection exists. The relay is operated by
the network owner and is trusted to enforce access policy, but it is not
trusted with the contents of peer packets.

## Transport

- TLS 1.3 only.
- The server presents a certificate for its relay domain. The client verifies
  the chain with the operating system trust store.
- The preferred key exchange group is `X25519MLKEM768`, a hybrid of X25519
  and ML-KEM-768. If the runtime does not provide it, the connection falls
  back to X25519.
- Ciphers: AES-256-GCM or ChaCha20-Poly1305.
- The application protocol is selected through ALPN `hvpn/1`.

The TLS layer protects the login exchange and all control messages. It also
prevents a passive observer from reading metadata or traffic.

## Authentication

- The network password is hashed on the server with Argon2id.
- The password crosses the network only inside TLS.
- Each client has a persistent Ed25519 identity. It signs the session key
  bundle and the authentication transcript.
- The server binds a login to the first Ed25519 key it sees. A later key
  change is rejected unless the operator changes the network policy.
- Login attempts are limited per IP address. A network also caps the number
  of simultaneous sessions from one IP.

## Peer encryption

Peers do not send plaintext to the relay. For each direction, the sender:

1. Generates an ephemeral X25519 key and an ephemeral ML-KEM-768 key.
2. Publishes the public halves in the signed peer list.
3. Derives a shared secret from X25519 and ML-KEM encapsulation.
4. Mixes the secret with the network name, both logins, both public keys, and
   both identity keys using BLAKE2b.
5. Sends a signed key offer through the relay.
6. Encrypts each IP packet with XChaCha20-Poly1305.

The nonce contains an 8-byte per-direction prefix and a 64-bit counter. The
associated data binds the source IP, destination IP, prefix, and counter. The
receiver checks the prefix and a 64-bit sliding replay window before
decrypting.

The relay sees only `source`, `destination`, `nonce`, and ciphertext. It
cannot decrypt the packet or forge a new one.

## Identity trust

On first contact, the client stores the peer's Ed25519 key in `known_peers`.
This is trust on first use. If the same login later presents a different key,
the client marks the peer as untrusted and refuses to exchange keys with it.
This detects a relay that tries to substitute keys after the first meeting.

First contact itself relies on the relay. An operator who is already
compromised before two peers meet could substitute a key. There is no separate
out-of-band fingerprint exchange in this version.

## What the relay can see

- external IP address of each client;
- login and assigned virtual IP;
- connection and disconnect times;
- packet sizes and traffic volume;
- destination virtual IP for each relayed packet.

It cannot see game payloads, passwords, or peer private keys.

## Limits

- No protection against a compromised client device.
- No anonymity guarantee. The relay knows the external IP.
- No defense against a volumetric DDoS on the relay.
- IPv4 only inside the tunnel.
- The transport is TCP. Severe packet loss can increase latency.
- Broadcast and LAN discovery are emulated by sending copies to peers and may
  not work in every game.

## Cryptographic building blocks

- X25519, Ed25519, XChaCha20-Poly1305, BLAKE2b, Argon2id: libsodium.
- TLS 1.3, ML-KEM-768, AES-GCM, SHA-256, X.509: OpenSSL.

No custom cipher or custom primitive is used.
