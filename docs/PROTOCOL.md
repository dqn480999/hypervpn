# Protocol overview

## Framing

TCP with TLS 1.3, ALPN `hvpn/1`. Each frame is:

```
uint32 length
uint8  type
byte[] body
```

`length` includes the type byte. The maximum frame is 1 MiB. IP packets use an
MTU of 1400 bytes.

## Message types

| ID | Name | Direction |
| --- | --- | --- |
| 1 | ClientHello | client to server |
| 2 | ServerHello | server to client |
| 3 | AuthRequest | client to server |
| 4 | AuthOk | server to client |
| 5 | AuthFail | server to client |
| 6 | PeerList | server to client |
| 7 | PeerJoined | server to client |
| 8 | PeerLeft | server to client |
| 9 | KeyOffer | peer to peer via relay |
| 10 | Data | peer to peer via relay |
| 11 | Ping | both |
| 12 | Pong | both |
| 13 | SetLimits | client to server |
| 14 | LimitsOk | server to client |
| 15 | Kick | server to client |
| 16 | Bye | both |
| 17 | PeerPing | peer to peer |
| 18 | PeerPong | peer to peer |
| 19 | ServerNotice | server to client |

## Login

1. Client sends its network, login, and a 32-byte nonce.
2. Server replies with a 32-byte nonce and its time.
3. Client sends an Argon2id-protected password, Ed25519 public key, ephemeral
   X25519 public key, ephemeral ML-KEM public key, and two signatures.
4. Server verifies the password, the signatures, the login binding, and the
   per-IP session limit.
5. Server assigns `10.77.x.y`, sends the current peer list, and announces the
   new peer to everyone else.

The authentication signature covers the network name, login, both nonces, and
all key material. The peer signature covers the network name, login, and the
ephemeral public keys.

## Peer key exchange

For direction A to B:

1. A computes `X25519(A.ephemeral_secret, B.ephemeral_public)`.
2. A encapsulates an ML-KEM secret to `B.ephemeral_mlkem_public`.
3. Both secrets and both identities are hashed with BLAKE2b.
4. A sends a signed `KeyOffer` containing the ML-KEM ciphertext, a random
   8-byte prefix, and the signature.
5. A encrypts each packet with XChaCha20-Poly1305.

B verifies the signature with A's pinned Ed25519 key, decapsulates ML-KEM,
derives the same key, and checks the replay window.

## Limits

The server keeps two token buckets per client: upload and download. Rates are
configured in kbps. The client can request a lower rate; the server clamps the
request to the network maximum. A request of `0` means the network maximum.

## Keepalive

The client sends a server ping every 3 seconds and peer pings every 5 seconds.
The relay closes a session after 45 seconds without traffic. Reconnects use
exponential backoff up to 15 seconds.
