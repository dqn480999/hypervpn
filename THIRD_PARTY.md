# Third-party components

- **libsodium 1.0.20** — ISC license. X25519, Ed25519,
  XChaCha20-Poly1305, BLAKE2b, Argon2id, random generation.
- **OpenSSL 3.5.x / 4.x** — Apache License 2.0. TLS 1.3, ML-KEM-768,
  AES-GCM, SHA-256, X.509.
- **Qt 6 Widgets** — LGPLv3 or commercial license. Linux interface, linked
  dynamically.
- **Wintun 0.14.1** — WireGuard LLC prebuilt binary license. Windows virtual
  adapter. The text is shipped as `WINTUN-LICENSE.txt`.
- **MinGW-w64** — build toolchain only, not distributed.

The Wintun DLL is redistributed unmodified as required by its license. The
client calls only its public API.
