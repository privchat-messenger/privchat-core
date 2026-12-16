# PrivChat Messenger: protocol

This document describes the protocol of PrivChat Messenger as implemented in the published source. It is for auditors and for anyone who wants to check the implementation. Where this text and the code differ, the code is right.

PrivChat Messenger is a peer-to-peer messenger. There are no accounts and no message server. Each device publishes a Tor v3 onion service, and devices deliver encrypted envelopes directly to each other.

Conventions:

- `‖` is concatenation. Integers are big-endian.
- `HKDF(ikm, salt, info, n)` is HKDF-SHA256 with `n` bytes of output.
- `AEAD` is ChaCha20-Poly1305 with a 12-byte nonce and a 16-byte tag. Unless stated otherwise the nonce is random and is written before the ciphertext.
- Paths are relative to the source tree obtained by laying the published repositories over one another. `ARCHITECTURE.md` says which repository holds each directory. Comments in the code are in Spanish.

## 1. Primitives

| Use | Algorithm | Sizes in bytes |
|---|---|---|
| Key agreement | X25519 | 32 |
| Key encapsulation | ML-KEM-768 | public 1184, ciphertext 1088, secret 32 |
| Signatures | Ed25519 and ML-DSA-65, both | 64 ‖ 3309 = 3373 |
| Encryption | ChaCha20-Poly1305 | key 32, nonce 12, tag 16 |
| Derivation | HKDF-SHA256, HMAC-SHA256 | |
| Passwords and PIN | Argon2id, version 1.3 | parameters in sections 20 and 21 |

A hybrid signature is valid only if both halves verify.

The common code calls one interface with two implementations. On Android, the desktop and the bot it uses the Java cryptography API with Bouncy Castle. On the iPhone it uses the Rust crate `cripto`, built on the RustCrypto and dalek crates. `cripto/src/bin/kat.rs` is a known-answer program for the Rust side.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/crypto/CryptoPrimitives.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/crypto/MlKem.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/crypto/MlDsa.kt`, `nucleo/src/jvmMain/kotlin/es/secureaudit/p2pmsg/crypto/Primitivas.jvm.kt`, `nucleo/src/iosMain/kotlin/es/secureaudit/p2pmsg/crypto/Primitivas.ios.kt`, `cripto/src/lib.rs`

## 2. Identity

An identity is three key pairs generated on the device: Ed25519, ML-DSA-65 and X25519. The public identity is the concatenation of the three public keys:

```
identity = ed25519(32) ‖ mldsa65(1952) ‖ x25519(32)            2016 bytes
id_hash  = SHA-256("privchat-identidad-v2" ‖ identity)
peer_id  = first 16 bytes of id_hash, in hexadecimal
```

The fingerprint shown to people comes from `SHA-256("privchat-huella-v2" ‖ id_hash)` written in decimal: 30 digits in six groups of five. The verification QR code carries the full 32-byte `id_hash`, which is compared in constant time.

If the stored identity cannot be opened, the app reports an error. It does not replace the identity silently.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/crypto/Identity.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Verification.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/IdentityStore.kt`

## 3. Prekeys

A prekey generation holds one X25519 signed prekey and one ML-KEM-768 key. The hybrid signature covers:

```
"privchat-prekeys-v3" ‖ id_hash ‖ spk ‖ kem ‖ capabilities(1) ‖ expiry_day(4)
```

An older signed form, `privchat-prekeys-v2`, has no capabilities and no expiry. It is still accepted.

| Parameter | Value |
|---|---|
| Rotation | every 7 days |
| Generations kept | 4 |
| Signed validity (v3 form) | 28 days |
| One-time prekeys | X25519, at most 8 per invitation and 256 in total |
| Lifetime of a one-time prekey | 7 days |

A one-time prekey is created when an invitation is served, and deleted once the handshake that used it is confirmed. After a rotation, the new signed package (`PCKB`) is announced to existing contacts inside the encrypted session, with a random delay of up to 24 hours.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/crypto/Prekeys.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/PrekeyStore.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/PaqueteClaves.kt`

## 4. Invitations

There are two forms. The compact form goes in the QR code and in the link:

```
"PCK" ‖ version(1) ‖ invite_id(16) ‖ id_hash(32) ‖ length(1) ‖ onion address
```

With a v3 onion address it takes 115 bytes. As a link it is `https://privchat.wiki/i#` followed by the base64url text. The data is in the URL fragment, which browsers do not send to the web server.

The full form (`PCI`, version 5) carries `invite_id`, the identity, the prekeys with their capabilities and expiry, the one-time prekeys, the hybrid signature, a suggested name and the address.

With a compact invitation, the app asks the inviter's onion service for the rest:

| Message | Magic | Size |
|---|---|---|
| Request | `PCIF` | 64 bytes, fixed, filled with random bytes |
| Response | `PCIR` | 8192 bytes, fixed, whether or not the invitation exists |

The result is accepted only if the invitation identifier, the address and the `id_hash` match those in the compact form. The signature is checked as well.

An invitation is valid for one person unless it was created for several. It can be revoked.

Existing contacts can request a fresh prekey package. That request has the same size and is authenticated with a truncated 31-byte HMAC, whose key comes from the X25519 agreement between the two identity keys (`info = "privchat-pcif-v3"`). The receiver accepts a clock difference of up to 24 hours, refuses repeated nonces and answers each contact at most three times in 24 hours.

File: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Invitation.kt`

## 5. Session establishment

The handshake follows the structure of PQXDH. The initiator A holds the prekey bundle of B, verifies its hybrid signature and computes:

```
DH1 = X25519(identity_A,  signed_prekey_B)
DH2 = X25519(ephemeral_A, identity_B)
DH3 = X25519(ephemeral_A, signed_prekey_B)
DH4 = X25519(ephemeral_A, one_time_prekey_B)          if there is one
(ct, SS) = ML-KEM-768.Encapsulate(kem_B)

ikm = 0xFF × 32 ‖ DH1 ‖ DH2 ‖ DH3 [‖ DH4] ‖ SS
okm = HKDF(ikm, salt = 0x00 × 32, info = "pqxdh-root-key-he", 160)
```

The 160 bytes are split into five keys: the root key, one header key per direction and one envelope key per direction.

The initiator sends a handshake block with its three public identity keys, its ephemeral key, the one-time prekey used, the ML-KEM ciphertext, the `invite_id` and its own address. The block travels in the sealed header of every envelope until the other side replies.

The responder checks that:

- the `peer_id` in the header is the one derived from the keys in the block;
- one of its stored prekey generations matches;
- the invitation exists, is not revoked and has not been used by someone else, or the sender is already a contact with that same identity;
- the handshake has not been processed before.

The initiator is authenticated by its X25519 identity key, through `DH1`. Section 22 states what that means against a quantum attacker.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/crypto/X3DH.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Session.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/chat/ChatEngine.kt`

## 6. Ratchet

Sessions use the Double Ratchet with encrypted headers.

```
header     = dh_public(32) ‖ n(4) ‖ previous_chain_length(4) ‖ bucket(1)      41 bytes
wire       = encrypted_header(69) ‖ nonce(12) ‖ ciphertext ‖ tag(16)
aad        = SHA-256("privchat/v1|" + sender + "|" + recipient)
body AAD   = aad ‖ encrypted_header
```

| Step | Derivation |
|---|---|
| Message key | HKDF, `info = "dr-chain-step"`, 64 bytes: next chain key and message key |
| Root step | HKDF with the root key as salt, `info = "dr-root-step-he"`, 128 bytes: root key, chain key, next header key, next envelope key |
| Root step with post-quantum secret | the same with `info = "dr-root-step-pq"` and `ikm = DH ‖ SS` |

Limits on skipped messages:

- of one gap, only the most recent 1000 message keys are kept;
- a gap larger than 2^20 is rejected;
- at most 2000 skipped keys are stored per session;
- skipped keys are deleted after five epochs.

Decryption works on a snapshot of the state. If authentication fails, the previous state is restored, so a forged packet does not advance the ratchet.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/crypto/DoubleRatchet.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/RatchetStateCodec.kt`

## 7. Post-quantum ratchet

After the handshake, fresh ML-KEM-768 secrets are mixed into the root key during the conversation. There are two lanes, one per direction. In its own lane each side generates the key pair and the other side encapsulates.

Public keys and ciphertexts are split into chunks and carried in a trailer (`PQR`) inside the random padding of ordinary packets, so the packet sizes of section 9 do not change. A trailer carries at most two chunks, acknowledges what has arrived and ends with an 8-byte hash.

An 8-byte confirmation value derived from the shared secret (`info = "privchat-pq-conf-v1"`) travels with the ciphertext. The owner of the lane checks it and then folds the secret into its next root step. If the confirmation does not match, that lane stops and the conversation continues without it. A new epoch begins when the previous one closes.

If the other side does not support the trailer, the session continues with the X25519 ratchet that started from the hybrid handshake.

File: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/crypto/RatchetPq.kt`

## 8. Envelope and sealed sender

Everything exchanged between contacts travels in an envelope:

```
v3: 3 ‖ field(32) ‖ header_length(2) ‖ sealed_header ‖ session_bytes
v4: 4 ‖ field(32) ‖ kem_ciphertext(1088) ‖ header_length(2) ‖ sealed_header ‖ session_bytes

sealed_header = AEAD(flags(1) ‖ sender_peer_id(16) [‖ handshake_block])
                with AAD = SHA-256(session_bytes)
```

The sender's identifier appears only inside the sealed header. The header key depends on the case:

| Case | `field` | Key |
|---|---|---|
| First contact, the other side announces support for v4 | ephemeral X25519 key | HKDF(DH with the recipient's identity key ‖ ML-KEM secret), `info = "privchat-sealed-sender-v2"` |
| First contact without that support, or a session whose other side has not announced the third case | ephemeral X25519 key | HKDF(DH with the recipient's identity key), `info = "privchat-sealed-sender-v1"` |
| Established session, the other side announces support | 32 random bytes | HKDF(envelope key of the ratchet), `info = "privchat-sobre-sesion-v1"` |

The last two cases have the same format on the wire.

File: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Envelope.kt`

## 9. Framing, padding and cover traffic

The plaintext encrypted by the ratchet is a packet:

```
version(1) ‖ type(1) ‖ message_id(16) ‖ fragment(2) ‖ total(2) ‖ payload_length(4) ‖ payload ‖ padding
```

Packets are padded with random bytes to one of four sizes: 1 KiB, 16 KiB, 256 KiB or 1 MiB. The padding is inside the encryption. An envelope of an established session with a 1 KiB packet takes 1201 bytes. One case has no padding: voice notes sent by radio (section 19).

Packet types: message, acknowledgement, dummy, attachment fragment, group, profile, mailbox, voice, keys, payment and call.

Cover traffic sends dummy packets through the same ratchet, padding and envelope as messages. The interval is uniformly random between 20 and 90 seconds. Each dummy goes to one contact chosen at random, preferring those recently reachable. Sizes are drawn with these weights: 80 % 1 KiB, 15 % 16 KiB, 4 % 256 KiB, 1 % 1 MiB. The user can turn cover traffic off. Scheduled dummies go over Tor, not
over a nearby link or the radio.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Framing.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/TextPayload.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/chat/DummyTrafficScheduler.kt`

## 10. Delivery, acknowledgements and retries

An outgoing message is encrypted, stored in the local queue and sent. It counts as delivered when the recipient's acknowledgement arrives. The acknowledgement is a packet of the same session, padded to 1 KiB.

- Waits between attempts: 30 s, 60 s, 5 min, 15 min, then every 30 min.
- After 24 hours without acknowledgement the message is marked as failed. It is tried again if the contact shows signs of life within 7 days.
- When something arrives from a contact, what is pending for that contact is tried at once.
- The recipient stores the SHA-256 of received envelopes for 7 days. A repeated envelope is not processed again; its acknowledgement is sent again.
- Envelopes from a blocked contact are discarded without acknowledgement.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/RetryPolicy.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/chat/ChatEngine.kt`

## 11. Session recovery

If two devices lose synchronisation, for example after restoring a backup, the app can rebuild the session between the same two identities.

The request is a 32-byte nonce and an HMAC-SHA256 whose key comes from the X25519 agreement between the identity keys (`info = "privchat-toque-v1"`). It is accepted with up to 24 hours of clock difference and at most three times in 24 hours.

To avoid both sides starting at once, the one with the lower `peer_id` starts and the other waits. A new handshake from a known contact is held as a candidate. At most two are kept, for up to 7 days, and one replaces the current session only when the other side has proved that it holds it.

File: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/ToqueSesion.kt`

## 12. Tor transport

Tor runs inside the app through arti, the Tor Project's Rust implementation. No external Tor daemon is used.

- Each device publishes a v3 onion service derived from a random 32-byte seed. The app stores the seed encrypted; arti holds the key only in memory.
- Vanguards are enabled in full mode.
- Messages are framed with a 4-byte length and limited to 2 MiB. At most 256 incoming streams are open at once, with deadlines for connecting, reading, writing and idleness.
- Bridges are supported, with obfs4, snowflake, meek and webtunnel through lyrebird. It runs as a separate process on Android and the desktop, and as a library inside the app on the iPhone.
- The app fetches new bridges only when the user asks. On Android and the desktop it asks the Tor Project's service over Tor and, as a last resort, by a direct HTTPS connection.
- Before starting arti, the app clears the "disabled" mark of entries in arti's guard file. It does not change the set of guards. The reason is in `Guardianes.kt`.

Routing tries a live nearby link first, then Tor, then the radio mesh if it is enabled for that contact.

Files: `arti-jni/src/lib.rs`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/transport/TorTransport.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/transport/RoutingTransport.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/transport/Guardianes.kt`, `nucleo/src/jvmMain/kotlin/es/secureaudit/p2pmsg/transport/Moat.kt`

## 13. Attachments

An attachment is split into fragments of up to 1 MiB minus the 26-byte packet header. Each fragment is an ordinary packet, encrypted by the ratchet and acknowledged on its own. File name and caption are inside the encrypted content.

- At most 65 535 fragments per file.
- A sliding window of 16 fragments.
- A transfer with no confirmed fragment for 24 hours is abandoned.
- Attachments that fit in one packet use the smallest size that holds them.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Attachment.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Framing.kt`

## 14. Groups

There is no group key. A group message is encrypted separately for each member with the one-to-one session between the two, so it has the properties of sections 6 to 8. Each copy is queued, retried and acknowledged by itself.

- The administrator signs the member list, the roles and the permissions with the hybrid signature. Each has a version number, and an older version is not accepted.
- The app allows up to 200 members. The wire format for large groups allows 1024.
- Up to 16 members, the list includes their onion addresses. Above that it contains only identifiers.
- Two members without a session are introduced through the administrator or a moderator, who carries the invitation of one to the other. The recipient checks that its identity is that of a member and, if the signed list has an address, that it is the same.
- In large groups each message names the previous message of the same author, which lets recipients detect a gap.

File: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Grupo.kt`

## 15. Channels

A channel has one publisher and any number of readers. It has its own onion service and its own Ed25519 and ML-DSA-65 keys, separate from the publisher's identity.

The invitation (`PCC`) carries the onion address, a 32-byte read key, the hash of the channel's keys, the first post available and the name. Readers poll: they send a 64-byte request and receive a response padded to 2 KiB, 16 KiB, 256 KiB or 1 MiB. The request does not identify the reader.

Each post contains its sequence number, the date rounded to the minute, the hash of the previous post and the body. Posts are encrypted with the read key and signed with Ed25519. Each response also carries the ML-DSA-65 signature of its last post, which covers the earlier ones through the hash chain.

| Operation | Effect |
|---|---|
| New stage | the read key advances with HKDF (`info = "privchat-canal-etapa-v1"`); holders of the old key can follow, new readers cannot go back |
| Cut-off | a new random read key; every reader needs a new invitation |

The publisher can broadcast live audio or video from a separate onion service. Segments last 6 s (audio) or 10 s (video), are encrypted with the stage key and carry both signatures. Responses are padded to multiples of 16 KiB or 256 KiB. At most 64 viewers are served at once.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Canal.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/DirectoCanal.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/chat/Canales.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/chat/DirectosCanal.kt`

## 16. Mailbox

The mailbox is optional. It is a second device of the user that accepts envelopes while the main device is off. It is paired with an invitation and is reached nearby, over Tor or by radio.

- It stores sealed envelopes. It does not receive the owner's identity or session keys, so it cannot open them.
- Contacts appear to it as random 16-byte aliases, with the keys needed for the nearby link.
- The owner confirms each envelope by its SHA-256.
- It keeps at most 5000 incoming envelopes, with a configurable size limit. At the limit it discards the heaviest envelopes of the alias that takes the most space.

If the owner allows it, the mailbox address is given to chosen contacts inside the encrypted padding.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/buzon/Buzon.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/ColaBuzon.kt`

## 17. Calls

Signalling uses the one-to-one session. For each call the caller publishes a new onion service and sends an offer with a 16-byte identifier, a 32-byte secret, an ephemeral X25519 key and that address. Both sides derive:

```
HKDF(secret ‖ X25519(ephemeral_A, ephemeral_B), salt = call_id,
     info = "privchat-llamada-v1" ‖ onion ‖ ephemeral_A ‖ ephemeral_B, 64)
```

This gives one key per direction. Media frames use ChaCha20-Poly1305 with a 64-bit counter as nonce and a replay window of 1024 frames. An all-zero X25519 result is rejected.

- Media goes through the onion service over two isolated circuits. There is no direct connection between the devices, and no STUN or TURN.
- Voice is Opus at 12 kbit/s in 20 ms frames. A message of fixed size goes out every 240 ms for the whole call, with or without speech.
- Video is H.264. While the camera is on, a message of fixed size goes out every 100 ms.

Group calls are a mesh of links between pairs, with their own derivation label (`privchat-sala-v1`). Limits: 32 people, 8 speaking, 4 video sources.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/llamada/CifradoLlamada.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Llamada.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Sala.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/llamada/GestorLlamadas.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/llamada/GestorSala.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/llamada/EncuadreVideo.kt`, `arti-jni/src/llamada.rs`

## 18. In person: without internet

Two contacts who are near each other can exchange the same envelopes over Bluetooth LE or the local network.

Each pair shares a link key. It starts from the X25519 agreement between identities and is then replaced by random seeds exchanged inside the encrypted session and rotated every 24 hours. Devices announce a 16-byte seal derived from that key for the current 10-minute period. Recognising it requires the key of the pair.

The link opens with two 16-byte nonces and a mutual HMAC-SHA256. It then derives one key per direction (`info = "privchat-cerca-enlace-v1"`) for ChaCha20-Poly1305 frames. This handshake has no ephemeral key agreement of its own: forward secrecy of the content comes from the session inside.

On the local network, discovery uses multicast to `239.77.42.1`, port 47142, with a time to live of 1, followed by a TCP connection.

Envelopes can also be carried by hand as a package file. Its header is encrypted and takes 67 bytes.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/transport/Cerca.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/transport/EnlaceCerca.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/transport/TransporteCerca.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/chat/ClavesPar.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Paquete.kt`, `nucleo/src/jvmMain/kotlin/es/secureaudit/p2pmsg/transport/MedioRedLocal.kt`

## 19. Radio mesh

With a Meshtastic or MeshCore radio, envelopes are sent over LoRa to the contacts the user has enabled. The radio network sees the sealed envelope in pieces, each with a 19-byte header: version, type, an 8-byte seal derived from the pair's key, an identifier, the length and the position.

An envelope is split into at least six data pieces, plus Reed-Solomon parity: a third of the data pieces, rounded up, and at least two. A 1201-byte envelope takes 6 + 2 pieces on Meshtastic and 9 + 3 on MeshCore. The recipient can ask for missing pieces. Airtime is limited to 10 % per hour, or to the regional limit if lower.

Voice notes by radio use Codec2 at 1300 or 1200 bit/s, last at most 30 s and are not padded, so their approximate length is visible.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/malla/TramaMalla.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/malla/ReedSolomon.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/malla/TransporteMalla.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/malla/TiempoDeAire.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/VozMalla.kt`

## 20. Storage and key derivation

Messages, contacts and sessions are in a SQLCipher 4 database with `secure_delete` on. Attachments are separate files encrypted with ChaCha20-Poly1305. Large files are encrypted in chunks, with their position and the total in the associated data.

The keys start from a random 32-byte device secret, sealed by the platform:

| Platform | What seals the device secret |
|---|---|
| Android | AES-256-GCM key in the Android Keystore, in StrongBox when available |
| iPhone | Secure Enclave key, or a Keychain item if there is no Enclave |
| Windows, Linux, macOS | passphrase of at least 20 characters; Argon2id, 128 MiB, t = 4, p = 2 |
| Bot | passphrase; Argon2id, 256 MiB, t = 3, p = 2 |

On phones a PIN is optional. With a PIN, both halves are needed:

```
pin_key      = Argon2id(PIN, salt, 64 MiB, t = 3, p = 2, 32)
database_key = HKDF(pin_key ‖ device_secret, salt, "privchat-db-key-v1")
content_key  = HKDF(pin_key ‖ device_secret, salt, "privchat-content-key-v1")
```

Without a PIN both keys are derived from the device secret alone. Attachments are encrypted in either case.

The seed of the onion service is encrypted with a key derived only from the device secret (`info = "privchat-onion-key-v1"`). On Android this lets the service publish its address and store up to 512 unopened envelopes while the app is locked. They are opened after the PIN is entered.

A panic PIN can be set. Only an Argon2id verifier of it is stored. Entering it destroys the sealing keys, then overwrites and deletes the data. An option does the same after 10 failed attempts.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/DatabaseKey.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/CambioDePin.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/ContentVault.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/SelladoPassphrase.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/SecureStorage.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/SecureDelete.kt`, `app/src/main/java/es/secureaudit/p2pmsg/storage/KeystoreVault.kt`, `app/src/main/java/es/secureaudit/privchat/service/RecepcionBloqueada.kt`, `escritorio/src/iosMain/kotlin/es/secureaudit/privchat/escritorio/SelladoLlavero.kt`

## 21. Moving and backups

Moving an identity to another device uses an export file encrypted with a phrase of at least 10 characters (Argon2id, 128 MiB, t = 4, p = 2).

Periodic backups propose a phrase of 13 words from a list of 128, which is 91 bits. Argon2id (128 MiB, or 64 MiB on slow devices, t = 4, p = 2) turns it into an X25519 and ML-KEM-768 key pair. The device keeps only the public half, so it cannot open its own backups. Disappearing messages and stories are left out. After a restore the prekeys are rotated and the sessions are rebuilt.

Files: `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/Mudanza.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/Copia.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/Frase.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/PurgaCopia.kt`

## 22. Limits and non-goals

**Devices**

- A compromised device is not protected. Whoever controls the operating system, or holds the device with the app open, can read what the user can read.
- Overwriting a file does not guarantee that flash memory keeps no old copy.
- Without a PIN, a phone's data is protected only by the platform's key store and the device lock.
- With a PIN, the onion address does not depend on it: someone who can use the device's key store can recover the address, but not the messages.
- Files handed to another application leave the protection of PrivChat Messenger.

**Network**

- Tor does not protect against an observer who sees both ends of a connection and correlates times and volumes.
- Tor's circuits are not assumed to resist a quantum attacker. The content inside them has its own encryption.
- An observer of the user's connection can see that Tor is in use, unless a bridge hides it.
- Padding reduces sizes to four classes, but the class of each packet is visible. With cover traffic off, the times of real traffic are visible too.
- Anyone who knows an onion address can try to connect to it. Incoming connections carry no origin that could be used to limit them, so a flood can degrade delivery.
- As a last resort, a request for new bridges can go directly to the Tor Project's server, which then sees the IP address.

**Cryptography**

- The prekeys carry the hybrid signature, but the initiator of a session is authenticated only through X25519. An attacker able to break X25519 at the time of the handshake could impersonate an initiator. The secrecy of recorded sessions also rests on ML-KEM-768.
- The requests of sections 4 and 11 and the first link key of section 18 rest on X25519 alone.
- Prekey bundles in the older form have no signed expiry. The first envelope to a bundle that does not announce v4 hides the sender with X25519 only. Its content is still under the hybrid handshake.
- Without a one-time prekey, the first messages depend on a signed prekey that is kept for up to four generations.
- The authenticity of a contact depends on how the invitation was received. Comparing the fingerprint or scanning the verification code is what detects a substitution.

**Groups and channels**

- Group members learn each other's identity and address.
- The administrator controls the member list. A group message costs one encrypted copy per member.
- A removed group member keeps what was already received.
- A channel cannot remove one reader: a cut-off affects all of them. Anyone with the address and the read key can read, and can pass them on.

**Calls, radio and nearby links**

- The constant rate of a call hides speech, not the call. An observer of the network can estimate that it takes place, how long it lasts and whether there is video.
- A radio transmission reveals that a station is transmitting, when, and roughly where it is. The radio's node number is visible to the mesh.
- Devices in range can see that a device is announcing itself, though not to whom.

**Not offered**

- Delivery between two devices that are never online at the same time, unless the recipient has a mailbox or a package is carried by hand.
- Recovery of an identity whose device and backups have been lost.
- One identity active on several devices at the same time.
