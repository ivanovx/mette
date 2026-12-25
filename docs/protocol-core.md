# Mette Protocol Core

The Mette pairwise E2EE protocol is split into four modules by layer: `:mette-domain` holds the root kernel, `codec` and `domain.*`; `:mette-wire` holds `wire`; `:mette-application` holds `application` and the `ProtocolEngine` facade; `:mette-storage` holds `storage`. Declarations shared between these modules but not meant for outside code are public with `@InternalMetteApi`, an opt-in annotation at error level; only mette modules opt in. Packages:

| Package | Contents |
|---|---|
| `org.mette.protocol` | `ProtocolEngine` facade and the shared kernel: `PeerAddress`, `ProtocolError`, `ProtocolLimits`, `GroupId`, `ReceivedMessage`, `EstablishedSession` |
| `org.mette.protocol.domain.session` | ratchet state (`SessionRecord`, `SessionState`, `RatchetChain`), `RatchetKdf`, `MessageCipher`, AAD, the encrypted message (`WirePacket` with its canonical header), the ML-KEM ratchet, skipped-key models and the read-only `SkippedKeyLookup` port |
| `org.mette.protocol.domain.handshake` | `X3dh`, `PqXdh`, `HandshakeKeys` |
| `org.mette.protocol.domain.keys` | `PreKeyBundle` and its signed payloads, prekey records, uploads, `PreKeyFactory`, `PreKeyPolicy` |
| `org.mette.protocol.domain.account` | account key (`AccountKeyPair`), per-device identity keys and `DeviceCertificate` (`DeviceIdentity`), devices, device linking and provisioning, including `LinkingRequest` and `ProvisioningEnvelope` |
| `org.mette.protocol.domain.trust` | `TrustDecision`, `IdentityChangePolicy`, `BundlePolicy`, bundle validation, safety numbers |
| `org.mette.protocol.codec` | shared byte primitives: `BinaryReader`, `BinaryWriter`, peer address encoding |
| `org.mette.protocol.wire` | `PreKeyMessage`, `InboundPacket`, and `encode`/`decode` extensions that translate domain models to and from bytes |
| `org.mette.protocol.application` | internal use cases behind the engine, `PreKeyBundleValidator`; `prekeys` (`PreKeyManager`), `devices` (`DeviceListReconciler`), `fanout` |
| `org.mette.protocol.application.port` | store and lock interfaces the application needs (`SessionRepository`, `PreKeyRepository`, `IdentityRepository`, transactional variants, and `VolatileProtocolState` for in-memory stores) |
| `org.mette.protocol.storage` | persistent adapters over `BlobStore`; `storage.memory` holds the in-memory adapters |

Dependencies point inward: `domain.*` uses only `codec`, the root kernel and `org.mette.crypto`; `wire` depends on the domain, never the reverse; `application` uses both. The boundary between `domain` and `wire` follows one rule: **an encoding that is signed, hashed or bound into the AAD belongs to the domain**, because changing it changes the cryptographic contract. That covers the packet header, signed prekey payloads, and the linking request and envelope (they feed the linking verification code). Parsing untrusted bytes and every other serialization belongs to `wire`. Call sites keep the same syntax (`packet.encode()`, `PreKeyBundle.decode(bytes)`) with an import from `org.mette.protocol.wire`.

## Public surface and class model

`ProtocolEngine` is the main application-facing facade. Its core operations are `establishSession`, `encrypt`, `decrypt`, `receive`, `encryptForOutbox`, `decryptToInbox`, `resetSession`, `acceptIdentityChange`, and `hasSession`. The engine holds no protocol logic of its own: each operation delegates to an internal use case (`EstablishSession`, `SendMessage`, `ReceiveMessage`, `AcceptPreKeyMessage`, `ResetSessions`, `DeliveryLedger`). The use cases share one `EngineContext` with the injected `CryptoSuite`, the store ports, the lock manager, limits and bundle policy. Every write that must survive a crash together goes through the `UnitOfWork` port in one transaction: `SessionCommitter` writes a decrypt result (session record and skipped-key changes), `AcceptPreKeyMessage` adds prekey consumption and trust, and `SendMessage`/`DeliveryLedger` add outbox and inbox records. Without a unit of work that covers all repositories, these operations fail with `ProtocolError.AtomicStorageRequired`, except when every store is the volatile in-memory adapter.

<!-- mermaid-checked: all class identifiers are unique and relationships use valid Mermaid classDiagram syntax -->
```mermaid
classDiagram
    class ProtocolEngine
    class X3dh
    class SessionRatchetService
    class PreKeyBundleValidator
    class PreKeyBundleVerifier
    class MessageCipher
    class CryptoSuite
    class IdentityRepository
    class PreKeyRepository
    class SessionRepository
    class UnitOfWork
    class ProtocolTransaction
    class SkippedKeyCache
    class SessionRecord
    class SessionState
    class RatchetChain
    class PendingPreKey
    class PreKeyBundle
    class PreKeyMessage
    class WirePacket
    class PairwiseContext

    ProtocolEngine --> EstablishSession : establishSession
    ProtocolEngine --> SendMessage : encrypt
    ProtocolEngine --> ReceiveMessage : decrypt and receive
    EstablishSession --> PreKeyBundleValidator : validates remote bundle
    EstablishSession --> X3dh : creates initial secret
    EstablishSession --> SessionRepository : saves session records
    SendMessage --> SessionRatchetService : encrypts
    ReceiveMessage --> SessionRatchetService : decrypts
    ReceiveMessage --> AcceptPreKeyMessage : first message of a new session
    ReceiveMessage --> SessionCommitter : commits decrypt result
    AcceptPreKeyMessage --> X3dh : responds to handshake
    AcceptPreKeyMessage --> PreKeyRepository : reads prekeys
    AcceptPreKeyMessage --> UnitOfWork : commits session, prekeys and trust
    SessionCommitter --> UnitOfWork : commits session and skipped keys
    SessionRatchetService --> SkippedKeyCache : reads skipped keys
    SessionRatchetService --> MessageCipher : encrypts and authenticates
    SessionRatchetService --> CryptoSuite : performs DH
    PreKeyBundleValidator --> PreKeyBundleVerifier : checks bundle
    PreKeyBundleVerifier --> CryptoSuite : verifies keys and signature
    SessionRecord *-- SessionState : current and archived
    SessionState *-- RatchetChain : send and receive chains
    SessionState --> PendingPreKey : first-message metadata
    PreKeyBundle --> PreKeyMessage : contributes handshake inputs
    PreKeyMessage *-- WirePacket : contains first encrypted packet
    MessageCipher --> PairwiseContext : constructs authenticated context
    UnitOfWork ..> ProtocolTransaction : runs block
```

The use cases, `SessionRatchetService`, `X3dh`, `IdentityChangeRules`, and the `SkippedEntry`/`ConsumedKey`/`SessionOutcome` transfer models are internal.

## Session establishment and first message

1. The initiating application obtains a signed `PreKeyBundle` from its own service. A V1 bundle uses classical X3DH. A V2 bundle adds a signed one-time ML-KEM-768 prekey. A V3 bundle always carries an ML-KEM-768 key: a one-time key when one is available, otherwise the last-resort key that belongs to the signed prekey. See [Protocol version 3](#protocol-version-3).
2. `PreKeyBundleValidator` checks version, suite, expected device address, signed-prekey age and clock skew, DH public keys, the device certificate, signatures, and trust in the account key.
3. `ProtocolEngine.establishSession` derives the X3DH secret for V1 or mixes X3DH and ML-KEM secrets through the V2/V3 transcript KDF, initializes the initiator's ratchet state, and persists the new session. Any existing session is archived up to `ProtocolLimits.maxArchivedSessions`.
4. While `PendingPreKey` remains set, outbound encrypted payloads are wrapped in a signed `PreKeyMessage`. The ratchet state is saved before packet bytes are returned.
5. The responder validates the prekey message signature and trust, loads its signed and optional one-time prekeys, derives the secret for that version, and attempts to authenticate/decrypt the inner `WirePacket`.
6. Only after successful AEAD authentication does the responder commit session state and skipped keys, atomically consume the classical and/or ML-KEM one-time prekeys, and record a new trusted identity. If the handshake used no one-time key, the same transaction records the initiator's ephemeral key, so the message cannot be accepted a second time.
7. Receiving a reply clears the initiator's pending-prekey metadata; later packets use the ordinary `WirePacket` form.

<!-- mermaid-checked: every participant uses `participant Id as "Label"`, no \n in aliases/messages/notes, every alt/opt/loop closed by end, no `:` inside any alias -->
```mermaid
sequenceDiagram
    participant AppA as "Initiator application"
    participant EngineA as "ProtocolEngine A"
    participant Relay as "Application relay"
    participant EngineB as "ProtocolEngine B"
    participant StoreB as "Responder stores"
    participant CryptoB as "Responder CryptoSuite"

    AppA->>Relay: Request recipient prekey bundle
    Relay-->>AppA: Signed bundle and optional one-time prekey
    AppA->>EngineA: establishSession with bundle
    EngineA->>EngineA: Validate address signature age keys and trust
    alt Bundle rejected or identity untrusted
        EngineA-->>AppA: Return typed ProtocolError
    else Bundle accepted
        EngineA->>EngineA: Derive X3DH secret and initialize session
        EngineA->>EngineA: Persist session with pending prekey metadata
        AppA->>EngineA: Encrypt first payload
        EngineA->>EngineA: Ratchet encrypt and sign PreKeyMessage
        EngineA->>EngineA: Persist advanced state before returning bytes
        EngineA-->>AppA: Return encoded PreKeyMessage
        AppA->>Relay: Send opaque packet
        Relay->>EngineB: Deliver packet with transport sender address
        EngineB->>EngineB: Decode packet and verify sender signature
        EngineB->>StoreB: Evaluate identity trust and load prekeys
        EngineB->>CryptoB: Derive responder X3DH secret
        EngineB->>EngineB: Ratchet decrypt inner WirePacket
        alt AEAD authentication fails
            EngineB-->>Relay: Return error without state commit
        else AEAD authentication succeeds
            EngineB->>StoreB: Atomically commit session skipped keys prekey consumption and identity
            EngineB-->>Relay: Return plaintext to application
        end
    end
```

The relay is an application-owned boundary in this diagram; it is not implemented by this repository. Initial prekey-message acceptance requires a `UnitOfWork` that covers the identity, session, skipped-key, and prekey repositories; the persistent implementation requires them to share one `BlobStore` and `AtRestProtector`. Unsupported persistent adapters fail with `ProtocolError.AtomicStorageRequired`. The in-memory adapter combination is volatile and intended for tests/development.

## Durable message delivery

`encryptForOutbox(peer, messageId, plaintext, appContext)` and `decryptToInbox(from, messageId, packet, appContext)` commit protocol state and the corresponding ciphertext/plaintext together through one `UnitOfWork` transaction. The ID is scoped to the peer and must be 1-256 UTF-8 bytes. The request digest binds both payload and application context. A retry with the same ID and digest returns the pending stored payload without advancing the ratchet; a changed request raises `DeliveryIdConflict`. After acknowledgement, the payload is removed but the tombstone remains until explicitly forgotten, and a retry raises `DeliveryAlreadyAcknowledged`. `loadOutgoing` and `loadIncoming` recover pending deliveries by ID. The application remains responsible for network transport, server acceptance, durable handling of returned plaintext, and per-device fan-out acknowledgements.

The initial prekey delivery path stores the inbox plaintext in the same transaction as the session, skipped keys, one-time prekey consumption, and trusted identity. `PersistentSessionStore` encrypts inbox/outbox payloads and tombstones at rest; delivery payloads are bounded by `ProtocolLimits.maxPacketBytes + 4 KiB` to allow packet framing overhead. The legacy `encrypt` and `decrypt` methods retain their original return behavior and are not coordinated with application-owned delivery state.

## Message ratchet and authentication behavior

`encrypt` serializes operations per peer with `LockManager`, derives a one-time message seed from the sending chain, constructs the packet header and pairwise AAD, encrypts, and persists the advanced state before returning bytes.

`decrypt` first applies bounded packet decoding, then locks the peer session. It tries the current session and archived sessions. The ratchet works on a copy; a skipped-key hit is authenticated before the cache entry is removed. With a normal chain advance, the engine derives the candidate key and skipped keys, authenticates the packet, then commits the candidate state. Authentication or validation failure does not release plaintext or commit the candidate state.

<!-- mermaid-checked: every participant uses `participant Id as "Label"`, no \n in aliases/messages/notes, every alt/opt/loop closed by end, no `:` inside any alias -->
```mermaid
sequenceDiagram
    participant App as "Receiving application"
    participant Engine as "ProtocolEngine"
    participant Lock as "Per peer lock"
    participant Cache as "Skipped key cache"
    participant Ratchet as "Session ratchet"
    participant Store as "Session store"
    participant Cipher as "MessageCipher"

    App->>Engine: decrypt sender packet and app context
    Engine->>Engine: Decode packet and check version and suite
    Engine->>Lock: Acquire sender session lock
    Engine->>Store: Load current and archived sessions
    Engine->>Cache: Look up key for packet ratchet key and counter
    alt Skipped key exists
        Engine->>Cipher: Authenticate packet with cached seed
        alt Authentication fails
            Cipher-->>Engine: Raise authentication error
            Engine-->>App: Return error and keep cache entry
        else Authentication succeeds
            Engine->>Cache: Remove consumed skipped key
            Engine-->>App: Return plaintext
        end
    else No skipped key
        Engine->>Ratchet: Work on candidate session copy
        Ratchet->>Cipher: Derive message key and authenticate
        alt Authentication fails
            Cipher-->>Ratchet: Raise authentication error
            Ratchet-->>Engine: Discard candidate state
            Engine-->>App: Return error without commit
        else Authentication succeeds
            Cipher-->>Ratchet: Return plaintext and candidate changes
            Engine->>Store: Commit state and skipped key changes
            Engine-->>App: Return plaintext
        end
    end
```

## Wire and handshake objects

| Type | Role |
|---|---|
| `PreKeyBundle` | Device identity keys, the account's `DeviceCertificate`, and signed-prekey material; an optional one-time prekey can be attached for a fetch |
| `PreKeyMessage` | Initial-message envelope with the sender's device identity keys and certificate, ephemeral key, prekey identifiers, signature, and inner packet |
| `WirePacket` | Ordinary pairwise ratchet packet |
| `InboundPacket` | Parses the packet type and delegates to `PreKeyMessage` or `WirePacket` decoding |
| `PairwiseContext` / `AadBuilder` | Binds direction, peer addresses, identity DH keys, header, suite, version, and application context into AEAD AAD |
| `BinaryReader` / `BinaryWriter` | Strict big-endian and length-prefixed codecs used by wire and storage formats |

### Wire compatibility contract

`WirePacket` version 1 has a 43-byte authenticated header: version (1 byte), suite ID (1), packet type (1), ratchet public key (32), previous-chain counter (4), and message counter (4). The encoded packet then contains a 4-byte ciphertext length followed by ciphertext and AEAD tag. The nonce is not transmitted; message-key expansion derives it.

`PreKeyMessage` uses packet type 2 and contains a length-prefixed inner `WirePacket` (V1 for V1/V2 messages, V3 for V3 messages). Its V2 outer format carries the selected one-time ML-KEM prekey ID and 1,088-byte encapsulation ciphertext; the initiator's signature covers both. The V2 transcript KDF mixes the 32-byte X3DH result and 32-byte ML-KEM shared secret and binds the sender/recipient addresses and registration IDs, identity and DH keys, signed-prekey data, KEM key ID/public key/ciphertext, and suite under the V2 `pqxdh/shared-secret` domain. V1 bundles and packets retain their original encoding; after a V1 or V2 handshake the ordinary Double Ratchet packet is V1. These custom formats are not Signal wire formats.

Bundles and prekey messages carry a `DeviceCertificate` after the identity keys: the 32-byte account Ed25519 key and a 64-byte signature by that key over `device address | deviceSigningKey | deviceDhKey` (domain `sig/device-certificate`, independent of the suite, because one device publishes bundles in several suites). Every device signature (signed prekey, one-time and last-resort ML-KEM prekeys, the prekey message) includes the account key right after the identity DH key, so a server cannot present a device's keys under another account's certificate.

The V2 bundle retains the existing signed-prekey signature and adds a separate identity signature over the one-time ML-KEM key and its ID, bound to the device address, registration ID, and identity keys. A V2 bundle without a valid signed KEM prekey is rejected. ML-KEM decapsulation has implicit rejection, so ciphertext alteration is detected when the inner packet fails AEAD authentication; the one-time private key is not consumed before that authentication succeeds. The engine serializes use of a KEM key ID, and the built-in persistent store consumes the classical and ML-KEM keys in one transaction.

### Protocol version 3

Version 3 covers the bundle, the prekey message, and the ratchet packet. A session keeps the version of its handshake for life: V1 and V2 handshakes give sessions with V1 packets, V3 handshakes give sessions with V3 packets.

| Element | Version 3 format |
|---|---|
| `PreKeyBundle` | V1 fields, then `1 \| one-time ML-KEM id, key, signature` or `0 \| last-resort ML-KEM key, signature` |
| `PreKeyMessage` | V1 fields, then `hasOneTimeMlKemPreKey u8 [\| id u32] \| ciphertext[1088]`, signature, inner V3 packet |
| `WirePacket` | V1 header, then `salt[16] \| flags u8 [\| ML-KEM public key[1184]] [\| ML-KEM ciphertext[1088]]`, ciphertext length, ciphertext |

Everything before the ciphertext length is authenticated as AAD.

- **No downgrade of a V3 prekey.** The signed prekey is signed in a version-3 domain, so a server cannot present it in a V1 or V2 bundle. A responder also rejects a handshake whose version does not match the signed prekey.
- **Last-resort ML-KEM key.** It is generated, rotated, and deleted together with the signed prekey and has its own signature domain. Draining the one-time keys no longer makes new sessions classical. Like a signed prekey, it is shared by the sessions started during its lifetime.
- **Per-message salt.** A random 16-byte salt goes into the derivation of the AEAD key and nonce. If an old session row or backup is restored and a counter is used again, the key and nonce still differ. Restoring old state still weakens forward secrecy and can desynchronize a session; do not restore protocol state from backups.
- **ML-KEM ratchet.** Every `ProtocolLimits.postQuantumRatchetInterval` sending chains (default 10), a party advertises a fresh ML-KEM key. The peer encapsulates to it in its next chain, and the shared secret is mixed into the root key together with the X25519 output. The responder advertises in its first reply. The private key is wiped after one use. An expected ciphertext that is missing, or an unexpected one, is rejected.

Cost per message: 17 bytes always, plus 1,184 bytes in a chain that advertises a key and 1,088 bytes in the chain that answers it. All messages of a chain repeat the fields, because any of them may arrive first.

#### Rollout

1. Deploy the new version to the server. An older `:backend-java` rejects V3 bundles and packets.
2. Ship clients with `PreKeyPolicy(postQuantumSignedPreKeys = false)`. They understand V3 but still publish V1 bundles.
3. When all supported clients understand V3, remove the flag. The default is `true`, and the next `maintain` call replaces a classical signed prekey immediately. Older clients cannot start a session with a device that publishes a V3 bundle.
4. Existing sessions stay on V1 packets and do not gain the salt or the ML-KEM ratchet. Use `ProtocolEngine.sessionVersion(peer)` to find them and call `establishSession` with a V3 bundle.

A server can still hand out a V1 bundle that it stored before the upgrade, until that signed prekey exceeds `BundlePolicy.maxSignedPreKeyAgeMillis` (30 days). Use `requirePostQuantum` to refuse it.

Session records are written in storage format 3. Formats 1 and 2 are read, but an older library version cannot read a record once it has been rewritten.

## Prekey maintenance

`PreKeyManager.maintain(serverOneTimePreKeyCount, serverOneTimeMlKemPreKeyCount)` rotates the signed prekey when due, removes retained signed prekeys past the retention period, and replenishes classical one-time prekeys. If the optional ML-KEM server count is supplied, it also replenishes signed one-time ML-KEM-768 prekeys. Generated private material is stored locally before upload material is returned to the caller; omitting the ML-KEM count leaves existing V1-only maintenance unchanged.

| Default policy | Value |
|---|---:|
| Signed-prekey rotation interval | 7 days |
| Signed-prekey retention | 30 days |
| One-time-prekey low watermark | 20 |
| One-time-prekey target server count | 100 |
| One-time ML-KEM prekeys | Same watermarks when ML-KEM count is supplied |
| Signed prekeys carry a last-resort ML-KEM key (V3) | Yes |
| Maximum generated batch | 1,000 |

The application is responsible for uploading the returned bundle and one-time public keys and for supplying the current server-side counts on subsequent calls. The service can use `BundleAssembler.withOneTimeMlKemPreKey` to attach an available signed KEM prekey to a stored bundle (V1 becomes V2; in V3 it replaces the last-resort key), then optionally attach a classical one-time prekey. `currentSignedPreKeyBundle()` supports initial publication or re-publication.

## Device, trust, and fan-out features

### Device linking

`DeviceLinkInitiator.start()` creates a one-time ephemeral X25519 key pair and the new device's own identity keys, and puts both public parts in a `LinkingRequest` suitable for transfer by QR. `DeviceLinkAuthorizer.authorize()` on the primary device checks version, suite, request age, and clock skew, rejects a low-order device DH key, issues a `DeviceCertificate` for the assigned address and the requested device keys, derives a shared secret, and encrypts the address and certificate into a `ProvisioningEnvelope`. The new device calls `LinkingSession.accept()` to authenticate/decrypt the envelope and check that the certificate covers its own keys and the assigned address. This returns a `PendingLink`, not the identity: anyone who saw the request can produce a valid envelope, so the user must compare `PendingLink.verificationCode` with `DeviceLinkAuthorizer.verificationCode` on the primary device before `confirm()` releases the `ProvisionedIdentity` (address and `DeviceIdentity`). No private key is transferred: the device keys never leave the new device, and the account key stays on the device that created the account, so a linked device cannot certify further devices and a removed device holds nothing that speaks for the account. The verification code covers the request, including the device keys, so substituted keys are detected.

The default request age is five minutes with one minute of clock skew. The request's encoded size is 122 bytes. The application assigns the new device ID. The 30-digit code detects a substituted envelope or identity. It does not help if the user is tricked into scanning an attacker's request on the primary device, which would certify the attacker's device keys under the account; ask for explicit confirmation before calling `authorize`.

<!-- mermaid-checked: every participant uses `participant Id as "Label"`, no \n in aliases/messages/notes, every alt/opt/loop closed by end, no `:` inside any alias -->
```mermaid
sequenceDiagram
    participant NewDevice as "New device"
    participant Primary as "Primary device"
    participant Relay as "Application relay"

    NewDevice->>NewDevice: Create ephemeral key device keys and link request
    NewDevice->>Primary: Transfer request through verified QR pairing
    Primary->>Primary: Check request version suite and age
    Primary->>Primary: Certify device keys and encrypt address and certificate
    Primary->>Relay: Submit opaque provisioning envelope
    Relay->>NewDevice: Relay envelope bytes
    NewDevice->>NewDevice: Authenticate envelope and verify certificate covers own keys
    NewDevice->>Primary: User compares verification code on both screens
    NewDevice->>NewDevice: Confirm link and persist certified device identity
```

### Device directory and fan-out

`DeviceListReconciler` takes the `ProtocolEngine` as its `SessionIndex`, so deletions hold the session lock; passing a raw `SessionRepository` is rejected. It validates a fresh device list (32 devices by default), deletes sessions for removed or re-registered devices, and persists the sorted list. `FanOutPlanner` constructs recipient and optional self-sync targets, marks each `READY`, `NEEDS_SESSION`, or `STALE_SESSION`, and treats an unavailable device list as an error. `FanOutExecutor` encrypts with bounded concurrency (8 by default), collects per-target `ProtocolError` failures, and propagates unrelated exceptions.

Identity trust is stored per user on the account key, while device identity keys, sessions and prekeys are device-scoped via `PeerAddress(userId, deviceId)`. A new device certified by the trusted account is not a key change. A change of account key can be rejected by policy and later accepted explicitly with `acceptIdentityChange`, which resets sessions for the supplied devices before recording the new account key.

Under `IdentityChangePolicy.ALLOW_WITH_FLAG`, an inbound identity change is accepted only through `receive`, which reports it in `ReceivedMessage.newSessionTrust`. `decrypt` and `decryptToInbox` cannot report it, so they fail with `UntrustedIdentity` without changing state. A different account key for the local user is never accepted under any policy.

## Optional hardening

- `BundlePolicy(requirePostQuantum = true)` accepts only version-2 and version-3 (X3DH + ML-KEM-768) handshakes, outbound and inbound; classical ones fail with `ProtocolError.PostQuantumUnavailable`. The default is `false`, in which case a server can still downgrade peers that publish version-1 signed prekeys. A version-3 signed prekey cannot be downgraded.
- `SafetyNumberGenerator.generateForIdentities` covers both the X25519 and the Ed25519 device identity key (moving it to the account key is planned). `generate` covers only the key it is given and keeps the libsignal-compatible digits. Both parties must display the same variant.

## Limits and errors

`ProtocolLimits.DEFAULT` bounds packet size (1 MiB), skipped messages per chain (1,000), total cached skipped keys (2,000; on overflow the sessions holding the most keys lose their oldest first), lock wait (5 seconds), skipped-key TTL (7 days), and archived sessions per peer (5). `ProtocolError` is a sealed hierarchy for trust, parsing, handshake, replay, authentication, storage, and timeout failures. Its messages are designed not to include keys, plaintext, nonces, or raw packets.

The repository does not implement group sender-key encryption, group session persistence, media encryption, or a full server. A group AAD encoder alone does not provide a group messaging protocol.
