# Client Integration

This guide shows how an application composes the library's protocol engine with its chosen provider and persistence adapter. Account authentication, network APIs, user prompts, master-key management, retries, and message delivery remain application responsibilities.

## Initialize a JVM client

The following is a composition sketch; place it in an application-owned suspend initialization path and supply secure identity/master-key handling.

```kotlin
val suite = JvmCryptoSuite.create(AeadKind.CHACHA20_POLY1305)
val blobs = SqliteBlobStores.file(databasePath)
val protector = AeadAtRestProtector(suite, masterKey)

val identities = PersistentIdentityKeyStore.open(
    blobs = blobs,
    protector = protector,
    localAddress = PeerAddress(userId, deviceId),
    newRegistrationId = registrationId,
    newIdentity = { DeviceIdentity.newAccount(suite, PeerAddress(userId, deviceId)) },
)
val state = PersistentState(blobs, protector, clock = Clock { currentTimeMillis() })

val engine = ProtocolEngine(
    suite,
    identities,
    state.preKeys,
    state.sessions,
    state.skippedKeys,
    Clock { currentTimeMillis() },
    state.unitOfWork,
)
val preKeyManager = PreKeyManager(suite, identities, state.preKeys, clock = Clock { currentTimeMillis() })
val fanOutPlanner = FanOutPlanner(identities, state.devices, state.sessions)
```

Use the same `BlobStore` and `AtRestProtector` instances for `PersistentIdentityKeyStore.open` and `PersistentState`, and pass `state.unitOfWork` to the engine. Every write that must survive a crash together (session, skipped keys, prekey consumption, trust, outbox and inbox) goes through that one transaction. The engine checks that the unit of work covers all of its repositories and fails closed with `AtomicStorageRequired` if it does not.

Choose the same suite explicitly on every communicating device. Use suite 2 (`AeadKind.CHACHA20_POLY1305`) with the default Wasm provider. `JvmCryptoSuite.create` requires an explicit `AeadKind`; there is no cross-platform default. See [Cryptography](cryptography.md#suite-selection-and-interoperability).

For browser applications, initialize `SodiumCryptoSuite.create()` once, then use `openBrowserBlobStore(name)` and the same protocol composition. Keep the returned `BrowserBlobStore` open for the lifetime of the client and call its suspending `close()` during logout or shutdown; this waits for active transactions and releases the Web Lock. The default browser factory requires a Web Lock and fails rather than sharing a writer across tabs.

## Publish and maintain prekeys

On initial setup and periodically, query the server for the authoritative remaining classical one-time-prekey count and call `PreKeyManager.maintain(count)`. To publish post-quantum prekeys, also pass the server's one-time ML-KEM count. New private keys and their public upload records are stored atomically before they are returned. Unacknowledged upload records survive restarts and are returned again with the same IDs and bytes.

```kotlin
val maintenance = preKeyManager.maintain(
    api.remainingOneTimePreKeyCount(),
    api.remainingOneTimeMlKemPreKeyCount(),
)
maintenance.signedPreKeyBundle?.let(api::uploadSignedPreKeyBundle)
if (maintenance.newOneTimePreKeys.isNotEmpty()) {
    api.uploadOneTimePreKeys(maintenance.newOneTimePreKeys)
}
if (maintenance.newOneTimeMlKemPreKeys.isNotEmpty()) {
    api.uploadOneTimeMlKemPreKeys(maintenance.newOneTimeMlKemPreKeys)
}
preKeyManager.acknowledgePublishedOneTimePreKeys(
    classicalIds = maintenance.newOneTimePreKeys.map { it.id }.toSet(),
    mlKemIds = maintenance.newOneTimeMlKemPreKeys.map { it.id }.toSet(),
)
```

Call the acknowledgement only for IDs the server confirms as accepted; on timeout, retain the queue and retry idempotently. Never delete local private prekeys to reconcile a server count: a server may already have handed a key out. The host validates each uploaded KEM prekey, then assembles a fetch bundle with `BundleAssembler.withOneTimeMlKemPreKey`; it may add a classical one-time prekey afterward. New signed prekeys use protocol version 3 by default, which older clients cannot read; follow the [rollout steps](protocol-core.md#rollout) before enabling it in a deployed product. If a signed prekey was not rotated but the server needs the current bundle re-published, use `currentSignedPreKeyBundle()`. The library does not make network calls.

## Establish sessions and send to devices

Obtain the recipient's device list and bundles through the application service. Reconcile fresh device data before planning fan-out. For every planned address without a current session, fetch and decode a bundle, then call `establishSession`.

```kotlin
DeviceListReconciler(state.devices, engine).reconcile(recipientUserId, freshDevices)
val plan = fanOutPlanner.plan(recipientUserId)

for (target in plan.needingSession) {
    val bundle = PreKeyBundle.decode(api.fetchBundle(target.address))
    engine.establishSession(target.address, bundle)
}

val encrypted = FanOutExecutor().execute(plan.addresses) { address ->
    engine.encrypt(address, plaintext, appContext)
}
api.sendPackets(encrypted.successes)
// encrypted.failures maps each failed device address to its ProtocolError.
```

`FanOutPlanner` includes the recipient's devices and, by default, the sender's other devices for self-sync. An unknown device list is an error, not an empty recipient list. `FanOutExecutor` bounds concurrency at eight by default; per-target `ProtocolError` values are returned in `failures`, while unrelated exceptions propagate.

## Durable inbox and outbox

Use the delivery-aware APIs when losing a returned packet or plaintext between protocol-state persistence and application handling is not acceptable. The application supplies a stable message ID scoped to the peer. Keep the ID and retry the exact same request (including the same `appContext`) after an uncertain result:

```kotlin
val ciphertext = engine.encryptForOutbox(peer, messageId, plaintext, appContext)
api.send(peer, ciphertext)
// Only after the server confirms acceptance:
engine.acknowledgeOutgoing(peer, messageId)

val received = engine.decryptToInbox(sender, inboundId, packetBytes, appContext)
persistInApplicationInbox(sender, inboundId, received)
// Only after the application has durably handled the message:
engine.acknowledgeIncoming(sender, inboundId)
```

The unit of work commits ratchet state and ciphertext/plaintext in one `BlobStore` transaction. A repeated ID with the same request returns the stored payload without advancing the ratchet; reusing it for different payload or application context fails with `ProtocolError.DeliveryIdConflict`. Acknowledgement removes the payload but keeps a tombstone, so later retries fail with `ProtocolError.DeliveryAlreadyAcknowledged`. Use `loadOutgoing`/`loadIncoming` after a restart to recover pending payloads by their known IDs. Forget a tombstone only when the application no longer needs duplicate protection for that ID. These APIs require a `UnitOfWork` passed to the engine; without one they fail closed. For fan-out, track each peer's ID and acknowledgement independently; a partial send must retry only unresolved targets with their original IDs.

## Receive messages

Pass the transport-validated sender address, encoded packet, and the same application context used for encryption:

```kotlin
val plaintext = engine.decrypt(senderAddress, packetBytes, appContext)
```

The engine handles both ordinary `WirePacket` messages and initial `PreKeyMessage` messages. Only deliver plaintext to application code after `decrypt` returns successfully. Treat protocol errors as failed input and do not silently retry with altered identity or context.

A first message that used no one-time prekey is accepted once per signed prekey. After `resetSession`, further messages of the old session fail with `ProtocolError.ReplayDetected` or `SessionNotFound`; the sender has to establish a new session.

## Identity changes and user confirmation

When a bundle presents a changed remote identity, `establishSession` raises `ProtocolError.UntrustedIdentity`. Present the change through the application's trusted UI flow. After explicit user approval, call `acceptIdentityChange(userId, bundle.certificate.accountKey, affectedDevices)`; this resets those device sessions and records the new trusted account key. Never auto-accept changed identity keys.

Trust is held per user on the account key (`AccountPublicKey`). Each device has its own identity keys, certified by the account with a `DeviceCertificate` that travels in every bundle and first message, so a new device under the same account is not an identity change.

An inbound first message with a changed identity also fails with `UntrustedIdentity` and changes nothing, so it can be decrypted again after approval. With `IdentityChangePolicy.ALLOW_WITH_FLAG`, use `engine.receive(...)` and show a warning when `newSessionTrust` is `UNTRUSTED_CHANGED_KEY`.

The project also provides `SafetyNumberGenerator`; prefer `generateForIdentities`, which covers both identity keys and stable account identifiers. It currently runs over the device keys; moving it to the account key is planned. The application's identifier normalization must match the product's identity model.

## Link a new device

The new device creates a `LinkingSession`, which generates the device's own identity keys, and transfers its encoded request (with the device's public keys) by an in-person QR scan. The primary device validates the request and certifies those keys with the account key, the new device decrypts the returned envelope, and the user compares a code on both screens.

```kotlin
// New device
val linking = DeviceLinkInitiator(suite).start(nowMillis())
showPairingCode(linking.request.encode())

// Primary device, after scanning the request
val authorizer = DeviceLinkAuthorizer(suite)
val request = LinkingRequest.decode(scannedBytes)
val envelope = authorizer.authorize(
    request = request,
    account = checkNotNull(identities.getLocalIdentity().account) { "this device cannot link devices" },
    primary = identities.getLocalAddress(),
    assignedDeviceId = assignedDeviceId,
    nowMillis = nowMillis(),
)
api.sendProvisioningEnvelope(envelope.encode())
showCode(authorizer.verificationCode(request, envelope, identities.getLocalIdentity().accountKey))

// New device, after receiving the relayed envelope
val pending = linking.accept(ProvisioningEnvelope.decode(envelopeBytes))
if (userConfirmsSameCode(pending.verificationCode)) {
    val provisioned = pending.confirm()
    // the store takes ownership of the device identity
    PersistentIdentityKeyStore.open(blobs, protector, provisioned.address, newRegistrationId) { provisioned.identity }
} else {
    pending.close() // start over with a new request
}
```

The envelope carries only the assigned address and the `DeviceCertificate`: no private key leaves either device, and the account key stays on the device that created the account. Only that device can link further devices (`DeviceIdentity.account` is `null` on linked ones). Anyone who saw the request can answer it, so never skip the comparison and never shorten the code. Before calling `authorize`, ask the user whether they are really adding a device. The application must also assign device IDs and persist the provisioned identity using `PersistentIdentityKeyStore.open`.

## Error, lifecycle, and security responsibilities

- Keep the identity store, master key, provider, and persistent store lifecycle aligned; close `DeviceIdentity`/`LinkingSession`/`PendingLink`/identity-store objects when no longer needed.
- Handle `ProtocolError` explicitly. Do not log plaintext, key material, ciphertext, or raw protocol packets.
- Supply wall-clock milliseconds for expiry and TTL checks; protect against device clock manipulation where the product requires it.
- Keep network sender authentication and packet delivery separate from protocol decryption.
- The ordinary `encrypt`/`decrypt` APIs are not coordinated with an application inbox or outbox; use the delivery-aware methods for crash-recoverable message handoff.
- Provide durable backups and recovery policy for the encrypted store and master key. The library cannot recover state if either is lost.
- `:backend-java` helpers only inspect/validate server-visible bytes; they do not provide the service endpoints used in these examples.

For Java server-side validation, see [Java backend](backend-java.md). For record persistence and browser constraints, see [Persistence](persistence.md).
