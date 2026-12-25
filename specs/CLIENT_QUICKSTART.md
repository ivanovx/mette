# Клиент (Kotlin/Wasm): как се връзва всичко

> Фрагментите са илюстративни: не са компилирани тук. `nowMillis()` е часовникът на приложението (стенен, в милисекунди),
> `api` е вашият слой към сървъра. Имената на типовете са от модулите в това хранилище.

## 1. Стартиране (веднъж)

```kotlin
val suite = SodiumCryptoSuite.create()                   // suspend; зарежда libsodium; suiteId = 2
val blobs = openBrowserBlobStore("mette-$userId")         // IndexedDB + кеш + Web Lock (един таб/прозорец)
val masterKey: SecretBytes = obtainMasterKey()           // ОТ ПРИЛОЖЕНИЕТО (парола/WebAuthn PRF/сървър) — виж README
val protector = AeadAtRestProtector(suite, masterKey)

val identities = PersistentIdentityKeyStore.open(
    blobs, protector, PeerAddress(userId, deviceId), registrationId,
) { DeviceIdentity.newAccount(suite, PeerAddress(userId, deviceId)) } // първия път: нов акаунт + ключ на устройството
val state = PersistentState(blobs, protector) { nowMillis() }

val engine = ProtocolEngine(suite, identities, state.preKeys, state.sessions, state.skippedKeys, { nowMillis() }, state.unitOfWork)
val prekeys = PreKeyManager(suite, identities, state.preKeys) { nowMillis() }
val planner = FanOutPlanner(identities, state.devices, state.sessions)
```
Ако друг таб вече държи състоянието, `openBrowserBlobStore` хвърля `ProtocolError.StorageError` — покажи "отворено в друг прозорец".

## 2. Регистрация и поддръжка на prekeys (при старт и на няколко часа)

```kotlin
val serverCount = api.oneTimePreKeyCount()               // колко още има сървърът за това устройство
val m = prekeys.maintain(serverCount)
m.signedPreKeyBundle?.let { api.uploadBundle(it) }       // нов signed prekey (подписан bundle без one-time prekey)
if (m.newOneTimePreKeys.isNotEmpty()) api.uploadOneTimePreKeys(m.newOneTimePreKeys.map { it.id to it.publicKey })
// при първа регистрация или повторно качване: prekeys.currentSignedPreKeyBundle()
```

## 3. Изпращане към потребител (всички негови устройства + моите други)

```kotlin
val plan = planner.plan(recipientUserId)                 // DeviceListUnavailable, ако списъкът не е известен
for (target in plan.needingSession) {
    val bundle = PreKeyBundle.decode(api.fetchBundle(target.address))   // сървърът добавя one-time prekey
    engine.establishSession(target.address, bundle)      // валидира bundle и доверие; UntrustedIdentity при смяна на ключ
}
val result = FanOutExecutor().execute(plan.addresses) { engine.encrypt(it, plaintext) }
api.send(result.successes)                               // result.failures — повторен опит/съобщение за грешка
```

## 4. Получаване

```kotlin
val plaintext = engine.decrypt(fromAddress, packetBytes) // и обикновени, и първи (PreKeyMessage) съобщения
```
`ProtocolError` подтиповете са безопасни за логване (без ключове и съдържание).

## 5. Списък с устройства (при всяка промяна от сървъра)

```kotlin
DeviceListReconciler(state.devices, engine).reconcile(userId, freshDevices)   // през engine, под заключването на сесията; чисти сесии на премахнати/пререгистрирани
```

## 6. Свързване на ново устройство

Ново устройство:
```kotlin
val session = DeviceLinkInitiator(suite).start(nowMillis())
showQr(session.request.encode())                         // 122 байта, вкл. публичните ключове на устройството
val pending = session.accept(ProvisioningEnvelope.decode(api.waitForEnvelope()))
showCode(pending.verificationCode)                       // потребителят го сравнява с кода на основното устройство
val provisioned = pending.confirm()                      // САМО ако кодовете съвпадат; иначе pending.close()
// после: PersistentIdentityKeyStore.open(blobs, protector, provisioned.address, newRegistrationId) { provisioned.identity }
// ключовете на устройството са създадени тук; основното само ги удостоверява с DeviceCertificate.
// Ключът на акаунта НЕ идва тук (provisioned.identity.account == null)
```
Основно устройство (след сканиране на QR):
```kotlin
val authorizer = DeviceLinkAuthorizer(suite)
val request = LinkingRequest.decode(qrBytes)             // първо попитай: „свързваш ли ново устройство?“
val account = identities.getLocalIdentity().account!!     // само устройството с ключа на акаунта може да свързва
val envelope = authorizer.authorize(request, account, myAddress, assignedDeviceId, nowMillis())
api.sendEnvelope(envelope.encode())
showCode(authorizer.verificationCode(request, envelope, account.publicKey))
```
QR кодът трябва да стигне до основното устройство по канал, който нападателят не може да подмени (сканиране отблизо).
Който е видял QR кода, може да изпрати свой плик — подмяната личи само по различния код, затова сверяването не се пропуска.

## 7. Смяна на идентичност на събеседник

```kotlin
try { engine.establishSession(address, bundle) } catch (e: ProtocolError.UntrustedIdentity) {
    val theirKeys = IdentityPublicKeys(bundle.identitySigningKey, bundle.identityDhKey)
    val number = SafetyNumberGenerator(suite.sha512).generateForIdentities(myStableId, myIdentity.keys.publicKeys, theirStableId, theirKeys)
    // покажи number.formatted(); при потвърждение от потребителя:
    engine.acceptIdentityChange(userId, bundle.certificate.accountKey, devicesOfThatUser)
}
```
Доверието (TOFU) е към ключа на акаунта (`AccountPublicKey`) — нов ключ на устройство под същия акаунт не е смяна на
идентичност. Засега safety number се смята върху двата ключа на устройството и стабилен идентификатор (E.164/ACI); `generate` покрива само X25519
ключа и съществува за съвместимост със Signal.

Първо съобщение със сменена идентичност също дава `UntrustedIdentity` от `decrypt` и не променя нищо — след потвърждение
може да се дешифрира отново.

## 8. Ресет на повредена сесия
`engine.resetSession(peerAddress)`, после нов `establishSession`.

## Backend (Java)
Виж "Java backend" в README: `BundleVerifier`, `BundleAssembler`, `PacketInspector`, `LinkingValidator`.
