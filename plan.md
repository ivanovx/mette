# План за развитие на mette

Цел: mette да е самостоятелен протокол за съобщения, ориентиран към messaging като Wire, със сериозни слоеве на
абстракция (domain-driven design) и с криптография, която е поне на нивото на Signal и го изпреварва там, където
Signal е по-слаб. Проектът е във фаза на дизайн и разработка, без потребители и без записани данни, затова
промени, които чупят wire формата или формата на диска, са приемливи и не изискват миграции.

## Честно сравнение

| | Telegram | Signal | Wire | mette (цел) |
|---|---|---|---|---|
| E2EE по подразбиране | не (само тайни чатове) | да | да | да |
| Post-quantum | не | PQXDH + SPQR | не по подразбиране | PQXDH + ML-KEM ratchet (V3, готово) |
| Групи | без E2EE | sender keys | MLS | MLS (фаза 5) |
| Отписване на устройство | — | обещание на сървъра | ключ на клиента | криптографско (фаза 2) |
| Прозрачност на ключовете | не | в разработка | не | Merkle лог (фаза 4) |
| Скрит подател | не | sealed sender | не | sealed sender (фаза 3) |
| Независим одит / формален анализ | академични анализи | да | одити | не (фаза 6) |

Без външен одит всяко твърдение, че mette е „по-силен“, остава твърдение.

## Свършено

- Протокол V3: последен ML-KEM ключ и ML-KEM ratchet, втвърдено криптографско ядро.
- JVM доставчик: X25519 и Ed25519 през Bouncy Castle. Ratchet стъпката (pingpong) е от около 1,9 ms на около 1,1 ms.
  Проверката на Ed25519 подписи приема точно същото като libsodium: гранични случаи в общия conformance тест.
- Архивираните сесии не пазят първия си плик (по-малко от 1 KB на V3 сесия).
- Случайни разговори: разбъркани, изгубени, повторени и подправени съобщения, сривове преди и след запис. Хващат
  7 от 7 нарочно внесени грешки.
- Преименуване от `starken-e2ee` на `mette`: домейн низовете (`mette/info`, `mette/sig`, `mette/aad`,
  `mette/storage`, `mette/provision`), Gradle плъгините `mette.*` и свойствата `-Pmette.*`.

## Целева архитектура

Зависимостите вървят само навътре: домейнът не знае за storage, транспорт и корутини; приложният слой говори с
външния свят само през портове.

```
mette-crypto            договори за примитивите (сегашният crypto-core)
mette-crypto-jvm/-wasm  адаптери (Bouncy Castle/JCA, libsodium, noble)
mette-domain            чист домейн
  account/    Account (aggregate), AccountKey, Device, SignedDeviceList
  keys/       PreKeyPool (aggregate), SignedPreKey, ML-KEM ключове
  session/    Session (aggregate root), Ratchet, PQ ratchet
  handshake/  X3dh, PqXdh (domain services)
  trust/      TrustPolicy, safety number, проверка на transparency доказателства
  group/      MLS група (aggregate)
  events      SessionEstablished, DeviceAdded, DeviceRevoked, IdentityChanged, PreKeysLow
mette-wire              wire формат и кодеци, версионирани (anti-corruption layer)
mette-application       use cases и портове
  SendMessage, ReceiveMessage, EstablishSession, LinkDevice, RevokeDevice, RotatePreKeys
  портове: SessionRepository, PreKeyRepository, AccountRepository, UnitOfWork,
           Outbox/Inbox, Transport, Clock, LockManager
mette-messaging         Conversation, типове съдържание, receipts, редакции, изчезващи съобщения,
                        криптирани прикачени файлове
mette-storage-*         адаптери (SQLDelight, IndexedDB)
mette-client            фасада/SDK: MetteClient -> conversations, devices, trust
```

Сега `protocol-core` е плосък пакет с над 100 файла, а `ProtocolEngine.kt` (737 реда, 39 функции) прави
handshake, ratchet, commit, архив и доставка. Той се разпада на use cases; транзакционната логика става
`UnitOfWork`.

## Фази

Всяка фаза завършва с пълен build с `-Pmette.werror=true` и browser тестовете, обновена документация и тестове,
включително случайни сценарии, където има състояние.

### Фаза 1. Слоеве без промяна на поведението

- Разделяне на модули и пакети по схемата по-горе; `ProtocolEngine` на use cases.
- Сегашните тестове (около 530) и случайните разговори пазят поведението.
- Готово, когато: никой тест не е променен по смисъл, `mette-domain` няма зависимост към storage и корутини.

Напредък:

- [x] `ProtocolEngine` е фасада (737 -> около 150 реда). Логиката е в use case-ове в `org.mette.protocol.application`:
  `EstablishSession`, `SendMessage`, `ReceiveMessage`, `AcceptPreKeyMessage`, `ResetSessions`, `DeliveryLedger`.
  Общите портове са в `EngineContext`, записът след дешифриране е в `SessionCommitter`, а правилото за сменена
  идентичност е в `domain/trust/IdentityChangeRules`. Публичното API и тестовете не са променени; 538 теста минават
  (JVM, Node, браузър, `-Pmette.werror=true`).
- [x] Поправени conformance вектори, счупени при преименуването (Ed25519 golden, граничните подписи, HKDF).
  Граничните подписи се генерират от `crypto-conformance/vectors/ed25519_edge_cases.py`.
- [x] Пакети в `protocol-core`: `domain.{session,handshake,keys,account,trust}`, `wire`, `application` с
  `application.port` (интерфейсите на сторовете), `application.{prekeys,devices,fanout}` и `storage.memory`. В корена
  остават фасадата и общото ядро (`PeerAddress`, `ProtocolError`, `ProtocolLimits`). Тестовете са променени само
  в import-ите; 538 теста минават.
- [x] Зависимостите вървят навътре: `domain.*` ползва само ядрото в корена, `codec` (BinaryReader/Writer) и
  `org.mette.crypto`. `WirePacket`, `PacketType`, AAD и `PreKeyBundle` са в домейна; `encode`/`decode` са
  extension функции в `wire`. Правило: кодиране, което се подписва, хешира или влиза в AAD, е част от домейна
  (header-ът на пакета, подписаните payload-и, заявката и пликът за свързване); парсването на недоверени байтове
  е в `wire`. Ratchet-ът чете пропуснатите ключове през домейн порта `SkippedKeyLookup`; `PreKeyBundleValidator`
  е в `application`.
- [x] Gradle модули `:mette-domain` (ядро, `codec`, `domain.*`; зависи само от `:crypto-core`) и `:mette-wire`.
  `:protocol-core` държи `application`, `storage` и фасадата. Общото между модулите, което не е публично API
  (сурови ключове, `SessionRatchetService`, `X3dh`/`PqXdh`, `WirePacket.adopt`), е public с
  `@InternalMetteApi` (opt-in на ниво грешка); само модулите на mette правят opt-in.
- [x] `:protocol-core` е преименуван на `:mette-application`, а `storage` е отделен модул `:mette-storage`.
  Приложението вече не познава in-memory класовете: те се маркират с порта `VolatileProtocolState` (с
  `@InternalMetteApi`, за да не може трайно хранилище отвън да се обяви за „volatile“ и да заобиколи атомарността).
  `MutexSessionLockManager` е в `application`. CI пуска fuzz теста от `:mette-wire`.
- [x] Тестовете на домейна са в `:mette-domain` (AAD, ratchet верига, safety number), а тестовете на кодеците и
  fuzz тестовете на парсерите са в `:mette-wire`. В `:protocol-core` остават тестовете, които минават през
  стореве или `ProtocolEngine`.
- [x] Портовете са преименувани: `SessionRepository`, `PreKeyRepository`, `IdentityRepository` (не
  `AccountRepository`: акаунт има едва от Фаза 2), `LockManager` (`MutexLockManager`), `VolatilePreKeyRepository`.
  Адаптерите пазят имената си (`InMemorySessionStore`, `PersistentSessionStore`). Новият порт `Clock` замества
  `nowMillis: () -> Long` в `ProtocolEngine`, `PreKeyManager` и `PersistentState`.
- [x] Портът `UnitOfWork` замества йерархията `Transactional*SessionStore`. Една транзакция (синхронен блок върху
  `ProtocolTransaction`) записва сесия, пропуснати ключове, приет handshake, доверие и outbox/inbox (`DeliveryRecords`).
  Правилата (кое се записва заедно, повторение със същото ID, потвърждаване) са в приложението; адаптерът
  `PersistentUnitOfWork` само чете и пише. Engine-ът пита `manages` за всяко свое репозитори и отказва с
  `AtomicStorageRequired`, ако някое е извън транзакцията (вкл. идентичност с друг `AtRestProtector`).
  `TrustDecision.of` е домейн правилото за доверие.
- `Transport` от схемата не важи: библиотеката не прави мрежа; транспортът е на приложението.

### Фаза 2. Акаунт и устройства

Проблем днес: един общ ключ на акаунта се копира на всяко устройство; списъкът с устройства идва от сървъра без
подпис. Сървърът може да скрие устройство или да върне стар списък, а премахнато устройство запазва ключа и може да
се представя за акаунта.

- Ключ на акаунта: само подписва, стои само на одобрени устройства.
- Собствен identity ключ за всяко устройство (X3DH/PQXDH, сесии, MLS). При свързване новото устройство генерира
  свой ключ, не получава копие.
- `SignedDeviceList`: версиониран (номерът само расте), подписан с ключа на акаунта. Отхвърля връщане на стар
  списък и различни списъци с еднаква версия.
- Bundle-ите се приемат само от устройства в текущия подписан списък.
- Safety number върху ключа на акаунта.
- Готово, когато: тест показва, че премахнато устройство не може да установи нова сесия, и сървърът не може да
  скрие устройство или да върне стар списък.

Напредък:

- [x] Стъпка 1: отделен ключ на устройството. `AccountKeyPair` (Ed25519, само подписва) издава `DeviceCertificate`
  върху `адрес | signingKey | dhKey` на устройството; `DeviceIdentity` = ключове на устройството + сертификат +
  (по избор) ключът на акаунта. Сертификатът е в bundle-а и в `PreKeyMessage`; всеки подпис на устройството включва
  ключа на акаунта, така сървърът не може да представи ключовете на устройство под чужд акаунт. Доверието (TOFU) е
  към `AccountPublicKey`, затова ново устройство на същия акаунт не е смяна на идентичност. Записите за идентичност
  са версия 2. Остава: при свързване новото устройство все още получава копие на ключа на акаунта (стъпка 2), а
  safety number е върху ключовете на устройството (стъпка 5).
- [x] Стъпка 2: свързване без копие на ключа на акаунта. Новото устройство генерира ключовете си и ги праща в
  заявката (QR, 122 байта); основното издава `DeviceCertificate` за определения адрес, а пликът носи само адреса и
  сертификата. Новото устройство проверява, че сертификатът покрива неговите ключове. Ключът на акаунта остава само
  на устройството, създало акаунта: то единствено може да свързва. Възстановяването на ключа на акаунта при загуба
  на това устройство не е решено.
- [ ] Стъпка 3: `SignedDeviceList`.
- [ ] Стъпка 4: bundle-и само от устройства в подписания списък.
- [ ] Стъпка 5: safety number върху ключа на акаунта и тестовете от „Готово, когато“.

### Фаза 3. Защита на метаданните

- Padding на съобщенията до фиксирани размери (bucket-и).
- Sealed sender: подателят е в криптираното съдържание; сървърът издава краткотрайно удостоверение на подателя
  (`backend-java`); получателят го проверява.
- Готово, когато: сървърът вижда само получателя и размера на bucket-а.

### Фаза 4. Прозрачност на ключовете

- Append-only Merkle лог на ключовете на акаунтите и подписаните списъци с устройства.
- Клиентът проверява доказателство за включване и за последователност; несъответствие е грешка, не предупреждение.
- `backend-java` получава логиката на лога; хостването е отделно решение.

### Фаза 5. MLS групи (RFC 9420)

- Всяко устройство е член на групата с удостоверение, подписано от ключа на акаунта.
- Отворено решение: собствена реализация на Kotlin или готова библиотека (напр. OpenMLS) зад `group/` порта.
  Собствената дава контрол над Wasm и post-quantum, но е много повече код за одит.
- `mette-messaging` върху pairwise сесиите и MLS групите.

### Фаза 6. Подготовка за одит

- Пакет за външен одитор: спецификация на протокола, тестови вектори, threat model.
- Самият одит е от външна фирма.
- Формалният модел е отделно решение, извън този план.

## Отворени решения

1. Старт на фаза 2: собствен ключ за всяко устройство и подписан списък с устройства (чупи свързването на
   устройства и bundle-ите).
2. Фаза 5: собствена MLS реализация или готова библиотека.
3. Хостване на лога за прозрачност на ключовете.
