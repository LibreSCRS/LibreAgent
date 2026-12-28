# LibreAgent Changelog

Notable user-visible changes per release. Format follows
[Keep a Changelog](https://keepachangelog.com/) loosely.

## [Unreleased] — 5.0.0

### Added

- **Keys are addressed by their identity on both transports.** A key's
  identity is the SHA-256 of its canonical SubjectPublicKeyInfo, 32 bytes,
  and it is the one name a key has on every transport.
  - Every certificate carries a required `pairing` (`noKey`, `proven`,
    `cardDeclared`, `keyMismatch`) and, when the pairing offers a key, that
    key's `keyIdentity`. A pairing token a client does not know reads as
    `noKey`: it never offers a key. On D-Bus the certificate structure gains
    `s pairing` and `ay keyIdentity` at its end
    (`a(sba{sa{s(ssv)}}uasasubaysubsay)`), an empty `ay` naming no key.
  - The certificate listing gains a required second part, `keys`: one record
    per key of the card, with its label, type and size, what it can do
    (`canSign`, `canDecipher`, `canDerive`, `canSignPss`), whether the card
    asks for the PIN before every use, its `protection` (`unknown`, `none`,
    `pin`) with the `pinId` of the PIN that protects it (present exactly when
    the protection is `pin`), whether it waits for activation and can be
    activated here, and the card it is on. On D-Bus `Certificates1.Result`
    and `GetResult` carry it as a second argument, `keys aa{sv}`, with
    snake_case keys. A protection token a client does not know reads as
    `unknown`, and the PIN it names is dropped.
  - The raw operations name the key by its identity instead of a certificate:
    socket `Pkcs11.PublicKey`, `Pkcs11.SignRaw`, `Pkcs11.Decrypt` and
    `Pkcs11.Derive` take `key`; D-Bus `Pkcs11_1.PublicKey`, `EcPublicKey`,
    `SignRaw`, `Decrypt` and `Derive` take `ay keyIdentity`. `CertDer` keeps
    its `certId`. Any other length than 32 bytes is `InvalidRequest`, before
    the card is read.
  - Key activation names its key: `ActivateSigningKey` takes the key identity
    (`key` on the socket, `ay keyIdentity` on D-Bus), and the `activateKey`
    option of `ManagePin` is a key identity (`ay` on D-Bus) that must be one
    of the keys the addressed PIN protects. The former boolean is refused.
  - A PIN record says which keys it protects (`protects`) and, when it can be
    unblocked, by which PIN (`unblockedBy`); the key-activation keys move from
    the PIN record to the key record. A PIN operation's result can carry the
    state the PIN is left in (`pinStateAfter`).
  - New error code `KeyNotActive` (21): the key cannot be used until a step
    this software does not offer for it is completed. It is the outcome of an
    asynchronous signature, decided before any prompt.
  - New feature token `key-identity`: a client that does not see it knows,
    before its first call, that the agent was not built from its release.
  - The PKCS#11 module asks the agent by key identity, and a key that waits
    for an activation it cannot be given is not offered for signing: the
    module refuses before any PIN is asked for.
  - `Pkcs11Agent::AgentClient`'s `publicKey`, `signRaw`, `decrypt` and
    `derive` take a `KeyIdentityBytes` instead of a certificate id, and the
    login lease remembers each verified PIN by its `pinId`
    (`LeaseManager::isPinVerified`, `markPinVerified` and `clearPinVerified`
    take one; `anyPinVerified` is new): a PIN verified in a lease never stands
    for another PIN of the card.

- **A refused B-LT or B-LTA signature says why.** It ended with
  `SigningEngineError`. Two codes are new: `RevocationUnavailable` (22), a
  certificate of the signer's chain is revoked or its status could not be
  obtained, and `TsaRevocationUnavailable` (23), the same for the time-stamping
  service. An issuer in no Trusted List that could be loaded ends with
  `ChainIncomplete` (14). A batch ends only the document's row with it. A
  rejected trust configuration, which fails a signature at every level, no
  longer ends with `ChainIncomplete` but with `SigningEngineError`.
  - `errorCodeSentence()` of the Qt client has a sentence for each of the
    three, with what the user can do. `describeFailure()` drops an agent message
    that only repeats that sentence.

- **An operation with a key judges its PIN and key before the PIN dialog.**
  A signature, a batch, a raw PKCS#11 operation and a key activation read the
  state of the key's PIN and of the key first, and the first of these that
  holds decides: a blocked PIN the holder can unblock is unblocked; a PIN that
  has to be changed is changed; a transport PIN is taken into use (with the
  key, when the key waits); a key that waits is activated; any of these that
  cannot be taken ends the operation with a notice (`pin_blocked`,
  `pin_needs_change`, `pin_transport`, `key_not_active`). Otherwise, an
  unknown state included, the PIN is asked for as before.
  - The steps are the ones `ManagePin` takes, through the same plugin. A
    request takes at most two of them and none twice, and the card is read
    again after each.
  - It is the same on a contact and on a contactless reader: secure messaging
    carries the commands and changes neither what is read nor what is offered.
  - A step is taken only when the client may manage the card's PINs
    (`org.librescrs.agent.credentials.manage`, and one unit of its budget of
    credential changes), asked once per request; a client refused it gets the
    notice. A PKCS#11 lease does not grant it. A key activation asks no second
    authorization for a step on its PIN: it was authorized as PIN management
    already, and the step costs one unit of that budget.
  - A raw operation judges the state under a lease as well: the lease decides
    only whether the PIN dialog opens. A blocked PIN ends it `AuthFailed`, a
    state no step mends `NotSupported`. A raw operation whose held channel was
    lost judges the card read again the same way before it asks for the PIN
    once more.
  - A signature or a batch ended by a key that is not yet active finishes with
    `KeyNotActive` (21), and its message key names the state:
    `op.pin_needs_change`, `op.pin_transport` or `op.key_not_active`. A
    blocked PIN ends it with `CredentialBlocked`.

- **Every PIN dialog names its PIN and its key.** The PIN dialog of an
  operation names the PIN (`pin_kind`, `pin_id`, `pin_label`), the key
  (`key_label`) and the holder (`card_label`, from the card's certificate,
  never the reader), with the PIN's tries left and its length bounds from its
  record, on a contact and on a contactless reader alike. Every dialog of a
  step taken before the operation (`unblock`, `change`, `activate_pin`,
  `activate_key`) names the key of the operation as well; a PIN step the
  client asks for names a key only when it says what becomes of one.

- **`ManagePin` unblocks a PIN and activates a transport PIN.** Besides a
  change, the request now runs the unblock with the code that unblocks the
  PIN (the code alone, the code and a new PIN, or the code and a new PIN the
  holder may leave out, as the card unblocks) and the activation of a
  transport PIN, alone or together with the key `activateKey` names, the key
  activated with the new PIN in the same dialog. Each step is taken only on a
  state read in the same session and goes to the one plugin that decides for
  the PIN; its `unsupported` is the answer. The three steps are taken on a
  contact and on a contactless reader alike. The result's `pinStateAfter` is
  the state read after the step, absent when that read fails.
  - `unblockable` says the holder can unblock the PIN now, which is exactly
    when `ManagePin` takes the unblock: the PIN is blocked, its unblocking code
    recovers it in a way the card says, and that code is not blocked and has a
    use left. It used to say only that a way to unblock the PIN exists, so a
    client offered the unblock of a PIN that was not blocked.
  - C++: `CredentialManager` gains `unblockPIN`, and every mutation takes the
    deciding `CardPlugin` instead of a candidate list. `CredentialKey` gains
    `pin`, the PIN the key is under.
  - A change dialog answered `ok` with an empty new PIN is an error, no
    longer a cancel.
  - A secret outside the rule of length of the record it is typed for never
    reaches the card (`missingFields`).

- **Prompter protocol 3: every PIN dialog says what it is for.** The prompter
  interface (`org.librescrs.Prompter1`) is version 3 of its contract
  (`ProtocolVersion`); a prompter of an older version knows none of the keys
  below, and is refused rather than left to show a bare dialog. `pin` and
  `change_pin` requests gain a required `purpose` option (`use`, `change`,
  `activate_pin`, `unblock`, `activate_key`); the agent raises no PIN dialog
  without one that fits the form, and a prompter answers such a request with
  `error`. New option keys describe the secret typed and the key involved
  (`pin_kind`, `pin_id`, `key_label`, `retries_left`, `retries_max`,
  `target_pin_kind`, `target_pin_label`, `uses_left`, `unblocks_left`,
  `key_activation`, `guidance_key`, `guidance_fallback`, `recovery`), and the
  change form can let the new PIN stay unentered (`new_pin_optional`, answered
  with the new status `ok_no_new`, which no other caller receives). A new
  method `ShowNotice` tells the holder something that asks for no secret
  (`pin_blocked`, `pin_needs_change`, `pin_transport`, `key_not_active`).
  - C++: `PromptOptions` gains the matching fields (`purpose` has no default),
    `PinChangePromptResult` gains `newPinEntered`, `PrompterClientBase` gains
    `showNotice` (default: `Error`), `PrompterWire` gains `PromptPurpose`,
    `NoticeKind`, `KeyActivation` and `PromptReplyStatus::OkNoNew`,
    `PromptKind` gains `Notice` (60 s), and `pinChangeStatusFor` maps a change
    form's reply.

- **The prompt budget of one request is 720 s.** `kMaxSequentialPromptBudget`
  was 300 s. The longest chain of dialogs one request can run is an MRZ, the
  unblock of the PIN with a new value, the change of a PIN and the PIN of the
  operation itself. The PKCS#11 module waits 900 s for a request that may
  prompt (it was 600 s), and a login lease counts its idle time from the end
  of an operation that succeeded, not from its request, so the time a
  holder takes at the dialogs does not end the login -- unless the application
  asks for the state of the login meanwhile, past the idle bound: the login
  then ends as an idle one does. The longest a login lasts is unchanged.

- **A certificate says whether it is qualified for electronic signatures.** The
  `cert` group of a certificate's `fields` gains `qualifiedESignature`, `"true"`
  or `"false"`, for every certificate the agent parsed; neither the D-Bus
  structure nor the socket record changes shape. The Qt client reads it into
  `CertificateInfo::qualifiedESignature`, an optional that stays empty against an
  agent that does not say, so "not known" is never shown as "not qualified".
- **A signature with a qualified key says so in the PIN prompt.** When a
  PKCS#11 or Keychain signature uses a key whose certificate is qualified for
  electronic signatures (`ParsedCertificate::isQualifiedESignature()`), the
  prompt carries the operation token `pkcs11-qualified` instead of `pkcs11`.
  On a card where one PIN unlocks every key, the prompt is the only place the
  holder learns that the signature is a qualified one.

- **The agent says when a quiesce ends.** The socket wire gains the event
  `AgentResumed { reason }` (same `quiesce-reason` as `AgentQuiesced`), and the
  D-Bus `org.librescrs.Agent.Manager1` gains the signals `Quiesced(u reason)`
  and `Resumed(u reason)`, so both transports announce a quiesce and its end.
  A host sends the end only for a quiesce it announced. `QuiesceSet` is the one
  record of which reasons are active, for hosts and clients alike.

- **An operation waiting behind another one on the same reader says so.** Its
  phase is the new `OperationPhase::Queued` (wire value 8, appended); the
  agent reports it before the reader's worker can start the operation.

- **The identity is read once in the background after a card is inserted.**
  When a host publishes a card that holds personal data and needs no secret
  before reading (no CAN, no MRZ), the agent reads that data, photo included,
  on the reader's own worker and keeps it in the read cache, so the first
  client that opens it is served without waiting for the card. The read
  starts only when the reader has nothing queued and a second has passed, so
  it never goes ahead of a client's operation; an operation that arrives
  while it runs waits for at most that one read. It never asks for a secret
  and never touches the secret cache; a failed or cancelled read leaves
  nothing behind. The data lives exactly as long as the read cache already
  keeps it: until the card is removed.

- **`ReadInterruption`: an interrupted eMRTD read, read once for every
  client.** `separateSecurityChecks()` folds the four fields an interrupted
  read carries in `security_status` (`read_interrupted`, its reason key, the
  data groups not read and `annex_skipped`) into
  `SecurityVerdict::interruption`, and takes them out of the aggregates, so a
  host shows the break once, with the reason resolved from its own catalogue.

- **`encodeCscaAnchorState()`: the country-signing anchor state as a value.**
  The fields of the import's reply without the reply around it, so a host
  that reports the state elsewhere (a configuration read) writes it with the
  same names and the same absent fields.

- **One answer to a refused master-list import, for both hosts.**
  `toSyncError(Trust::ImportRefusal)` names the wire error a refusal goes out
  as, and `Trust::recordedStateFor()` folds an accepted import into the
  `CscaAnchorState` both hosts remember and reply with. Every refusal now
  travels as a name in the closed vocabulary: a file that will not do is
  `InvalidRequest`, a list no newer than the installed one is
  `MasterListReplayed`, and anchors that verified but could not be stored are
  `CommunicationError`.

- **`writeSignedFile()`: one way to save a signed document.** Beside
  `signedOutputPath()`, it claims the name with an exclusive create (asking
  for the next numbered name when another signer took it meanwhile), then
  commits the artifact over the claim in one step, so the name never holds
  half a signature, and a failure leaves nothing behind. It reads a
  descriptor from its start; an empty artifact is an error, never a file.

- **`OperationLauncher`: one place a host starts a card operation.** The host
  gives where the operation runs and who asked, how to build its result
  channel on the host's own transport, and the arguments of that one
  operation (`OperationLauncher::Sign{params}`, …). The prompter, the caches,
  the card seams, the reader's session, the consent-prompt category, the
  keep-alives and the shutdown binding come from the core, and a full reader
  queue answers `RateLimited`. A dependency added to an operation is filled
  in one place instead of once per host and operation.

- **One quiesce policy for sleep, user switch and screen lock.**
  `AgentCore::quiesce(reason)` is where a host reports that the holder's
  session went away; the agent then forgets the same things on every
  platform: on sleep or a user switch every cached CAN/MRZ, every card
  session (secure channel included) and every PKCS#11 login, on a screen lock
  the PKCS#11 logins only. The reason goes to clients over the socket as
  `AgentQuiesced`.

- **Every reader carries its label: model and interface.** The agent reads
  the PC/SC name once and publishes a short model ("OMNIKEY 5422") and which
  interface the slot is (`unknown`, `contact`, `contactless`) on every reader:
  D-Bus `Reader1.Model`/`Reader1.Interface`, socket `reader-state.model`/
  `.interface`, `AgentReader::model()`/`interface()`. A client says the
  interface in its own language and no longer parses reader names. One rule
  now covers what the desktop clients showed: a lone PICC/NFC/contactless
  reader is contactless, a trailing "Reader" is dropped from the model, and
  two readers that would read alike get a short serial suffix. The label is
  decided over all readers, so it is updated when a reader arrives or leaves
  beside it.

- **`CardResolutionPolicy`: one rule for a freshly inserted card.** Probe it
  on its reader's worker, ask again only when the probe could not open it,
  within a retry budget and for the failures the host chooses, and keep a
  served contact card powered while it is idle under the `HoldRule` the host
  picks: only on the contact slot of a dual-interface unit, when the reader
  names say which slot that is (pcsc-lite), or every served contact card, when
  they do not (CryptoTokenKit). Either way the contactless twin of a
  dual-interface reader stops seeing the card in the contact slot. A card seen
  through an antenna (a PC/SC Part 3 pseudo-ATR) is never held: after the
  reader loses power, the antenna can reach a dual-interface chip before the
  contact slot does, and holding that RF session would lock the contact side
  out until the card is re-seated. With `PresenceRoster`, `identityForCardIn()` and
  `releaseReaderOnCardRemoved()`, every host retries and holds a card the
  same way.

- **The agent's settings keys are public to clients.** `ConfigKeys.h`
  names the agent's settings keys (the settable ones and the read-only ones)
  and `CscaAnchorKeys.h` the CSCA anchor state keys, so a desktop client stops
  spelling them itself.

- **The agent's D-Bus introspection XML ships with LibreAgent.** The 14
  interface files that define the bus are installed to
  `share/librescrs/dbus/` and named by `LIBREAGENT_DBUS_XML_DIR` (in the
  installed package and in a subproject build), so the bus host and every
  client read one copy. A test holds the Qt client's interface names, calls,
  properties and signal argument types against them.

- **`describeFailure()`: which part of a failure a user reads.** A failed
  operation reports a code, a call class, a message key and the agent's
  English message; the order in which a client prefers them is now one
  function (`FailureCopy.h`) instead of one per client, and
  `kLocalizedMessageKeys` lists the keys a client gives its own sentence, so
  a cancelled or expired operation reads in the user's language everywhere.

- **`AgentClient::agentState()` and `installHelpUrl()`.** One answer to "is
  there an agent, and does it run" (`Ready`, `Stopped`, `Missing`) for every
  client, read without touching the bus, plus the address of the install
  guide for the platform and language.

- **`Authorizer::authorizeAsync`: authorization without a waiting dispatcher.**
  An authority that holds its answer while a person decides (a polkit
  password dialog) no longer has to stop the thread serving every other
  client; the PKCS#11 login asks this way and defers its reply. Authorities
  that answer at once keep implementing `authorize()` only.

- **`signedOutputPath()`: one name for a signed document's output.** Every
  client now derives where a signature is written the same way
  (`<stem>-signed.pdf`, `<name>.xsig`, `<name>.p7s`/`.p7m`, `<name>.jose`,
  `<stem>.asice`) and never names an existing file: a taken name gets the
  first free numbered sibling, `report-signed (2).pdf`.

- **`Pkcs11.LoginState` and the `login-state` feature token:** whether a
  caller's login on the card in a reader still holds, asked without extending
  it (`AgentClient::loginActive` in the PKCS#11 facade).

- **The `cert-info` wire key `alwaysAuthenticate`:** whether the card asks for the PIN before every
  operation with a certificate's key.

- **EC keys end to end.** Every certificate reports its key's `keyId` (the
  card's own PKCS#11 `CKA_ID`), `keyType`, `keyBits` and `canDerive`
  (`cert-info`); the `public-key` reply serves EC points;
  the `Pkcs11.Derive` request runs ECDH with the card's key (the raw secret at
  the curve's field width, CKD_NULL); the `ec-keys` feature token. The PKCS#11
  module offers EC keys with `CKA_EC_PARAMS`/`CKA_EC_POINT`, `CKM_ECDSA` and
  `CKM_ECDH1_DERIVE`, and holds derived secret keys as session objects; a
  template asking for more bytes than the secret has is refused before the
  card is asked.

- **RSA-PSS signatures.** The raw-signature request takes three more
  mechanism tokens, `rsa-pss-sha256`, `rsa-pss-sha384` and `rsa-pss-sha512`
  (socket `Pkcs11.SignRaw`, D-Bus `Pkcs11_1.SignRaw`): RSASSA-PSS over a
  digest the caller computed with that hash, MGF1 over the same hash, a salt
  as long as the digest. The input is the digest itself, exactly 32, 48 or 64
  bytes. The agent refuses the request before any PIN prompt
  (`InvalidRequest`) for a key that is not RSA, for a key it does not sign
  RSA-PSS with, for an input of any other length and for a modulus too short
  for the hash. Which keys it signs RSA-PSS with is reported per certificate:
  the new required `cert-info` key `canSignPss` on the socket, and `canSignPss`
  (`can_sign_pss` on D-Bus) of the key's record.

- **The PKCS#11 module offers `CKM_RSA_PKCS_PSS`** on a token one of whose RSA
  keys the agent signs RSA-PSS with, next to the PKCS#1 v1.5 ones. The input
  is a digest the caller computed, and the parameters must be exactly one of
  `(CKM_SHA256, CKG_MGF1_SHA256, 32)`, `(CKM_SHA384, CKG_MGF1_SHA384, 48)`,
  `(CKM_SHA512, CKG_MGF1_SHA512, 64)`; anything else is
  `CKR_MECHANISM_PARAM_INVALID`, a digest of another length
  `CKR_DATA_LEN_RANGE`, a key the agent does not sign RSA-PSS with
  `CKR_KEY_FUNCTION_NOT_PERMITTED`, a modulus too short for the hash
  `CKR_KEY_SIZE_RANGE` -- each decided without the card. The hash-and-sign
  variants (`CKM_SHA256_RSA_PKCS_PSS` and the like) are not offered: the
  module hashes nothing.

- **What an RSA key does no longer depends on how its card is read.** The
  PKCS#11 module and the agent took a card that asks for its CAN for one whose
  RSA key signs only a message and never decrypts. The CAN opens the channel to
  the card and says nothing of the key.
  - A token with an RSA key that signs offers `CKM_RSA_PKCS` and
    `CKM_SHA256_RSA_PKCS`, on both reader interfaces, and the agent runs the one
    the caller names. Which of the two a card signs is the card's own answer: a
    card that takes only the message refuses a caller's block after the PIN.
  - `CKA_DECRYPT` and the `CKF_DECRYPT` flag of `CKM_RSA_PKCS` follow the key's
    record (`canDecipher`, `can_decipher`) and the certificate's key usage. The
    agent refuses a decryption with any other key before the PIN
    (`NotSupported`).
  - A program that picks `CKM_SHA256_RSA_PKCS` where it used `CKM_RSA_PKCS`
    hands over the whole message. Over the socket (macOS) one request carries at
    most 1 MiB: a longer message is `CKR_DATA_LEN_RANGE`, before any PIN and
    without losing the login. A digest signed with `CKM_RSA_PKCS` has no such
    limit.

- **One zeroization routine for the agent stack.** `LibreSCRS/Agent/SecureZero.h`
  provides `secureZero` (it replaces the wire library's own) and
  `SecureZeroOnExit`, which wipes a byte buffer on every way out of a scope.

- **`SocketAgentClient` can check who serves the agent socket.** It takes an
  optional check of the serving process, run on every connect before any byte
  is sent, so a host that knows what the agent should look like (a code
  signature, say) can refuse an impostor listening on the socket before a
  credential or a request reaches it. Without the check, behaviour is as
  before.

- **The PKCS#11 facade is built and tested on macOS in CI**, alongside Linux.

- **Every release carries a source tarball this project built.** The Arch
  recipe fetches that asset instead of the archive GitHub generates for a tag:
  the generated one omits every submodule tree, and its bytes are not ours to
  assert, so the recipe's `sha256sums` line said nothing about what was
  actually built. The published tarball is a function of the commit — every
  member carries the commit's own timestamp, owner `0/0` and a mode no umask
  can widen — so a packager who rebuilds it gets the same bytes back, up to the
  gzip implementation. It is named so that one file can serve as the `.orig`
  for `dpkg-source`; the `deb` and `rpm` builds still build from the checkout
  and do not consume it yet.

- **Distribution packages for the agent libraries.** `deb` for Debian 13 and
  Ubuntu 26.04 LTS, `rpm` for Fedora 43. Four binary packages where Arch has
  three: the shared Qt client library keeps its runtime and its development
  files apart, which both layouts require and pacman does not. The core packages
  ship static archives with no shared counterpart, so they have no runtime
  sibling at all and a host depends on them only to build.


The country-signing anchor import now accepts what the ICAO Public Key
Directory actually publishes. The portal serves a directory export (an
LDIF file) carrying dozens of master lists, each signed by a different
country; until now the agent could take in one list at a time, so a
person following the instructions in their own settings dialog was
refused the file they had just been told to download. One selection is
still one import, and the agent decides what the file is: a client hands
over bytes and never has to know what counts as a master list.

Every list in a collection is verified on its own, against its own
signer, and the anchors installed are the union of the ones that
survived. The rules that already governed a single list now apply per
publisher: each is remembered separately, a publisher's lawful key
rotation is followed on its own evidence, and a list is refused as a
replay when it is not strictly newer than the one already accepted FROM
THAT PUBLISHER — so one country publishing rarely no longer looks like a
rollback. A signer with no record behind it must additionally beat the
newest publisher the import displaces, which is what keeps a rotation
from being a way to carry an old list in.

An import takes what verifies rather than refusing everything: two stale
lists among twenty-eight no longer deny a person the other twenty-six,
and nothing is installed that was not verified. What did not make it is
reported alongside what did, so a surface can say how many of how many
were installed and why the rest were not. An import that admits no list
at all is still a refusal and still leaves the stored anchors untouched.
Whether a later collection can be checked for rollback is now reported
honestly for the whole: one undated list among the accepted ones makes
it false, because that publisher's anchors can be rolled back freely.

A never-configured installation now seeds a working timestamp-authority
and trusted-list configuration on first start. Startup stays
network-free (no seeded list is fetched eagerly), but the first DEFAULT
signature on a fresh installation changes shape: with timestamp
authorities configured, an auto-level sign resolves to B-T, so it is
timestamped and contacts a seeded TSA at signing time.

First public release of LibreAgent: the platform-neutral, Qt-free core
of the LibreSCRS smart-card agent, the shared wire vocabulary both of
its transports speak, and the Qt client library desktop frontends use to
talk to it. Platform hosts (LibreLinux today, a macOS host to follow)
build on the core to provide the per-user card broker without
re-implementing the neutral state machine; GUI clients build on the Qt
client library instead of re-implementing an agent protocol per desktop.

Three targets ship, each independently usable:

| Target | Links | For |
| --- | --- | --- |
| `LibreAgent::Core` | LibreMiddleware, OpenSSL | platform hosts |
| `LibreAgent::Wire` | nothing first-party | anything speaking the agent wire |
| `LibreAgent::ClientQt` | Qt6 | Qt/KDE desktop clients |

### Added

- **Platform-neutral agent core.** A single static library
  (`LibreAgent::Core`) owning the backend-agnostic agent logic every
  host needs: reader/card presence tracking, a bounded operation
  scheduler, read and credential caches, the PKCS#11 lease/broker
  model, and the LibreMiddleware-backed card flows (identity, photo and
  certificate reads plus AdES / raw-crypto signing). The core links no
  D-Bus, systemd, polkit or Qt.
- **Four backend interfaces** through which a host plugs in its IPC and
  desktop stack: `Prompter` (PIN / CAN / MRZ collection, returning a
  cleansing secret rather than a raw fd), `Authorizer` (per-operation
  gate, with a fail-closed default shipped in-tree),
  `OperationChannel`, and `LogSink` (LibreMiddleware's
  `LibreSCRS::log` facade, which the agent core logs through).
- **Stable error taxonomy** carried on each finished operation. Codes
  are wire-frozen and append-only so clients can branch on the numeric
  value across releases. This release adds two signing-related codes:
  `EngineUnavailable` (the signing engine could not be started — a
  deployment problem) and `InvalidDocument` (the document
  submitted for signing is invalid or unreadable — a client-input
  problem), each distinct from a generic engine failure so clients can
  give the user an accurate, actionable message.
- **Certificate read caching per card insertion**, so repeated
  certificate reads within a single card session avoid redundant card
  I/O; the cache is bound to the card's presence.
- **Card credential management.** Beyond reading and signing, the core
  can enumerate a card's PINs and keys together with their current state
  — retry counts, whether a PIN is still in transport state or has been
  blocked, and whether a signing key is awaiting activation — and can
  change a card PIN. The same surface additionally exposes unblocking a
  blocked PIN and activating a dormant signing key for cards and plugins
  that support them; on the hardware supported in this release those
  requests return an unsupported result. Each operation collects the
  PIN(s) it needs through the prompter and never caches them. When a card
  reports that a blocked PIN or a dormant key can only be recovered
  through the card issuer, that guidance is forwarded to the client so
  the user learns the correct next step.
- **Shared wire vocabulary** (`LibreAgent::Wire`): the message types,
  canonical CBOR codec and framing both agent transports carry, plus the
  frozen error vocabularies — the numeric operation taxonomy and the
  named synchronous-method vocabulary — so a host and a client cannot
  drift apart on what a message or a refusal means. It links nothing
  first-party, so a consumer that only needs to speak the protocol takes
  on neither LibreMiddleware nor Qt.
- **A sign request may defer the conformance level to the agent**, and
  that is what `SignOptions` does by default (`SignatureLevel::Auto`).
  The agent then applies the level it is configured with, including that
  value's upgrade to a timestamped one when a timestamp authority is
  set. Naming a level overrides the deployment's own policy, which is
  occasionally right and easy to do by accident: a client that always
  asked for the baseline produced baseline signatures everywhere,
  successfully and silently, no matter how the site was configured. To
  ask for a specific level anyway, set it: `options.level =
  SignatureLevel::BB`. `Auto` is request-only — a result always reports
  the level actually produced and never reports `Auto`.
- **Qt client library** (`LibreAgent::ClientQt`): a transport-neutral,
  typed client for Qt/KDE desktop frontends. It exposes the agent as
  live `AgentClient` / `AgentReader` / `AgentCard` / `AgentOperation`
  objects — reader and card discovery with live add/remove, the card
  read/sign/credential operations with typed results, and the
  no-consent public-data fetches. It is written against an internal
  transport seam with two implementations, D-Bus and the AF_UNIX socket
  wire, so no transport type appears anywhere in the public API.
  **This release's public API picks the transport per platform and
  offers no way to override it** — `AgentClient` has a single
  constructor, which builds the D-Bus transport on Linux and the
  App-Group socket transport on macOS; a platform with neither yet gets
  an inert client that is never available. Every call that reaches the
  agent is bounded by a call-timeout budget, so a slow or wedged agent
  cannot hang a caller indefinitely; the budget is 3 s by default, so a
  synchronous call is bounded rather than instant. Public value types
  are plain Qt/std aggregates, and file descriptors cross the boundary
  as a move-only owning handle rather than a raw `int`.
- **The Qt client can now reach the agent on macOS.** Building for
  macOS previously left `AgentClient` with no transport at all, so a
  Qt application reported itself permanently unavailable and read no
  cards. It now opens the same App-Group socket connection the macOS
  agent host listens on, the same way the Linux build already opens a
  D-Bus connection — no application code changes to pick it up.
  The App Group that holds that socket is named after the Apple team
  the client is built for, set with the `LIBRESCRS_TEAM_ID` CMake cache
  variable (`<TEAM>.org.librescrs.LibreMac`; empty, the default, keeps
  `group.org.librescrs.LibreMac`). macOS 27 refuses an unprovisioned
  `group.` container to a sandboxed process, so a release build must
  name the same team as the agent it talks to.
- **Country-signing (CSCA) trust-anchor import is platform-neutral.**
  Turning a signed ICAO master list into trust anchors — and the
  trust-on-first-use, signer-pinning and rotation judgement that
  decides whether a later list should be believed — now lives in the
  shared agent core instead of a single platform host, so every host
  applies the same policy against a travel document's issuing country
  rather than each carrying its own copy that could quietly disagree.
- **Best-effort certificate cache warm** (`AgentCard::warmCertificates()`):
  asks the agent to pre-read a card's certificates so a later real read
  finds them warm, for frontends that can predict a read shortly before
  it happens. It returns immediately whatever state the agent is in,
  mints nothing to observe or cancel, debounces itself, and reports no
  outcome — a warm that did not happen simply leaves the next read to
  pay the cold cost it would have paid anyway. On a transport that
  cannot express it without stranding agent-side state it is a no-op,
  which no consumer needs to handle: correctness never depends on a warm
  having happened.

### Changed

- **A card can be shown while the agent is still recognising it.** The D-Bus
  `Card1` gains a `Resolution` property, `resolving` or `resolved`, so an
  agent may export a card as soon as it is present. While it is `resolving`,
  `Capabilities` is 0, `PreReadAuthMethod` and `CardType` are empty, and every
  `Card1` and `Credentials1` method refuses at entry with
  `UnsupportedOnThisCard` and the message "the card is still being resolved".
  The end of resolution is one `PropertiesChanged` that carries the card's
  values. A missing or unknown value means `resolved`. The socket wire does
  not change: it announces a card only once it is resolved.
  - Qt client: `AgentCard::isResolving()` and the signal
    `AgentCard::resolutionEnded()`, which `AgentClient` forwards as
    `cardChanged()` for the card. The end is reported even when it was sent
    before the client subscribed to the card, or when only
    `refreshDiscovery()` finds it. The read that looks for it after the
    subscription is asked again up to three times if it fails.
  - Qt client: `UiState::Resolving`, and `resolveCardState()` takes a fifth
    argument, `resolving`, with no default; a resolving card that is present
    is `Resolving` before any other rule. Every caller passes it.
  - A client or a PKCS#11 module built before this change, talking to an agent
    that exports cards early, sees a card that is still being recognised as
    one no plugin serves (about two seconds after insertion), and a module
    that is refused during that time may take the card for one without
    certificates until the card next changes. Both ship in the same release.

- **The background identity read waits for the user.** It starts only once
  the reader's queue has been empty for a full settle after the last
  operation that worked with the card; an operation answered without opening
  the card (a cache hit) does not move it. `CardSessionHolder::acquireCount()`
  is new: how many times the holder handed out a session.

- **A card served by several plugins is read through the first one that has
  data.** A listing of certificates, an operation with a key and a listing of
  PINs read the first plugin, in priority order, whose certificates (or, for
  PINs, whose PINs) are not empty, and no other. A listing of certificates
  reads no PIN at all. A card with one plugin is read as before.
  - A plugin after it is read only for an unblock the first one has not
    judged: the PIN is blocked, is no unblocking code, is offered no unblock,
    and how it is recovered is not known. Only that unblock, with its code
    and the way to recover the PIN, is taken from it, and it alone is carried
    out through it; the PIN or key record, and every other step, stay the
    first plugin's. A change, the activation of a transport PIN and the
    activation of a key are the first plugin's judgement, offered or not, and
    are never asked of another plugin. The unblock is taken only when the
    second plugin reads the PIN as the first does and knows how it is
    recovered; otherwise it is not offered. `ListCredentials`, `ManagePin`,
    `ActivateSigningKey` and the steps before a signature ask by one rule, so
    a step a listing offers is the step these carry out, through the same
    plugin.
  - The key a certificate is offered with is the first plugin's verdict
    alone.

- **A certificate whose key on the card does not match it is no longer
  offered for signing.** It is still listed, with `pairing` `keyMismatch` as
  the reason, and it is not `signingCapable`: a signature made with the card's
  key would not verify against that certificate. Earlier releases offered such
  a certificate for signing.

- **The Qt client addresses keys by their identity.**
  - `AgentCard::activateSigningKey(const QByteArray& keyIdentity)` replaces
    the form without an argument.
  - `ManagePinOptions::activateKey` is a `QByteArray` (the key identity)
    instead of a `bool`; it is sent only with `ActivatePin`, and only when it
    is not empty.
  - `CredentialRecord` loses `keyActivationPending`, `keyActivatable` and the
    key-activation guidance; that state is now on the key record. It gains
    `protects` and `unblockedBy`, and `PinResult` gains `pinStateAfter`.
  - New: `KeyInfo` (one key record, from `AgentOperation::keysResult()`,
    with `KeyAlgorithm` and `KeyProtection`),
    `CertificatePairing` with `CertificateInfo::pairing` and
    `CertificateInfo::keyIdentity`, `ErrorCode::KeyNotActive`, and
    `errorCodeSentence()` in `FailureCopy.h`, the general sentence a client
    shows for a code that has one.
  - Both transports read a result the same way: what one refuses as
    malformed, the other refuses whole too.

- **`Pkcs11Agent::AgentClient` has a new pure virtual,
  `closeInheritedTransport()`.** The PKCS#11 module calls it in a forked child
  so the child's copy of the parent's connection to the agent is closed. Every
  transport built on the installed `LibreSCRS/Agent/pkcs11/AgentClient.h` must
  implement it: close the inherited descriptor and nothing else (no lock, no
  free, no I/O; async-signal-safe), or leave it empty if the transport has no
  connection of its own.

- **A PIN's `pinId` is derived from the PIN's own identity on the card
  only.** `0x<ref>` for a card-wide PIN, `0x<ref>@app` for an application
  PIN, `0x<ref>@<path>` for a PIN of a DF, in lower-case hex. The PIN's kind
  is no longer part of it, so one PIN keeps one name whichever card module
  lists it. Clients treat it as opaque.

- **The client counts the agent reachable again when every announced quiesce
  has ended.** On both transports `AgentClient` takes the agent as unavailable
  from the first `AgentQuiesced` / `Quiesced` and available again when the
  matching `AgentResumed` / `Resumed` for every reason has arrived, without a
  manual retry; an end for a reason never announced changes nothing. The
  reasons held are forgotten when a probe finds the agent, when a connection
  is made or lost, and when the bus name appears or vanishes. On D-Bus a
  quiesce now makes the agent unavailable and terminalizes operations in
  flight, as it already did on the socket.

- **The watchdog starts at `Connecting` and covers the background read.** An
  operation stuck in opening the session is bounded like one stuck in
  reading, which is what lets the queue behind it be ended; the budget runs
  from `Connecting` to the first prompt (or to the end). The background
  identity read reports `Connecting` on its silent channel for the same
  reason. PKCS#11 operations stay without a watchdog (they may wait for a PIN
  in the prompt).

- **The installed agent doubles carry only what they speak.**
  `ClientQtTestSupport` no longer installs the client's transport seam,
  its wire conversions or its bus constants; besides the doubles it installs
  the D-Bus wire shapes alone (`AgentClientTestSupport/dbus/WireShapes.h`).
  Hosts that include `TestBus.h`, `FakeAgent.h` or `FakeSocketAgent.h` are
  unaffected.

- **A suite's private session bus starts nothing installed on the machine.**
  `libreagent_private_session_bus()` runs the bus from a configuration with
  no service directories, so a suite that starts the agent can no longer
  launch the real one; `SERVICE_DIR <dir>` names the one directory a suite
  puts its own activation files in.

- **The Qt client library exports only its API.** `liblibrescrs-agentclient-qt`
  no longer exports the Qt and standard-library template code it instantiates
  internally, nor its classes' private implementations; programs built
  against it are unaffected. Without the unique symbols those exports carried,
  a process that loads the library through a plugin can unload it again.

- **Test-only code left the agent's API.** `AllowAllAuthorizer` ships with
  the test support component (`LibreSCRS/AgentTestSupport/AllowAllAuthorizer.h`)
  instead of `backend/Authorizer.h`; `CredentialCache::hasCan`/`hasMrz` and
  `CardKeyTracker::currentKey`, which only tests called, are gone (`getCan`/
  `getMrz` answer the same question). The PKCS#11 facade's `publicKey()`
  returns `std::expected` over the agent's own RSA/EC key types instead of a
  structure carrying both families' fields at once.

- **A document signature reads the card's certificates once.** The agent
  chooses the signing key and hands it, with the certificates it read, to
  the middleware's signing service, which no longer reads the card a second
  time or chooses again by its own rule. A certificate the card lists without
  a key of its own is reported as no key found instead of reaching the
  signing service.

- **`LIBRESCRS_WERROR` replaces `LIBRESCRS_AGENT_WERROR`.** The option that
  turns warnings into errors has the name every LibreSCRS repository uses,
  and one CMake function gives every library here its warning flags.

- **An unknown pre-read unlock method now means "unlock required".**
  `preReadAuthFromToken()` returns `std::optional<PreReadAuth>`: a method
  this build does not name is `std::nullopt`, no longer `None`, and
  `preReadUnlockRequired()` gives the one answer every client should act on.
  The socket transport forwards such a method as an unknown token instead of
  `None`.

- **One log facade.** The agent core logs through LibreMiddleware's
  `LibreSCRS::log` (`<LibreSCRS/Logging.h>`); its own
  `LibreSCRS/Agent/backend/Logging.h` is gone. A host installs one sink and
  receives the middleware's and the agent's lines alike.

- **Every client operation now gives up on a silent agent by itself.** An
  `AgentOperation` that hears nothing from a working agent for
  `kLongOperationTimeoutMs` is cancelled at the agent and finishes with
  `CallError::Timeout`; the clock stops while a person is at the agent's
  prompt. `setStallBudget()` changes or turns off the bound. Before, each
  client had to run this timer itself, and those that did not stayed busy
  forever after a lost terminal signal.

- **The PKCS#11 module advertises `CKA_ALWAYS_AUTHENTICATE` per key, from the
  card,** instead of TRUE on every private key. The agent asks for the PIN
  again for every raw signature or decryption with a key the card marks,
  whatever the client does (document batch signing still asks once per
  batch), and every PIN prompt counts against the caller's prompt budget. A
  session the agent refuses as not logged in reads as public again.
  The `Certificates1` D-Bus result gained a trailing boolean.

- **The PKCS#11 module shows every certificate of the card.** A certificate
  whose key the module cannot serve -- one that offers no key, one the agent
  could not match to a key, an RSA-PSS key, a key of no known size -- is a
  `CKO_CERTIFICATE` alone, under the `CKA_ID` the agent gives it, instead of
  missing. Two certificates of one key give one key pair, which may do what
  either certificate lets it and is named after the first. The token label is
  unchanged. An application that signs through NSS now finds the issuing CA
  certificate on the token, so the signature's CMS carries the chain (the
  signer's certificate and its CA's) where it carried the signer's alone.

- **The PKCS#11 module reads `CKA_DERIVE` (and `CKM_ECDH1_DERIVE`) and
  `CKA_ALWAYS_AUTHENTICATE` from the listing's record of the key**, where
  RSA-PSS already came from, instead of from each certificate's entry. The
  key's type and size stay the certificate's.

- **An empty answer to a PIN, CAN, MRZ or PIN-change prompt is a dismissed
  prompt.** Nothing reaches the card; key activation used to send an empty
  VERIFY.

- **A PIN, CAN or MRZ window that closes without an answer during a raw
  signature, decryption or key agreement ends the request as `Cancelled`**
  (`CKR_FUNCTION_CANCELED` from the PKCS#11 module), whether you dismissed it
  or its time ran out. An expired PIN window, and a CAN or MRZ window closed
  either way, used to end as `CommunicationError` or `KeyNotFound`, which a
  client reads as a failed device: it reconnected, asked again, and the person
  who had walked away found one window after another. These three requests
  answer at once and have no separate name for an expired window; every other
  operation still reports one as `EntryExpired`. A prompter that fails, never
  answers or is too old to show the window ends the request as
  `CommunicationError` whichever of the three windows it was. On the CAN or
  MRZ window that used to be `KeyNotFound`, and where the PIN had already
  been verified the verification was dropped and a second window raised. A
  prompter that broke or never answered is not asked again by the same
  request.

- **A certificate's DER and public key are answered from the read that
  fetched the certificates.** The agent keeps the DER of every certificate a
  certificate read returned, for as long as the card stays inserted, and
  answers `GetCertDer` / `CertDer` and `PublicKey` from it at once, without
  the card and without waiting behind other work on the reader. Each such
  request used to read every certificate off the card again, behind whatever
  the reader was doing, and a client with a short deadline — a host
  publishing the card's identities right after insertion — gave up and left
  them unpublished. A certificate the read did not return still goes to the
  card as before.

- **Before a signature the card is asked about one key, not about all.** A
  signature, a batch and a raw PKCS#11 operation read the state of every key
  and every PIN of the card first, before each signature and under a login as
  well. They now read the key they use and its PIN
  (`CardPlugin::readKeyUse`), as fresh as before, which makes the wait before
  the PIN dialog and each signature of a login shorter on a card whose plugin
  offers that read. When it does not show the key ready for use, the whole
  card is read as before, in the same pass, so every step and every notice
  stays what it was.

- **Raw signature and decryption requests carry a required `mech`**; the agent
  runs exactly that mechanism, and checks it against the key, the input's
  length and a key agreement's peer point. A mismatch is refused with
  `InvalidRequest` before any PIN prompt. A refused request leaves the lease's
  verified state as it was; on a lease that has not asked for the PIN yet, it
  still counts against the caller's prompt budget. `CKA_ID` is the card's own
  key ID instead of a per-card counter. Every certificate's key type decides
  its PKCS#11 attributes and mechanisms; a key of another type (`OTHER`) is
  not published as a key by the PKCS#11 module (its certificate is, alone),
  while document signing through the agent is unchanged.

- **A certificate a card plugin lists under two different keys is refused as
  `KeyAmbiguous`** instead of signed with the first key found. Two plugins
  that expose the same certificate still sign with the first in priority
  order: they expose the same key. A raw PKCS#11 signature or decryption
  answers such a certificate with `KeyNotFound`, PKCS#11 having no answer for
  an ambiguous key.

- **A card no plugin serves is released right after the insertion probe**,
  instead of being held for the 45 s idle window, so another process can take
  the reader at once. The probe now tells a card it could not open from a card
  no plugin serves (`CardSessionHolder::fullResolution()` returns the
  `OpenError` for the first), and a host asks again only for the first.

- **Minimum CMake is now 3.28** (was 3.24), for
  `FetchContent_Declare(... EXCLUDE_FROM_ALL)` — which is what keeps the
  vendored QCBOR dependency's own install rules out of the installed
  tree. Consumers building against an older CMake must upgrade.
- **Dual-interface readers: the contact slot is kept powered while a card
  sits in it.** A dual-interface card in the contact slot of a reader such as
  the OMNIKEY 5422 couples weakly to the reader's contactless coupler, so the
  contactless slot reported it as an endless insert/remove flap (reader LED
  never at rest, a full card probe per flap). The agent now keeps that contact
  slot's one session open while a card it serves is present. After 45 s idle
  the session is emptied of every secret — what the card plugins held for it,
  the cached PACE secrets, the secure channel — and kept only to hold the card
  powered; the next operation reuses it. No second connection is opened on a
  reader, so nothing lives longer in memory than it did before.
  Consequence: a PC/SC client that asks for EXCLUSIVE access to that contact
  slot (GnuPG's scdaemon does by default) is refused while the card is
  present; SHARED clients, including OpenSC tools, are unaffected. On such a
  slot, and for cards whose PIN state is not bound to a secure channel, the
  card's own verified state survives the 45 s idle window, so within a
  PKCS#11 login a signature after a longer pause no longer re-prompts before
  the login's own idle limit; that on-card state is visible to any other local
  shared PC/SC client while the card stays powered.

### Fixed

- **A batch of documents no longer times out because of its length.** One
  deadline, started when the PIN was entered, covered every document of a
  batch, and the Qt client gave up on a batch it heard nothing from, so a long
  batch, or one with a slow timestamp server, was cut off part-way. Each
  document now has the deadline of a single signature and is reported to the
  client when it starts; one that hangs still ends the batch.

- **The Qt client no longer gives up before the agent does.** It cancelled an
  operation after 35 s without a report, while the agent allows 60 s, so a
  B-LT or B-LTA signature waiting for a slow timestamp or revocation server
  was cut off although the agent was still working. The client now waits 75 s
  (`kLongOperationTimeoutMs`), and an operation that takes too long ends with
  the agent's own answer.

- **A signature is timed after the CAN too.** Once the holder had entered the
  CAN or the MRZ, opening the channel and reading the card ran with no deadline
  until the PIN was entered, so a card that stopped answering there held its
  reader.

- **A reader no longer reads empty with a card in it.** The Qt client learns a
  new reader from one D-Bus signal and its card from the next. A card told
  before the client had subscribed to the reader was missed until the reader's
  next change. The client now reads a reader's properties once more after
  subscribing, and reports a change only when that read brings one.

- **A PKCS#11 object handle stays with its object, and is never given to
  another.** A handle was the object's place in the card's listing, so the
  same card listed in another order, or another card in the same reader, gave
  a handle a caller held to a different object. A handle now names one object
  for as long as its token stays in the reader, across `C_Finalize` and
  `C_Initialize` too; a token that names no serial gets new handles on every
  refresh.

- **Taking a card out closes its PKCS#11 sessions** (`CKR_SESSION_HANDLE_INVALID`
  from then on), as PKCS#11 has it for a removed token; so does another card
  seated in its place. Before, a session outlived its card and went on with
  the next one.

- **No `CKA_ID` names two things a loader would pair.** A loader such as NSS
  pairs a certificate with a key by `CKA_ID`. Two keys a card gives one iD of
  its own now get one the agent computes from each public key, and the
  PKCS#11 module exposes no two keys under one `CKA_ID`, and no certificate
  without a key under a key's `CKA_ID`.

- **A per-operation PIN confirmation no longer drops the PIN confirmations of
  the login.** `C_Login(CKU_CONTEXT_SPECIFIC)` asked the agent for a new lease
  each time, so signing with the signing key cost the confirmation of the
  user PIN. While the agent still holds the lease it is now kept; the agent
  still asks the PIN for every use of a key whose card requires it.

- **The PKCS#11 module no longer crashes an application that shuts it down
  while exiting.** An application that closes its crypto library from an exit
  handler (`pdfsig` does) reached the module after the module's own state was
  gone. The module now lets go in an orderly way when the process exits.
  After that every supported function answers `CKR_CRYPTOKI_NOT_INITIALIZED`,
  except `C_Initialize`, which fails with `CKR_FUNCTION_FAILED`, and
  `C_GetFunctionList`, which still answers. Once initialized, the module stays
  loaded for the life of the process.

- **An application that exits during a call to the PKCS#11 module waits for
  it.** If one thread is inside a call to the agent when the application
  exits, the module waits for the calls already under way instead of crashing:
  up to 30 seconds in total, whatever the calls are and however many. A call
  still running after that is left to finish on its own, and from then on
  the module answers as it does after any exit: `CKR_CRYPTOKI_NOT_INITIALIZED`
  from every supported function but `C_Initialize` (`CKR_FUNCTION_FAILED`) and
  `C_GetFunctionList`. The bound is on the module's own wait: an application
  that calls `C_Finalize` itself from an exit handler registered after
  `C_Initialize` waits as `C_Finalize` always has, without the module's 30 s
  bound. No call to the agent starts once the process is exiting: a
  signature, decryption, key agreement, login, or a slot or token query (the
  slot list, slot, token and mechanism information, opening a session) is
  refused with `CKR_CRYPTOKI_NOT_INITIALIZED`. A read of card data fails with
  `CKR_DEVICE_REMOVED` unless the module itself already holds the value: a
  certificate it has read is still served, but a public key is not, even one
  read before, and a search that has to read one fails the same way.
  Known limitation: a child process forked while its parent is exiting must
  leave with `_exit()` or `exec`. On glibc 2.41 and later `exit()` never
  returns in such a child, because the C library's exit lock is inherited
  locked; the module cannot undo that, and its wait at exit makes the window
  as long as that wait.

- **A forked child starts with the PKCS#11 module uninitialized.** Until its
  own `C_Initialize` every call answers `CKR_CRYPTOKI_NOT_INITIALIZED`, and it
  no longer shares the parent's connection to the agent.

- **A PKCS#11 object search compares every attribute it is given.** A search
  by an attribute the module did not compare — a certificate's `CKA_VALUE`, a
  label, a usage flag — returned every object of the class, so an application
  could pick the wrong certificate and, through it, the wrong key. An object
  now matches only when each attribute of the template equals what
  `C_GetAttributeValue` returns for it; an attribute it does not have matches
  nothing.

- **A PKCS#11 object search that cannot read an object fails instead of
  finding nothing.** When the agent or the card cannot be reached while a
  search is comparing a value that has to be read (a certificate's DER or
  names, a public key's modulus or point), `C_FindObjectsInit` returns the
  device or token error of that read (`CKR_DEVICE_ERROR`,
  `CKR_DEVICE_REMOVED`, `CKR_TOKEN_NOT_PRESENT`) and starts no search. An
  object that can never be read still matches nothing and does not stop the
  search.

- **A public key's attributes report an unreachable agent as a device
  error.** `C_GetAttributeValue` for `CKA_MODULUS`, `CKA_PUBLIC_EXPONENT` or
  `CKA_EC_POINT` answered `CKR_ATTRIBUTE_TYPE_INVALID` while the agent or the
  card could not be reached, as if the key had no such attribute. It now
  answers what a certificate's value does: `CKR_DEVICE_ERROR`,
  `CKR_DEVICE_REMOVED`, or `CKR_TOKEN_NOT_PRESENT` for a card the agent no
  longer knows.

- **A request queued behind an access-number window of the same card gets that
  window's answer.** Cancelling the window, or letting it expire, ends the
  queued request the same way instead of opening a second window; an access
  number entered in it still serves the queued request.

- **A client that opens a card while its identity is still being read in the
  background now sees the data as it is read instead of an empty screen until
  the end**, and the card is read once.

- **A queued operation is no longer given up as "the agent does not answer".**
  The client's stall timer stops while an operation is `Queued` and starts
  again with the next phase; an agent that reports nothing at all is still
  given up on. On D-Bus a phase the agent reported before the client
  subscribed is read back with the same state read that recovers a missed
  finish, and reaches `phaseChanged` (this also covers `AwaitingConsent`,
  whose missed signal left the timer running during a prompt).

- **The wait in the queue can always be ended.** Cancelling an operation that
  still waits takes it out of the reader's queue and ends it as `Cancelled`
  at once, even when the operation ahead is stuck. When the agent's watchdog
  has given up on the operation that holds a reader and it still does not
  return, the `Queued` operations behind it end as `WatchdogTimeout` (one
  check a second, two in a row; other readers are not touched). Removing the
  card ends the waiting on that reader too: the running operation is
  cancelled, which dismisses a prompt it waits on, and the `Queued` ones end
  as `CardRemoved`; internal probes stay queued. System sleep does not.

- **After the system sleeps, a supported card is no longer reported as
  unsupported.** The agent used to reuse, or reopen just before the system
  powered down, the connection it held to a contact card, and that connection
  was dead on wake. It now holds nothing while asleep and starts from a fresh
  connection after wake; the hold comes back on a later idle sweep, never in
  the first moments of wake.

- **Nothing is cached for a card after it has been removed.** A read that
  finished just after its card was taken out could still store the card's
  identity or certificates. Removal now retires the card's key in the read
  cache, and a later write under it is dropped and wiped.

- **A read served from the cache is logged like a read of the card.** The
  identity and photo requests answered from the read cache now write the same
  audit line as a card read (requester, reader, card), marked `(cache)`, so
  the log still tells who read the personal data.

- **A second "start the agent" while one is starting asks for nothing.**
  Starting the agent waits in a local event loop, so a second click, a timer
  or a settings read can arrive inside it. Such a call now starts nothing
  and `requestAgentStart()` answers `Requested`; the start in flight reports
  how it ended.

- **"Start service" and "Refresh" can no longer delete the button under its
  own click.** Both wait on the agent in local event loops, and a view swapped
  inside one of them (the agent came up, a card was inserted) was deleted in
  the next one, while the button's click handler was still running.
  `requestAgentStartLater()` (its result arrives as `agentStartFinished()`)
  and `refreshDiscoveryLater()` do the same from the event loop once the
  handler has returned; a control the outcome may replace calls those.

- **An idle card that ran secure messaging is no longer kept powered
  mid-session.** Keeping a reader's connection for the next operation
  cleared only the agent's side of a PACE/BAC channel while the chip still
  expected protected commands; such a session is now closed, and the next
  operation starts from a fresh connection. A card whose plugin probe failed
  once is also probed again on the next attempt instead of being served
  with no plugin.

- **A slow answer from the agent no longer freezes every PKCS#11 call in the
  browser.** Refreshing the slot list held the module's lock across the round
  trip to the agent, so while the agent read a card for one thread, every
  other thread's call waited too. The refresh now runs unlocked and publishes
  its result under the lock.

- **A large request to the macOS agent no longer reads as a dead agent.** The
  Qt client's socket is non-blocking for its reader, and a request bigger than
  the socket buffer while the agent was busy failed on the first full buffer
  and dropped the connection. Sends now wait for room, within the call's own
  time budget.

- **On Linux, a desktop client could not start the agent.** The agent is a
  session service started on demand, but the Qt client only ever asked whether
  it was already running, so after a fresh login every client reported the
  service as unavailable and "try again" could never succeed. Retrying,
  opening the settings, fetching a certificate or asking for a layout preview
  now start an installed agent first; merely constructing a client does not.
  `AgentClient::requestAgentStart()` starts it explicitly (on macOS by
  launching the LibreMac host in the background), and `configChanged` with an
  empty key tells a client holding settings to read them again once the agent
  is up.

- **Firefox stopped completing TLS client authentication once the agent's
  login had idled out, until the PKCS#11 module was reloaded.** The module kept
  the login per session: when a signature came back "not logged in", only the
  signing session went public, while the session Firefox asks on still read as
  logged in, so Firefox never asked for the PIN again. A login now covers every
  session of the token (PKCS#11 v2.40 section 5.6), and `C_GetSessionInfo` asks
  the agent, at most once a second and never waiting behind a PIN prompt,
  whether the login still holds, so Firefox asks for the PIN before the
  signature instead of failing it.

- **Firefox showed the PKCS#11 tokens as uninitialized and would not log in.** The
  token info now reports the user PIN as initialized.

- **A refused handshake no longer leaves the client unable to reconnect for the
  rest of the process.** The socket stayed open after the agent refused the
  handshake, so every later attempt failed on it; it is now closed.

- **The PKCS#11 module's agent socket is no longer inherited by a child of
  the process that loaded it**, so a spawned helper cannot keep alive a
  connection that holds the loader's lease. A peer check that throws now
  counts as a refusal instead of leaking the socket.

- **Two cards seated at once now show up as two PKCS#11 tokens.** Every token
  was labelled "LibreSCRS Token" with an empty serial number, so a loader such
  as Firefox could not tell one from the other. The label is now the holder
  named by the card's signing certificate, or the reader's name for a card
  whose certificate names no holder; the serial number is the agent's
  per-insertion handle for the card. A label longer than the 32-byte field is
  cut where a character starts, never inside one.

- **A PKCS#11 slot is described by its reader's name**, not by the agent's
  internal handle for the reader (`obj/1`).

### Security

- **The Qt client on macOS checks who serves the agent socket.** Before the
  first byte is sent it now requires the process behind `agent.sock` to be the
  agent (its signing identifier, the App Group and, in a team-signed build,
  the designated requirement), the same check the Swift clients and the
  PKCS#11 module make; anything else reads as no agent. The socket path no
  longer comes from `LIBRESCRS_AGENT_SOCK` or `$HOME`, both of which any
  process running as the user can set for every other one; the home directory
  is the one the password database records. The check itself now lives in the
  wire library (`wire/darwin/PeerCodeSigning.h`) and the container rule in
  `wire/SocketLocation.h`, so every end uses one copy.

- **Secrets never outlive the card.** The credential cache holds no
  PIN by construction, and both the read cache and credential cache are
  scrubbed the moment the card is removed. Collected secrets use
  cleansing storage that zeroizes on drop, and cached read data is
  zeroized on drop as well.
- **Bounded, rate-limited operation scheduling** with watchdog-driven
  cancellation and a per-reader backlog cap, so a misbehaving or
  hostile client cannot exhaust the agent.
- **Exclusive card-access arbitration** between the agent's own flows
  and external PKCS#11 clients via the lease/broker model, with the
  first PKCS#11 cold-lease PIN prompt rate-limited.
- **A decrypted block and a derived secret are wiped from every copy the
  agent and the PKCS#11 module hold**, on every way out an exception included:
  the plugin's buffer, the agent's result (also when the agent shuts down
  mid-operation), the broker's copy once the reply has its own, the module's
  received frame and decoded reply, and a derived key's value when the key is
  destroyed.
- **Encoding a floating-point value no longer runs into undefined behaviour in
  the CBOR library's shortest-form reduction.** QCBOR shifted by an
  out-of-range amount for most values that do not shorten (0.1 among them),
  and the decoder's canonical re-encode reached that from any peer's request.
  The encoder now picks the width up front for exactly those values; the
  bytes on the wire are unchanged.

### Packaging

- **The Qt client's agent doubles are no longer packaged.** No package ships
  `ClientQtTestSupport` (the in-process fake agents for testing a desktop
  client) any more; it stays a build option for development trees. The Qt
  client's packages therefore no longer depend on the agent core, and the
  shared library no longer exports a way to construct a client over a
  substituted transport: that test seam now exists only in this
  repository's own test build.

- **This release is 5.0.0, and the Qt client library's soname moves with
  it** — `liblibrescrs-agentclient-qt.so.5`, out of a file named
  `.so.5.0.0`. The number is declared once: the version file feeds the
  project version, and the soname is that version's major. Consequences
  worth knowing before you upgrade — a distribution package that carries
  the number in its name changes name; an already-linked consumer has to
  be rebuilt; and a `find_package(LibreAgent 4.2 ...)` floor no longer
  resolves this package at all, because the exported package declares
  same-major compatibility. Raise such a floor to `5.0`.
- **Installed CONFIG package** with five components — `Core`, `Wire`,
  `ClientQt`, `Pkcs11Facade` and `Pkcs11SocketClient`. Ask for what you
  need and nothing else:

  ```cmake
  find_package(LibreAgent 5.0 REQUIRED CONFIG COMPONENTS ClientQt)
  target_link_libraries(my_gui PRIVATE LibreAgent::ClientQt)
  ```

  Each component re-exposes only its own dependencies — `Core` brings
  LibreMiddleware and OpenSSL, `ClientQt` brings Qt6::Core, `Wire`
  brings nothing — so a Qt client never has to discover LibreMiddleware
  and a platform host never has to discover Qt. Naming components is the
  supported spelling; a componentless `find_package` still resolves, but
  it probes for every component that happens to be installed and so
  drags in dependencies the caller may not want.
- **Export gates.** `check-clientqt-exports.sh`, `check-wire-exports.sh` and
  `check-vendored-exports.sh` hold that the Qt client library exports only its
  API: no symbol of the wire library and none of the vendored CBOR library it
  folds in.
