# CLAUDE.md

Guidance for Claude Code working in this repository.

## What this is

An Android client for a `pass` / gopass password store kept in Git. It clones over SSH, decrypts with OpenPGP (PGPainless), and commits and pushes edits. It targets one phone (Galaxy S25 Ultra, Android 17) and uses `minSdk` 34 on purpose: the credential provider API arrived in Android 14 and is the reason this app exists.

The build setup is copied from [notes-droid](https://github.com/parham-alvani/notes-droid); its CLAUDE.md explains the toolchain traps (JDK 17 only, AGP 9 built-in Kotlin, never apply `org.jetbrains.kotlin.android`). They all apply here.

## Name and brand

The repository is `elpasaporte/pasaporte-android`, and on the phone the app is "Pasaporte". The `applicationId` stays `me.parham1995.passwords`, and so do the Kotlin packages and the class names (`PasswordsApplication`, `PasswordsTheme`): a new `applicationId` is a new app to Android, and installed copies would not update. The launcher icon is the El Pasaporte logo (`brand/logo.svg` in `elpasaporte/.github`) as vector drawables, and the colour scheme in `ui/theme/Theme.kt` is the brand's, not Material You's.

## Commands — always `just`

```bash
just doctor    # confirm the toolchain is usable
just ci        # ktlint, android lint, tests, debug build
just test      # unit tests (JVM + Robolectric)
just vectors <formato checkout or commit>  # update the shared passkey vectors
just fmt       # ktlint format
just install   # debug build onto the connected device
just verify-apk
```

## Modules

```text
core/store/    kotlin("jvm")     pass file format, .gpg-id and .age-recipients (StoreFormat), TOTP, search, generators, reloj's payload -- NO Android
core/crypto/   kotlin("jvm")     PGPainless: encrypt, decrypt, key reading, .gpg-id matching -- NO Android; AgeCrypto (kage) for gopass age stores
core/passkey/  kotlin("jvm")     gopass passkeys: the passkey line, keys, CBOR/COSE, WebAuthn ceremonies -- NO Android
core/data/     android-library   git (JGit + sshd), Keystore sealing, key ring, settings, repository
autofill-parser/ android-library Password Store's form parser, VENDORED UNCHANGED -- do not edit, copy upstream over it
app/           application       Compose UI, unlock flow, autofill + Credential Manager, DI wiring
```

Keep Android out of the three JVM modules. Their tests run in seconds, and anything that touches the store format or the cryptography belongs there.

## Rules that matter

- **Never encrypt for fewer recipients than `.gpg-id` names.** `PasswordRepository.recipientsFor` refuses with `MissingRecipients`; do not add a fallback that encrypts for "whoever we have a key for". That silently locks other people out of a shared folder.
- **An age store is one recipient kind.** gopass's age backend (`.age` files, `.age-recipients`) is detected by `StoreFormat`. `AgeCrypto` refuses a recipient it cannot encrypt for (a plugin's `age1tag1…`, an SSH key) with `UnsupportedRecipient`, and a mix of post-quantum (`age1pq1…`) and X25519 recipients with `MixedRecipients`, as age refuses it. The phone's identity is post-quantum, made on the phone by `Unlocker.newAgeIdentity` and sealed by its own biometric key (`KeystoreBox.ageIdentity`, never the passphrase key); it is never typed, imported or exported. Recipients of an age store are changed with gopass on a desktop; `setRecipients` refuses.
- **Parsing an entry and formatting it again must round-trip** (`PassEntryTest`). A phone edit must not rewrite the shape of a file made on the desktop.
- **Commit messages follow gopass's own wording**, so `gopass history` and `git log` read the same whichever device made the change; the store's history is mostly gopass's. They all come from `CommitMessages` in `core/data`; never write a commit string anywhere else. A write is `Save secret <name>: <reason>`: `Insert user supplied password` (new, typed), `Generate Password` (new, generated), `Edit with pasaporte-android` (edit), `Create new entry` (wizard), `Move from <from> to <to>` (rename, named by the new place). A passkey added or its counter moved is `Save secret: <name>` (gopass's passkey store writes with no message). Delete is `Remove <name> from store.`; recipients are `Add Recipient <fingerprint>` / `Remove Recipient <fingerprint>`, plus `Update exported Public Keys` when `.public-keys` changes.
- **`.gpg-id` is written the way gopass writes it.** Comments and the order of kept ids stay; new recipients are full upper-case fingerprints, and exported keys are `.public-keys/<fingerprint>`.
- **Re-encryption is all or nothing.** `setRecipients` encrypts everything in memory before writing, and puts files back from git if a write or the commit fails. A half re-encrypted tree breaks the next pull.
- **A failed push is not a failed save.** The commit stays, `syncStatus` says so, and `SyncWorker` (WorkManager, unique, network-bound, exponential backoff) pulls with rebase and pushes. The desktop's gopass pushes after every change, so a rejected push is the normal case.
- **The SSH key is sealed** by the at-rest Keystore key and handed to sshd from memory; there is no plaintext identity file. An old plaintext key is sealed and deleted on first use.
- **Full clone, never shallow.** GitHub refuses pushes from a shallow clone.
- **Secrets as `CharArray`, wiped after use.** Do not turn a passphrase into a `String` outside the UI text field.
- **The biometric key is TEE, not StrongBox.** Per-use biometric keys in StrongBox are where the firmware bugs Password Store hit live (its issue #206). The at-rest key tries StrongBox and self-tests it.
- **No test touches a real store.** `.gitignore` refuses `*.gpg` and `*.asc` outside test resources; tests generate their own keys with PGPainless.

## Autofill: two services, on purpose

`autofill/PasswordsAutofillService` (classic autofill) and `credman/PasswordsCredentialService` (Credential Manager, passwords and passkeys; passkeys through `PasskeyActivity`) both ship. Chrome's "Autofill using another service" refuses the platform's credential autofill bridge (`AutofillManager isn't available` in its log), so a Credential Manager provider alone fills nothing in the browser. Do not remove the classic service on the theory that the bridge covers it. Both match entries with `CredentialMatcher` from names only, and both unlock through the shared `CredentialViewModel`.

The suggestion icon is `ic_autofill_key`, a plain vector: an adaptive launcher icon draws as a blank square in the keyboard's inline chips.

## Passkeys

`core/passkey` is a port of gopass 1.17.6's `pkg/passkey`, and must stay byte-compatible with it: a passkey is one `passkey: <json>` line (schema `v` 1, gopass's member order, PKCS#8 keys in Go's encoding) in `passkeys/<rp-id>/<account>`; passkeys are also read from any other folder named `passkeys`; the AAGUID, flags (BE and BS always), `none` attestation and client data are gopass's. `GopassInteropTest` checks this against `core/passkey/src/test/resources/gopass-1.17.8.json`, a pinned copy of the shared vectors of [formato](https://github.com/elpasaporte/formato), which gopass's own Go code made: lines, PKCS#8 keys, secrets, authenticator data, signatures and both ceremonies' options and responses. `VECTORS_REF` beside it names the formato commit. Never edit either by hand: `just vectors <formato checkout>` copies the file as committed at the checkout's HEAD, `just vectors <commit>` downloads it from GitHub at that full commit hash, and both write `VECTORS_REF`. CI downloads formato's file at `VECTORS_REF` and fails on a difference, so push the formato commit before the copy.

- A line is only ever appended (`PasskeyLines.append`), or replaced to move a counting passkey's `signCount`; the rest of the entry is not touched, and members gopass may add later are kept. YAML entries get no passkey: gopass has none there.
- The counter stays 0 for synced passkeys; a passkey with `signCount > 0` (gopass's opt-in `passkey.signcount`) is advanced and committed before it signs.
- A browser on the privileged lists gives the origin and its own client data hash, which is what gets signed; any other app is `android:apk-key-hash:<sha256 of its certificate>` with its package name in the client data, and the site checks that. There is no Digital Asset Links lookup.
- `RpIds.resolve` checks a page's RP ID against its origin with `CredentialMatcher.registrable`'s short suffix list; the browser has already checked it against the full public-suffix list.
- Every use is user-verified (UV): the unlock asks for a fingerprint or the passphrase, else `verifyUser` asks for a fingerprint or the screen lock. Do not report UV without one of them.
- Password autofill skips passkey entries (`CredentialMatcher` filters `PasskeyNames.isPasskeyName`), and `passkey` is a secret field, masked like a password.
- BouncyCastle's lightweight API, not the JCA: Android's "BC" provider is cut down. `bcprov-jdk18on` is pinned to the version PGPainless brings.

## Passphrases

`PassphraseGenerator` in `core/store` draws words from the EFF large word list with `SecureRandom.nextInt(bound)`, which has no modulo bias. The list is `core/store/src/main/resources/me/parham1995/passwords/store/eff_large_wordlist.txt`, verbatim from <https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt> with its dice numbers, and byte-identical to the copy goxkcdpwgen embeds for gopass's `--xkcd`. `PassphraseGeneratorTest` pins its SHA-256 (`addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e`), and `.gitattributes` keeps git off its line endings; never edit it. It is read by its absolute class-path name, since R8 may move the class, and `just verify-apk` checks that the release APK carries it.

- The default is six words joined by `-`. Some words of the list hold a hyphen themselves (`drop-down`, `t-shirt`), so never split a passphrase on the separator to count its words.
- `Settings.generatePassphrase` is the last choice made on the edit screen or in the wizard, and the next Generate follows it. Switching makes again only a password the generator made and nobody changed.
- A wizard attribute with a `charset` never gets a passphrase: the template says what to draw from.
- A passphrase saved unchanged is generated, as a password is: `Generate Password` for a new entry, `Answer.Generated` in the wizard.

## gopass create and passwordless entries

`feature/create` is the new-entry flow: the list's add button opens a choice of `gopass create` templates (`CreateWizard.load` via `PasswordRepository.createTemplates`: the store's `.gopass/create` files, or gopass's defaults when none read -- never written to the store) or the plain `EditScreen` form. `WizardForm` maps what was typed to `CreateWizard.Answer`s and is tested on the JVM; the entry is saved with `saveText` and `CommitMessages.create`.

An entry is passwordless when its password is empty and it has a `login-method` field (`PassEntry.isPasswordless`; labels from `LoginMethods`). It shows "Sign in with <provider>", is not scored by the health check, and fills only the username. Suggestions are built from names, so the provider label and the Credential Manager skip rely on `PasswordRepository.loginMethods`, an in-memory map of passwordless entries decrypted since start; it is never persisted. A `PasswordCredential` cannot carry an empty password, so a passwordless entry chosen in the sign-in sheet answers with an error.

## Share links

`ShareRepository` makes links for a static "share" page on GitHub Pages, and must stay byte-compatible with it: standard age v1 binary, X25519 only (never `age -p`), to a fresh identity per share (`AgeShare`, on kage); the file goes to `<prefix><id>.age` with `<id>` 16 random bytes in lower-case hex; commits read `share: add <id>` and `share: revoke <id>`; the link is `<base>#<id>.<AGE-SECRET-KEY-1…>` with the key in upper case, which is the pattern the page's `app.js` accepts.

Where the page lives is settings only (address, `owner/name`, branch, folder) with empty defaults; never build in an organisation, repository or URL. The GitHub token is sealed with the at-rest `SecretBox` and never shown back or logged. The phone keeps a list of the shares it made for revoking, but never a link's key: a link is shown once, when it is made.

kage depends on `bcprov-jdk15to18`; PGPainless brings `bcprov-jdk18on`. The jdk15to18 artifact is excluded wherever kage is added, so only one BouncyCastle is on the classpath; two fail Android's duplicate-class check.

## The watch (reloj)

[reloj](https://github.com/elpasaporte/reloj) is a Wear OS app that shows TOTP codes; this app is its only sender. Its [`docs/protocol.md`](https://github.com/elpasaporte/reloj/blob/main/docs/protocol.md) is the contract, and `core/store`'s `store/reloj/Accounts.kt` is a copy of reloj's `Accounts.kt` (`Protocol`, `Account`, `AccountsPayload`); change both repositories together. `AccountsPayloadTest` carries reloj's own vectors unchanged, so the bytes must stay the same.

- The choice is `Settings.watchEntries`, names only, in the order the watch shows them. Never store a URI or anything else read from an entry.
- `WatchViewModel` decrypts only the picked entries, at the user's send, and wipes the payload bytes once sent (the decrypted strings cannot be wiped). An entry whose URI reloj would refuse (`Account.of` returns null; reloj is stricter than `Totp.parse`) is left out and named: the watch drops the whole list for one bad URI. An entry the key cannot decrypt is left out and named apart, and a picked name that no longer exists (renamed or deleted by a sync) is unpicked. `send()` reads the choice from `SettingsStore`, never from the `picked` flow, whose empty first value would clear the watch.
- `WatchLink` sends with `MessageClient` to the nearby `reloj_watch` nodes only: a watch that is not nearby is reached through Google's cloud, and the payload holds TOTP secrets. Never `DataClient`: a data item is kept and synced by Play services outside the app's sealed storage.
- `WatchRequestService` hears `/reloj/v1/request` and only posts a notification (`WatchNotifications`); `WatchSelection` does the same when an edit or delete touches a picked entry, and follows a rename. Only edits on the phone do this: a change that arrives with a sync posts nothing. Nothing decrypts without the user.
- `MainActivity` is `singleTop`, so a tap on the notification reaches `onNewIntent` and keeps the screens open behind it; it counts the taps, and `PasswordsNavHost` opens the watch screen once for each.
- `reloj_phone` is in `res/values/wear.xml`. `res/raw/keep.xml` keeps it in the release build: the resource shrinker drops it otherwise, and a `tools:keep` in `wear.xml` itself is ignored.
- The Data Layer delivers only between apps with the same id and signing key, so reloj uses this app's id and its release must be signed with this app's key.

## Releases and Google Play

`just bump X.Y.Z`, commit `chore: release X.Y.Z`, tag `vX.Y.Z`. The release workflow publishes `pasaporte-X.Y.Z.apk` and `pasaporte-X.Y.Z.aab`, and refuses an APK or a bundle whose certificate is not the one it pins. A build job without the key makes the files, a second job with only the SDK's tools signs them, and a third publishes.

The release key was made on 2026-12-29, after the first one leaked. `signing/pasaporte.lineage` is the first key's public statement that the new key follows it: Android takes the update over a release up to 0.5.2 in place, and then refuses the first key. Never sign with the first key again, and never change the lineage. reloj signs with the same key and the same lineage, and tienda allows only this key.

Google Play takes the bundle. Google makes and keeps the key that signs Play installs, and the release key is only the upload key there. So a Play install and a GitHub or F-Droid install cannot update each other, and the phone and the watch must get their apps from the same place: the Data Layer drops messages between apps signed with different keys. reloj goes to Play as the Wear OS form factor of this same listing. The listing's texts are `fastlane/metadata/android/en-US/` (title at most 30 characters, short description at most 80).

## Tests

Robolectric runs against SDK 34 (`core/data/src/test/resources/robolectric.properties`): it needs Java 21 to sandbox SDK 37 and the build is pinned to 17. There is no AndroidKeyStore under Robolectric, so code that seals things takes a `SecretBox` and tests pass a clear one.

## Public-repo hygiene

This repository is public; the store it reads is private. Never commit a key, an entry, a real `.gpg-id`, a remote URL, or a log from a real sync.
