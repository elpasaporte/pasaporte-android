# Features

Everything Pasaporte does, in detail. The [README](../README.md) has the short list.

- **Autofill everywhere** — a classic autofill service for Chrome and apps, and a Credential Manager provider for Android's own sign-in sheet; suggestions appear in the keyboard, each stays locked until a fingerprint opens just that entry, and a login typed into a form can be saved as a new entry
- **Passkeys, shared with gopass** — sign in with the passkeys gopass 1.17.6 or later keeps in `passkeys/<site>/<account>`, and save new ones there in the same format, so a passkey made on the phone works on the desktop after the next sync and the reverse; ES256, EdDSA and RS256, verified by a fingerprint or the screen lock at every use
- **Matching by name, nothing decrypted** — a site matches the folder named after its domain (`work/github.com/me` fills on `github.com` and its subdomains), an app through its package read as a reversed domain; lookalikes such as `evilgithub.com` match nothing, and a browser is only believed about the page when it is a known, correctly signed browser
- **Folders and icons** — browse the store as folders; top-level folders carry Lucide icons kept in `.icons.json`, which gopass ignores
- **One-off share links** — share an entry's password or the whole entry as a link to a static [age](https://age-encryption.org) share page on GitHub Pages: it is encrypted on the phone to a fresh key that travels only in the link's `#` fragment, pushed with a fine-grained token, and expires after 7 days or when revoked; the page, its repository and the token are settings, empty until you fill them in
- **Wi-Fi as a QR code** — entries under `wifi/` (or with an `ssid` field) show a code a guest's camera joins from
- **Password health** — weak (zxcvbn), reused and years-old passwords, plus an opt-in breach check that sends Have I Been Pwned only the first 5 characters of each password's SHA-1
- **History** — every version of an entry from git, and restoring one as a new commit
- **Files** — certificates, keys and VPN profiles open as files with copy and save-as; any file can be added, as text or as a gopass attachment
- **gopass templates** — a folder's `.pass-template` shapes new entries in it, as `gopass generate` does
- **`gopass create` wizards** — a new entry can start from the store's `.gopass/create` templates, or gopass's own (website login, PIN, SSO / passwordless login) when it has none; the name is built from the answers as gopass builds it, and taken names ask before overwriting
- **SSO and social logins** — an entry with no password and a `login-method` (Google, Apple, GitHub, Microsoft, SSO, magic link) shows "Sign in with Google" instead of a password, fills only the username, and is left out of the health check
- **Sync status** — changes waiting to be pushed, a failed push or a conflict show at the top of the list, with a retry
- **Recipients** — see who a `.gpg-id` names and re-encrypt a folder or the whole store for a new set, as one commit
- **Compatible with `pass` and gopass** — the first line is the password; `key: value` lines, gopass's YAML body and `otpauth://` URIs are understood; files are written back in the same shape they were read in
- **Every recipient, every time** — an entry is encrypted for everyone in the nearest `.gpg-id`, using imported keys and gopass's exported `.public-keys`; a save that would leave a recipient out is refused instead
- **Git over SSH** — the deploy key is generated on the phone and never leaves it; GitHub's host keys are pinned; pulls rebase, so history stays a straight line; an edit made offline is committed and pushed with the next sync
- **Fingerprint unlock** — the OpenPGP passphrase is sealed by an AndroidKeyStore key that only a strong biometric can use, for one operation at a time, and that Android destroys when a new fingerprint is enrolled
- **gopass age stores** — a store made with `gopass init --crypto age` opens with an age identity made on the phone (post-quantum ML-KEM-768 + X25519) and sealed by a fingerprint key, so it never leaves the phone and is never typed; Settings shows its recipient to add to `.age-recipients` on a desktop, and one fingerprint covers the time set for remembering a passphrase
- **StrongBox when it works** — the at-rest key goes into the phone's separate security chip (Knox Vault on a Galaxy) after a round-trip self-test, and falls back to the TEE on firmware that cannot use it
- **Keys sealed at rest** — imported OpenPGP keys are wrapped by a hardware key, so a copy of the app's files is useless off the phone; there is no backup of any kind
- **One-time codes** — TOTP (RFC 6238) with a live countdown
- **Codes on the watch** — pick entries in **Settings → Watch** and their TOTP codes show on a Wear OS watch with [reloj](https://github.com/elpasaporte/reloj); only the `otpauth://` URIs you picked are sent, as one Data Layer message when you send, and the phone keeps just the names; only to a watch that is nearby, never through Google's cloud; when the watch asks for its codes or a picked entry changes on the phone, a notification asks you to unlock and send instead of decrypting on its own
- **Careful clipboard** — copies are marked sensitive so the keyboard and the system preview do not show them, and are cleared after a timeout unless something else was copied since
- **Fuzzy search** over the whole store, ranked like a fuzzy finder
- **Password generator** that guarantees every requested character class
- **Passphrases** — Generate can make a diceware passphrase instead: six words from the [EFF large word list](https://www.eff.org/dice) (7,776 words, about 12.9 bits each, so about 78 bits), the same list gopass's `--xkcd` generator uses; the screen shows the strength, and the choice is remembered
- **No screenshots** — `FLAG_SECURE` on every screen, a blank card in Recents
- **Imports keys as you have them** — an armored or binary export, or a backup locked with a code (OpenKeychain's "Backup key", `gpg --symmetric`)

## Roadmap

- [x] Credential Manager provider for passwords
- [x] Autofill service for Chrome and apps
- [x] Passkeys stored in the store, in [gopass's format](https://github.com/gopasspw/gopass/blob/master/docs/commands/passkey.md)
- [ ] Quick Settings tile and home-screen widget for one-time codes
- [x] Wi-Fi QR codes, password health, entry history, files, templates, recipients
- [x] Diceware passphrases
- [ ] OpenPGP smart cards over NFC (YubiKey)
