<div align="center">
   <img src="https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg" alt="El Pasaporte logo: a passport with a key on its cover" width="160">
   <h1>pasaporte-android</h1>
   <img alt="GitHub Actions Workflow Status" src="https://img.shields.io/github/actions/workflow/status/elpasaporte/pasaporte-android/ci.yaml?style=for-the-badge&logo=github">
   <img alt="License" src="https://img.shields.io/github/license/elpasaporte/pasaporte-android?style=for-the-badge">
</div>

## Introduction

*Pasaporte* is Spanish for "passport". pasaporte-android is the Android app of [elpasaporte](https://github.com/elpasaporte), the tools that bring one gopass store to every device; on the phone it is called Pasaporte. It is an Android client for a [`pass`](https://www.passwordstore.org/) / [gopass](https://www.gopass.pw/) password store kept in a Git repository. It clones the store over SSH, decrypts entries with your OpenPGP key, and commits and pushes what you change on the phone.

It is written for one modern phone rather than every phone: Android 14 and newer, the El Pasaporte colours, and the phone's secure hardware for everything it keeps.

## Status

Early, and used daily on one phone. Set up, sync, browse, search, open, copy, edit, add, rename and delete work, with fingerprint unlock, and passwords and passkeys fill into apps and Chrome. The newest release is [v0.4.1](https://github.com/elpasaporte/pasaporte-android/releases).

## Install

- **F-Droid**: add [tienda](https://github.com/elpasaporte/tienda), the El Pasaporte F-Droid repository, to F-Droid, Droid-ify or Neo Store, and install "Pasaporte".
- **APK**: download the APK from the [releases](https://github.com/elpasaporte/pasaporte-android/releases).

## Features

- **Autofill everywhere**: an autofill service for Chrome and apps, and a Credential Manager provider for Android's own sign-in sheet.
- **Passkeys, shared with gopass**: the same `passkeys/<site>/<account>` entries as gopass 1.17.6 or later, so a passkey works on the phone and the desktop.
- **Matching by name, nothing decrypted**: a site matches the folder named after its domain, and lookalike domains match nothing.
- **Compatible with `pass` and gopass**: the same files, `.gpg-id` rules, templates, `gopass create` wizards and commit messages as on the desktop.
- **Hardware keys**: fingerprint unlock and keys sealed by the phone's Keystore, with no backup of any kind.
- **Codes on the watch**: TOTP codes of the entries you pick show on a Wear OS watch with [reloj](https://github.com/elpasaporte/reloj).
- **More**: one-off share links, Wi-Fi QR codes, password health, history, files, EFF passphrases, a careful clipboard and no screenshots.

The full list and the roadmap are in [docs/features.md](docs/features.md).

## Setup

1. Export your secret key, locked with a one-time code for the trip to the phone:

   ```bash
   gpg --armor --gen-random 1 24   # a code for the next step
   gpg --armor --export-secret-keys <key id> | gpg --armor --symmetric --output key.sec.asc
   ```

2. Install the app, import `key.sec.asc` and enter the code.
3. Enter the store's Git URL (for example `git@github.com:you/passwords.git`), generate the SSH key, and add it to the repository as a deploy key with **Allow write access** ticked.
4. Clone.
5. In **Settings → Passwords, passkeys and autofill**, choose **Pasaporte** as the preferred service. For Chrome, also turn on **Chrome → Settings → Autofill services → Autofill using another service**; without it Chrome fills from its own password manager only.

## Building

Everything goes through [`just`](https://github.com/casey/just):

```bash
just doctor    # check the toolchain
just ci        # lint, tests and a debug build -- what CI runs
just install   # onto the connected device
```

The debug build is `me.parham1995.passwords.debug` and installs next to a release build, so trying a change never touches the copy holding real keys. A tag `vX.Y.Z` releases the app; the steps are in [docs/release.md](docs/release.md).

## Acknowledgements

The design owes a lot to [Password Store](https://github.com/agrahn/Android-Password-Store) (GPL-3.0), whose `pass` compatibility and Keystore passphrase caching were the reference. Its `autofill-parser` is vendored unchanged in [`autofill-parser/`](autofill-parser/) (LGPL-3.0 with linking exception), and the privileged-browser lists come from Google and the Bitwarden community through Password Store. The passkey format is gopass's own `pkg/passkey`, tested against the shared vectors of [formato](https://github.com/elpasaporte/formato).

## License

GPL-3.0. See [LICENSE](LICENSE).
