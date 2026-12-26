<p align="center">
  <img src="assets/icon-192.png" width="112" height="112" alt="reve app icon">
</p>

<h1 align="center">reve</h1>

<p align="center"><strong>Turn GitHub repositories into your own cloud drive.</strong></p>

<p align="center">
  <a href="https://peakism-co.github.io/Reve/"><img src="https://img.shields.io/badge/web-live-2ea44f?style=for-the-badge&logo=githubpages&logoColor=white" alt="Web app live"></a>
  <a href="https://github.com/peakism-co/Reve/releases"><img src="https://img.shields.io/github/v/release/peakism-co/Reve?include_prereleases&style=for-the-badge&label=release&logo=github" alt="Latest release"></a>
  <a href="https://github.com/peakism-co/Reve/releases"><img src="https://img.shields.io/github/downloads/peakism-co/Reve/total?style=for-the-badge&label=downloads" alt="Downloads"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/peakism-co/Reve?style=for-the-badge&label=license" alt="License"></a>
  <a href="https://github.com/peakism-co/Reve/stargazers"><img src="https://img.shields.io/github/stars/peakism-co/Reve?style=for-the-badge&logo=github&label=stars" alt="Stars"></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/platform-web%20%7C%20android-3ddc84?style=for-the-badge&logo=android&logoColor=white" alt="Platform: web and Android">
  <img src="https://img.shields.io/badge/Flutter-3.x-02569B?style=for-the-badge&logo=flutter&logoColor=white" alt="Built with Flutter">
</p>

reve is a free file manager that uses your GitHub repositories as storage. Your
files live in your own repos, not on a reve server. Use the web app in any
browser, or install the Android app for large files, photo backup and an
encrypted Vault.

[**Open the web app**](https://peakism-co.github.io/Reve/) · [**Download for Android**](https://github.com/peakism-co/Reve/releases)

---

## What you can do

- **Upload and browse files** like a normal file manager — list or grid view,
  folders, drag and drop.
- **Preview almost anything** inline: photos, video, audio, PDFs, Markdown,
  JSON, CSV tables, fonts, source code, and a hex view for everything else.
- **Store large files** (Android app): files up to **2 GB** are saved as GitHub
  release assets and still appear in your folders.
- **Keep files sorted** automatically into `images/`, `documents/`, `media/`,
  `archives/`, `code/` and `others/`.
- **Protect private files** with the **Vault** (Android app): files in the
  `Vault/` folder are encrypted on your phone with a passphrase and a recovery
  key.
- **Back up your camera** (Android app): new photos and videos upload on their
  own, on Wi-Fi only if you prefer.
- **Organize with ease**: rename, move, copy, delete, restore from trash, view
  version history and share links.
- **Use several GitHub accounts** at once and switch in one tap.
- **Stay updated**: the Android app checks for new builds and shows download
  progress while it installs.

---

## Get started

### On the web

1. Open [peakism-co.github.io/Reve](https://peakism-co.github.io/Reve/).
2. Tap **Connect GitHub account** and sign in with GitHub.
3. Pick a repository — or create one — and upload your first file.

Nothing to install. The web app is a single static page.

### On Android

1. Open [Releases](https://github.com/peakism-co/Reve/releases) and download the
   APK for your phone:
   - `arm64-v8a` — most phones from about 2016 onward
   - `armeabi-v7a` — older 32-bit phones
   - `x86_64` — emulators and Intel tablets
2. Install it. Android may ask you to allow installs from your browser.
3. Open reve, sign in with GitHub, and pick a repository.

Each release also ships a `SHA256SUMS` file. The in-app updater checks it before
installing an update.

### Signing in

You have two choices:

- **Sign in with GitHub** — reve opens GitHub, shows a short code and waits for
  you to approve. No password is ever shared with reve.
- **Personal access token** — paste a token you create on GitHub. Use a classic
  token with the `repo` scope, or a fine-grained token with
  **Contents: Read and write**.

Tokens are stored only on your device. Remove an account in the app to forget
its token.

> **Tip:** Use a separate repository for storage, for example a private repo
> called `reve-drive`. You can point reve at any repo you own or collaborate
> on.

---

## Good to know

| Question | Answer |
| --- | --- |
| Where are my files? | As ordinary commits in the GitHub repository you pick. You can always view them on GitHub too. |
| How big can a file be? | Web app: 38 MB per file. Android app: 38 MB as a normal commit, up to 2 GB as a release asset. Vault files: up to 38 MB. |
| Do I need a GitHub account? | Yes. reve uses GitHub for storage and sign-in. |
| Is there a reve server? | No. Your files go straight to GitHub. Only sign-in on the web goes through a small public OAuth helper. |
| What if I forget my Vault passphrase? | Use your recovery key. Save it somewhere safe when you set up the Vault. |
| Which builds do I get? | The app can follow stable builds or include beta and alpha builds. Turn this on under **Updates**. |

GitHub allows 5,000 API requests per hour per signed-in user. Normal browsing
and uploading fits easily; very large folders use more requests.

---

## Privacy and security

- **Your files stay yours.** reve has no storage server. Files move between
  your device and GitHub.
- **Tokens stay local.** Android keeps them in the system keystore. The web app
  keeps them in the browser and runs under a strict Content-Security-Policy.
- **Vault uses real encryption.** Files are locked with AES-256-GCM and a key
  derived from your passphrase or recovery key. Tampering is detected.
- **Updates are verified.** An APK is installed only when its SHA-256 matches
  the published release checksum.
- **No passwords.** reve never asks for your GitHub password.

Found a security problem? Please report it privately to the maintainers instead
of opening a public issue.

---

## For developers

The repo ships two clients: a single-file web app (`index.html`) and a Flutter
app (`lib/`). A small optional OAuth helper exists as a Cloudflare Worker and a
Vercel function for web sign-in.

- Build the Android APKs with the **Release Android APKs** workflow.
- Run `python3 tools/update_csp_hash.py` after editing the script in
  `index.html`.
- Full build steps, environment variables, signing secrets and broker details
  are in [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md).

---

## License

Copyright (C) 2026 Peakism.

reve is free software under the **GNU General Public License v3**. You can use,
study, share and improve it. It comes with no warranty.
