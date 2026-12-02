# Keychain Vault (MVP)

Minimal, zero-dependency tool to export Apple Keychain / Apple Passwords on macOS into an AES-256-GCM encrypted `vault.enc` and unlock it offline on Android with password + WebAuthn fingerprint.

## 1. Export, Encrypt & Sync Wirelessly from Mac

1. Open the **Passwords** app on macOS (or **Safari → File → Export → Passwords...**) and save `Passwords.csv`.
2. Encrypt and immediately start a one-time wireless QR transfer:
   ```sh
   node pack.mjs ~/Desktop/Passwords.csv vault.enc --sync
   ```
   *(Or if you already have `vault.enc`, run `node sync.mjs`.)*
3. Scan the QR code in your terminal with your Android camera — the web app opens, pulls `vault.enc` directly from your Mac over a one-time `cloudflared` HTTPS link, and shuts the Mac tunnel down automatically.
4. Unlock with your fingerprint or master password, and delete the plaintext `Passwords.csv`.

## 2. Live Web App

- **GitHub Pages:** https://vedant2005goyal.github.io/keychain-vault/
- **Local testing:** `python3 -m http.server 8080 -d web` → `http://localhost:8080`
