# Keychain Vault (MVP)

Minimal, zero-dependency tool to export Apple Keychain / Apple Passwords on macOS into an AES-256-GCM encrypted `vault.enc` and unlock it offline in a mobile web app.

## 1. Export & Encrypt on Mac

1. Open the **Passwords** app on macOS (or **Safari → File → Export → Passwords...**) and save `Passwords.csv`.
2. Encrypt it into `vault.enc`:
   ```sh
   node pack.mjs ~/Desktop/Passwords.csv vault.enc
   ```
3. Delete the plaintext `Passwords.csv` after verifying the vault.

## 2. Run / Host the Web App

Because browsers require a **Secure Context** (`https://` or `http://localhost`) for Web Crypto (`crypto.subtle`) and Clipboard access:

- **Test locally on Mac:**
  ```sh
  npx serve web
  ```
  (or `python3 -m http.server 8080 -d web` and open `http://localhost:8080`)
- **Use on Android:**
  - Host the static `web/` folder on any HTTPS static host (GitHub Pages, Cloudflare Pages, Netlify, etc.) — it contains zero secrets and never sends your vault anywhere.
  - Copy `vault.enc` to your Android phone, open the HTTPS URL in Chrome, tap **Select `vault.enc`**, enter your master password, and optionally **Add to Home screen** for offline use.
  - *(USB alternative without hosting)*: run `python3 -m http.server 8080 -d web` on Mac, connect Android with USB debugging, run `adb reverse tcp:8080 tcp:8080`, and open `http://localhost:8080` on Android Chrome.
