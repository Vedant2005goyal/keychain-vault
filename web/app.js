const DB_NAME = "keychain-vault-db";
const STORE_NAME = "vault";
const VAULT_KEY = "current";
const BIO_KEY = "biometric";
const AUTO_LOCK_MS = 5 * 60 * 1000;

const $ = (id) => document.getElementById(id);

let pendingEnvelope = null;
let cachedRecord = null;
let biometricRecord = null;
let sessionPassword = null;
let unlockedEntries = null;
let expandedId = null;
let autoLockTimer = null;
let totpTimer = null;
let toastTimer = null;

// --- IndexedDB Persistence (stores encrypted vault.enc only) ---

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      req.result.createObjectStore(STORE_NAME);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function dbGet(key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readonly");
    const req = tx.objectStore(STORE_NAME).get(key);
    req.onsuccess = () => resolve(req.result ?? null);
    req.onerror = () => reject(req.error);
  });
}

async function dbPut(key, value) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    tx.objectStore(STORE_NAME).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function dbDelete(key) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    tx.objectStore(STORE_NAME).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

// --- Web Crypto Decryption & TOTP ---

function base64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function bytesToBase64(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function supportsWebAuthn() {
  return Boolean(
    window.isSecureContext &&
      window.PublicKeyCredential &&
      navigator.credentials?.create
  );
}

async function deriveBioWrapKey(prfOutput, saltBytes) {
  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    prfOutput,
    "HKDF",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: saltBytes,
      info: new TextEncoder().encode("keychain-vault-bio-v1"),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function enableFingerprint(masterPassword) {
  const prfSalt = crypto.getRandomValues(new Uint8Array(32));
  const cred = await navigator.credentials.create({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rp: { name: "Keychain Vault", id: window.location.hostname },
      user: {
        id: crypto.getRandomValues(new Uint8Array(16)),
        name: "vault-user",
        displayName: "Vault User",
      },
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -257 },
      ],
      authenticatorSelection: {
        authenticatorAttachment: "platform",
        userVerification: "required",
        residentKey: "preferred",
      },
      timeout: 60000,
      extensions: { prf: { eval: { first: prfSalt } } },
    },
  });

  const ext = cred.getClientExtensionResults()?.prf;
  let prfFirst = ext?.results?.first;

  if (!prfFirst && ext?.enabled) {
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId: window.location.hostname,
        allowCredentials: [{ id: cred.rawId, type: "public-key" }],
        userVerification: "required",
        timeout: 60000,
        extensions: { prf: { eval: { first: prfSalt } } },
      },
    });
    prfFirst = assertion.getClientExtensionResults()?.prf?.results?.first;
  }

  if (!prfFirst) {
    throw new Error("Fingerprint PRF is not supported on this browser/device.");
  }

  const wrapKey = await deriveBioWrapKey(prfFirst, prfSalt);
  const wrapIv = crypto.getRandomValues(new Uint8Array(12));
  const wrapped = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: wrapIv },
    wrapKey,
    new TextEncoder().encode(masterPassword)
  );

  const record = {
    credentialIdB64: bytesToBase64(cred.rawId),
    prfSaltB64: bytesToBase64(prfSalt),
    wrapIvB64: bytesToBase64(wrapIv),
    wrappedPasswordB64: bytesToBase64(wrapped),
    createdAt: new Date().toISOString(),
  };

  await dbPut(BIO_KEY, record);
  return record;
}

async function unwrapPasswordWithFingerprint(bioRecord) {
  const prfSalt = base64ToBytes(bioRecord.prfSaltB64);
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rpId: window.location.hostname,
      allowCredentials: [
        { id: base64ToBytes(bioRecord.credentialIdB64), type: "public-key" },
      ],
      userVerification: "required",
      timeout: 60000,
      extensions: { prf: { eval: { first: prfSalt } } },
    },
  });

  const prfFirst = assertion.getClientExtensionResults()?.prf?.results?.first;
  if (!prfFirst) {
    throw new Error("Fingerprint verification did not return a PRF key.");
  }

  const wrapKey = await deriveBioWrapKey(prfFirst, prfSalt);
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(bioRecord.wrapIvB64) },
    wrapKey,
    base64ToBytes(bioRecord.wrappedPasswordB64)
  );
  return new TextDecoder().decode(plainBuf);
}

async function decryptVault(envelope, masterPassword) {
  if (!envelope || envelope.v !== 1 || envelope.kdf !== "PBKDF2-SHA256") {
    throw new Error("Unsupported vault format.");
  }

  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(masterPassword),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: base64ToBytes(envelope.salt),
      iterations: envelope.iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );

  const plainBuffer = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: base64ToBytes(envelope.iv) },
    aesKey,
    base64ToBytes(envelope.data)
  );

  return JSON.parse(new TextDecoder().decode(plainBuffer));
}

function base32ToBytes(input) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const cleaned = input.toUpperCase().replace(/=+$/, "").replace(/\s+/g, "");
  let bits = 0;
  let value = 0;
  const out = [];

  for (const ch of cleaned) {
    const idx = alphabet.indexOf(ch);
    if (idx === -1) throw new Error("Invalid Base32 TOTP secret");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

async function computeTotp(otpauthUri) {
  const url = new URL(otpauthUri);
  const secret = url.searchParams.get("secret");
  if (!secret) return null;

  const algoParam = (url.searchParams.get("algorithm") || "SHA1").toUpperCase();
  const hashName =
    algoParam === "SHA256"
      ? "SHA-256"
      : algoParam === "SHA512"
        ? "SHA-512"
        : "SHA-1";
  const digits = Number(url.searchParams.get("digits") || 6);
  const period = Number(url.searchParams.get("period") || 30);

  const nowSec = Math.floor(Date.now() / 1000);
  const counter = Math.floor(nowSec / period);
  const remaining = period - (nowSec % period);

  const counterBytes = new Uint8Array(8);
  let tmp = counter;
  for (let i = 7; i >= 0; i--) {
    counterBytes[i] = tmp & 0xff;
    tmp = Math.floor(tmp / 256);
  }

  const key = await crypto.subtle.importKey(
    "raw",
    base32ToBytes(secret),
    { name: "HMAC", hash: hashName },
    false,
    ["sign"]
  );
  const hmac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counterBytes));
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  const code = String(binary % 10 ** digits).padStart(digits, "0");

  return { code, remaining };
}

// --- UI Helpers ---

function showToast(message) {
  const toast = $("toast");
  toast.textContent = message;
  toast.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.add("hidden"), 2500);
}

async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(`Copied ${label}`);
  } catch {
    showToast("Clipboard copy blocked by browser");
  }
  resetAutoLock();
}

function resetAutoLock() {
  clearTimeout(autoLockTimer);
  if (unlockedEntries) {
    autoLockTimer = setTimeout(() => lockVault("Locked after inactivity"), AUTO_LOCK_MS);
  }
}

function lockVault(reason) {
  unlockedEntries = null;
  sessionPassword = null;
  expandedId = null;
  clearTimeout(autoLockTimer);
  clearInterval(totpTimer);
  $("entries-list").replaceChildren();
  $("search-input").value = "";
  $("master-password").value = "";
  $("vault-view").classList.add("hidden");
  $("lock-view").classList.remove("hidden");
  refreshLockView();
  if (reason) showToast(reason);
}

function refreshBioToggle() {
  const btn = $("bio-toggle-btn");
  const canUse = supportsWebAuthn() && (Boolean(biometricRecord) || Boolean(sessionPassword));
  btn.classList.toggle("hidden", !canUse);
  btn.textContent = biometricRecord ? "FP: On" : "Enable FP";
}

function refreshLockView() {
  const hasSaved = Boolean(cachedRecord?.envelope);
  const showImport = !hasSaved || Boolean(pendingEnvelope);
  const canBioUnlock =
    Boolean(biometricRecord) &&
    supportsWebAuthn() &&
    ((hasSaved && !pendingEnvelope) || Boolean(pendingEnvelope?.fromSync));

  $("saved-vault-info").classList.toggle("hidden", !hasSaved || Boolean(pendingEnvelope));
  $("import-box").classList.toggle("hidden", !showImport);
  $("clear-row").classList.toggle("hidden", !hasSaved);
  $("bio-unlock-btn").classList.toggle("hidden", !canBioUnlock);

  if (hasSaved) {
    $("saved-vault-label").textContent = cachedRecord.fileName || "vault.enc";
    $("saved-vault-meta").textContent = `Saved ${new Date(
      cachedRecord.savedAt
    ).toLocaleString()}`;
  }
}

function safeHttpUrl(raw) {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.href : null;
  } catch {
    return null;
  }
}

function filterEntries(query) {
  if (!unlockedEntries) return [];
  const q = query.trim().toLowerCase();
  if (!q) return unlockedEntries;
  return unlockedEntries.filter(
    (e) =>
      e.title.toLowerCase().includes(q) ||
      e.domain.toLowerCase().includes(q) ||
      e.url.toLowerCase().includes(q) ||
      e.username.toLowerCase().includes(q)
  );
}

function renderEntries() {
  clearInterval(totpTimer);
  const listEl = $("entries-list");
  const matches = filterEntries($("search-input").value);

  $("entry-count").textContent = `${matches.length} of ${unlockedEntries.length} entries`;
  $("empty-state").classList.toggle("hidden", matches.length > 0);

  const frag = document.createDocumentFragment();
  for (const entry of matches) {
    frag.appendChild(buildEntryCard(entry));
  }
  listEl.replaceChildren(frag);
}

function buildEntryCard(entry) {
  const card = document.createElement("article");
  card.className = "entry-card";

  const row = document.createElement("div");
  row.className = "entry-row";

  const info = document.createElement("div");
  info.className = "entry-info";
  info.addEventListener("click", () => {
    expandedId = expandedId === entry.id ? null : entry.id;
    renderEntries();
    resetAutoLock();
  });

  const title = document.createElement("div");
  title.className = "entry-title";
  title.textContent = entry.title;

  const sub = document.createElement("div");
  sub.className = "entry-sub";
  sub.textContent = [entry.username, entry.domain].filter(Boolean).join(" · ") || "No username";

  info.append(title, sub);

  const actions = document.createElement("div");
  actions.className = "entry-actions";

  if (entry.username) {
    const userBtn = document.createElement("button");
    userBtn.type = "button";
    userBtn.className = "btn-chip";
    userBtn.textContent = "User";
    userBtn.addEventListener("click", () => copyText(entry.username, "username"));
    actions.appendChild(userBtn);
  }

  if (entry.password) {
    const passBtn = document.createElement("button");
    passBtn.type = "button";
    passBtn.className = "btn-chip";
    passBtn.textContent = "Pass";
    passBtn.addEventListener("click", () => copyText(entry.password, "password"));
    actions.appendChild(passBtn);
  }

  row.append(info, actions);
  card.appendChild(row);

  if (expandedId === entry.id) {
    card.appendChild(buildEntryDetails(entry));
  }

  return card;
}

function buildEntryDetails(entry) {
  const details = document.createElement("div");
  details.className = "entry-details";

  if (entry.url) {
    const urlLine = document.createElement("div");
    const label = document.createElement("span");
    label.className = "detail-label";
    label.textContent = "Website";

    const href = safeHttpUrl(entry.url);
    if (href) {
      const link = document.createElement("a");
      link.className = "link-url";
      link.href = href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = entry.url;
      urlLine.append(label, link);
    } else {
      const span = document.createElement("span");
      span.textContent = entry.url;
      urlLine.append(label, span);
    }
    details.appendChild(urlLine);
  }

  if (entry.password) {
    const passRow = document.createElement("div");
    passRow.className = "detail-line";

    const left = document.createElement("div");
    const label = document.createElement("span");
    label.className = "detail-label";
    label.textContent = "Password";

    const val = document.createElement("span");
    val.className = "mono";
    let revealed = false;
    val.textContent = "••••••••••••";

    left.append(label, val);

    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = "btn-chip";
    toggleBtn.textContent = "Show";
    toggleBtn.addEventListener("click", () => {
      revealed = !revealed;
      val.textContent = revealed ? entry.password : "••••••••••••";
      toggleBtn.textContent = revealed ? "Hide" : "Show";
      resetAutoLock();
    });

    passRow.append(left, toggleBtn);
    details.appendChild(passRow);
  }

  if (entry.otpauth) {
    const otpRow = document.createElement("div");
    otpRow.className = "detail-line";

    const left = document.createElement("div");
    const label = document.createElement("span");
    label.className = "detail-label";
    label.textContent = "2FA Code";

    const codeEl = document.createElement("span");
    codeEl.className = "mono totp-code";
    codeEl.textContent = "------";

    const timerEl = document.createElement("span");
    timerEl.className = "muted";

    left.append(label, codeEl, document.createTextNode(" "), timerEl);

    const copyOtpBtn = document.createElement("button");
    copyOtpBtn.type = "button";
    copyOtpBtn.className = "btn-chip";
    copyOtpBtn.textContent = "Copy";

    let latestCode = "";
    const refreshOtp = async () => {
      try {
        const totp = await computeTotp(entry.otpauth);
        if (!totp) return;
        latestCode = totp.code;
        codeEl.textContent = `${totp.code.slice(0, 3)} ${totp.code.slice(3)}`;
        timerEl.textContent = `(${totp.remaining}s)`;
      } catch {
        codeEl.textContent = "Invalid OTP";
      }
    };

    refreshOtp();
    clearInterval(totpTimer);
    totpTimer = setInterval(() => {
      if (expandedId === entry.id && unlockedEntries) refreshOtp();
    }, 1000);

    copyOtpBtn.addEventListener("click", () => {
      if (latestCode) copyText(latestCode, "2FA code");
    });

    otpRow.append(left, copyOtpBtn);
    details.appendChild(otpRow);
  }

  if (entry.notes) {
    const notesBlock = document.createElement("div");
    const label = document.createElement("span");
    label.className = "detail-label";
    label.textContent = "Notes";
    const text = document.createElement("div");
    text.textContent = entry.notes;
    notesBlock.append(label, text);
    details.appendChild(notesBlock);
  }

  return details;
}

// --- Event Wiring ---

async function openVaultWithPassword(record, password) {
  const payload = await decryptVault(record.envelope, password);
  if (pendingEnvelope) {
    await dbPut(VAULT_KEY, pendingEnvelope);
    cachedRecord = pendingEnvelope;
    pendingEnvelope = null;
    $("selected-file-name").textContent = "";
  }

  sessionPassword = password;
  unlockedEntries = payload.entries || [];
  $("master-password").value = "";
  $("lock-view").classList.add("hidden");
  $("vault-view").classList.remove("hidden");
  $("exported-at").textContent = payload.exportedAt
    ? `Exported ${new Date(payload.exportedAt).toLocaleDateString()}`
    : "";
  refreshBioToggle();
  renderEntries();
  resetAutoLock();
  $("search-input").focus();
}

function isAllowedSyncUrl(raw) {
  try {
    const u = new URL(raw);
    return (
      u.protocol === "https:" ||
      u.hostname === "localhost" ||
      u.hostname === "127.0.0.1"
    );
  } catch {
    return false;
  }
}

async function handleSyncHash() {
  const hash = window.location.hash;
  if (!hash || !hash.includes("sync=")) return;

  const syncUrl = new URLSearchParams(hash.slice(1)).get("sync");
  history.replaceState(null, "", window.location.pathname + window.location.search);

  if (!syncUrl || !isAllowedSyncUrl(syncUrl)) return;

  const errorEl = $("unlock-error");
  errorEl.classList.add("hidden");
  $("selected-file-name").textContent = "Downloading vault from Mac...";
  if (unlockedEntries) lockVault();

  try {
    const res = await fetch(syncUrl, { cache: "no-store" });
    if (!res.ok) throw new Error(`Sync link expired or failed (${res.status}).`);
    const parsed = await res.json();
    if (parsed?.v !== 1 || parsed?.kdf !== "PBKDF2-SHA256" || !parsed?.data) {
      throw new Error("Downloaded file is not a valid vault.enc.");
    }
    pendingEnvelope = {
      fileName: "vault.enc (synced)",
      envelope: parsed,
      savedAt: new Date().toISOString(),
      fromSync: true,
    };
    $("selected-file-name").textContent = "Synced vault.enc ready — unlock below";
    refreshLockView();
    showToast("Vault downloaded from Mac");
  } catch (err) {
    $("selected-file-name").textContent = "";
    errorEl.textContent = err?.message || "Failed to download vault from sync link.";
    errorEl.classList.remove("hidden");
  }
}

async function init() {
  if (!window.isSecureContext || !window.crypto?.subtle) {
    $("insecure-banner").classList.remove("hidden");
  }

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("./sw.js").catch(() => {});
  }

  try {
    cachedRecord = await dbGet(VAULT_KEY);
    biometricRecord = await dbGet(BIO_KEY);
  } catch {
    cachedRecord = null;
    biometricRecord = null;
  }
  refreshLockView();
  await handleSyncHash();
  window.addEventListener("hashchange", handleSyncHash);

  $("change-vault-btn").addEventListener("click", () => {
    $("saved-vault-info").classList.add("hidden");
    $("import-box").classList.remove("hidden");
    $("bio-unlock-btn").classList.add("hidden");
  });

  $("vault-file").addEventListener("change", async (ev) => {
    const file = ev.target.files?.[0];
    if (!file) return;
    $("unlock-error").classList.add("hidden");
    try {
      const parsed = JSON.parse(await file.text());
      pendingEnvelope = {
        fileName: file.name,
        envelope: parsed,
        savedAt: new Date().toISOString(),
      };
      $("selected-file-name").textContent = `Ready: ${file.name}`;
    } catch {
      pendingEnvelope = null;
      $("selected-file-name").textContent = "";
      $("unlock-error").textContent = "Selected file is not a valid vault.enc JSON.";
      $("unlock-error").classList.remove("hidden");
    }
  });

  $("unlock-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const errorEl = $("unlock-error");
    errorEl.classList.add("hidden");

    const record = pendingEnvelope || cachedRecord;
    if (!record?.envelope) {
      errorEl.textContent = "Please select your vault.enc file first.";
      errorEl.classList.remove("hidden");
      return;
    }

    const password = $("master-password").value;
    const btn = $("unlock-btn");
    btn.disabled = true;
    btn.textContent = "Decrypting...";

    try {
      await openVaultWithPassword(record, password);
    } catch {
      errorEl.textContent = "Wrong master password or corrupted vault.";
      errorEl.classList.remove("hidden");
    } finally {
      btn.disabled = false;
      btn.textContent = "Unlock Vault";
    }
  });

  $("bio-unlock-btn").addEventListener("click", async () => {
    const errorEl = $("unlock-error");
    errorEl.classList.add("hidden");
    const targetRecord = pendingEnvelope || cachedRecord;
    if (!targetRecord?.envelope || !biometricRecord) return;

    const btn = $("bio-unlock-btn");
    btn.disabled = true;
    btn.textContent = "Verifying...";

    try {
      const password = await unwrapPasswordWithFingerprint(biometricRecord);
      await openVaultWithPassword(targetRecord, password);
    } catch (err) {
      errorEl.textContent =
        err?.name === "NotAllowedError"
          ? "Fingerprint prompt cancelled."
          : err?.message || "Fingerprint unlock failed. Use your master password.";
      errorEl.classList.remove("hidden");
    } finally {
      btn.disabled = false;
      btn.textContent = "Unlock with Fingerprint";
    }
  });

  $("bio-toggle-btn").addEventListener("click", async () => {
    if (biometricRecord) {
      await dbDelete(BIO_KEY);
      biometricRecord = null;
      refreshBioToggle();
      showToast("Fingerprint unlock disabled");
      return;
    }
    if (!sessionPassword) {
      showToast("Unlock with password first");
      return;
    }
    const btn = $("bio-toggle-btn");
    btn.disabled = true;
    try {
      biometricRecord = await enableFingerprint(sessionPassword);
      refreshBioToggle();
      showToast("Fingerprint unlock enabled");
    } catch (err) {
      showToast(
        err?.name === "NotAllowedError"
          ? "Fingerprint setup cancelled"
          : err?.message || "Fingerprint not supported on this device"
      );
    } finally {
      btn.disabled = false;
    }
  });

  $("clear-vault-btn").addEventListener("click", async () => {
    await dbDelete(VAULT_KEY);
    await dbDelete(BIO_KEY);
    cachedRecord = null;
    biometricRecord = null;
    pendingEnvelope = null;
    $("selected-file-name").textContent = "";
    refreshLockView();
    showToast("Removed cached vault");
  });

  $("search-input").addEventListener("input", () => {
    expandedId = null;
    renderEntries();
    resetAutoLock();
  });

  $("lock-btn").addEventListener("click", () => lockVault("Vault locked"));
}

init();
