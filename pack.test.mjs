import assert from "node:assert/strict";
import test from "node:test";
import { cleanServiceTitle, csvToEntries, encryptVault, extractDomain, parseCsv } from "./pack.mjs";
import { encodeQr, renderQrTerminal } from "./qr.mjs";

test("parseCsv handles BOM, quotes, escaped quotes, and multiline notes", () => {
  const csv =
    "\uFEFFTitle,URL,Username,Password,Notes,OTPAuth\r\n" +
    '"GitHub, Inc.",https://www.github.com/login,alice,"p@ss""word","line 1\nline 2",otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP\r\n';

  const rows = parseCsv(csv);
  assert.equal(rows.length, 2);
  assert.equal(rows[1][0], "GitHub, Inc.");
  assert.equal(rows[1][3], 'p@ss"word');
  assert.equal(rows[1][4], "line 1\nline 2");
});

test("csvToEntries normalizes Apple Passwords rows and domains", () => {
  const csv =
    "Title,URL,Username,Password,Notes,OTPAuth\n" +
    ",https://accounts.google.com/signin,bob@gmail.com,hunter2,,\n";

  const entries = csvToEntries(csv);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].domain, "accounts.google.com");
  assert.equal(entries[0].title, "Google");
  assert.equal(entries[0].username, "bob@gmail.com");
  assert.equal(extractDomain("https://www.example.com/a, https://b.com"), "example.com");
});

test("encryptVault round-trips via WebCrypto PBKDF2 + AES-GCM", async () => {
  const payload = {
    v: 1,
    exportedAt: "2026-12-01T00:00:00.000Z",
    entries: [{ id: "1", title: "Test", username: "u", password: "secret" }],
  };
  const masterPassword = "correct-horse-battery-staple";
  const envelope = encryptVault(payload, masterPassword);

  const subtle = globalThis.crypto.subtle;
  const baseKey = await subtle.importKey(
    "raw",
    new TextEncoder().encode(masterPassword),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  const aesKey = await subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: Buffer.from(envelope.salt, "base64"),
      iterations: envelope.iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const plainBuf = await subtle.decrypt(
    { name: "AES-GCM", iv: Buffer.from(envelope.iv, "base64") },
    aesKey,
    Buffer.from(envelope.data, "base64")
  );

  const decoded = JSON.parse(new TextDecoder().decode(plainBuf));
  assert.deepEqual(decoded, payload);

  const wrongBaseKey = await subtle.importKey(
    "raw",
    new TextEncoder().encode("wrong-password"),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  const wrongKey = await subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: Buffer.from(envelope.salt, "base64"),
      iterations: envelope.iterations,
      hash: "SHA-256",
    },
    wrongBaseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  await assert.rejects(() =>
    subtle.decrypt(
      { name: "AES-GCM", iv: Buffer.from(envelope.iv, "base64") },
      wrongKey,
      Buffer.from(envelope.data, "base64")
    )
  );
});

test("encodeQr produces valid QR matrix sizes and finder patterns for sync URLs", () => {
  const shortMatrix = encodeQr("HELLO WORLD");
  assert.equal(shortMatrix.length, 21); // Version 1

  const url =
    "https://vedant2005goyal.github.io/keychain-vault/#sync=https://alpha-beta-gamma.trycloudflare.com/AbCdEfGhIjKlMnOpQrStUvWx";
  const urlMatrix = encodeQr(url);
  assert.equal(urlMatrix.length, 41); // Version 6 (125 bytes <= 134)

  // Verify top-left, top-right, and bottom-left finder centers are dark (1)
  assert.equal(urlMatrix[3][3], 1);
  assert.equal(urlMatrix[3][urlMatrix.length - 4], 1);
  assert.equal(urlMatrix[urlMatrix.length - 4][3], 1);

  const rendered = renderQrTerminal(url);
  assert.ok(rendered.includes("█") || rendered.includes("▀") || rendered.includes("▄"));
});

test("cleanServiceTitle strips Apple username suffixes and formats service names", () => {
  assert.equal(
    cleanServiceTitle("access.broadcom.com (vgoyal@example.com)", "access.broadcom.com", "vgoyal@example.com"),
    "Broadcom"
  );
  assert.equal(
    cleanServiceTitle("adobe.com (Vedant Goyal)", "adobe.com", "Vedant Goyal"),
    "Adobe"
  );
  assert.equal(
    cleanServiceTitle("amazon.in (8571027278)", "amazon.in", "8571027278"),
    "Amazon.in"
  );
  assert.equal(
    cleanServiceTitle(
      "atozpublic.idprism-auth.amazon.com (goyalvedant68@gmail.com)",
      "atozpublic.idprism-auth.amazon.com",
      "goyalvedant68@gmail.com"
    ),
    "atozpublic.idprism-auth.amazon.com"
  );
});
