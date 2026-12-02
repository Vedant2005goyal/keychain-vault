#!/usr/bin/env node

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { pathToFileURL } from "node:url";
import { syncVault } from "./sync.mjs";

const KDF_ITERATIONS = 600_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;

/**
 * Parses RFC-4180 CSV text, handling UTF-8 BOM, quoted fields, escaped quotes,
 * and embedded newlines inside quoted values.
 */
export function parseCsv(text) {
  const clean = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];

    if (inQuotes) {
      if (ch === '"') {
        if (clean[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && clean[i + 1] === "\n") i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  return rows.filter((r) => r.some((cell) => cell.trim() !== ""));
}

/**
 * Extracts a clean hostname/domain from an Apple Passwords URL cell.
 */
export function extractDomain(rawUrl) {
  const first = rawUrl.split(",")[0].trim();
  if (!first) return "";
  try {
    const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(first)
      ? first
      : `https://${first}`;
    return new URL(withScheme).hostname.replace(/^www\./, "");
  } catch {
    return first;
  }
}

const KNOWN_BRANDS = {
  "adobe.com": "Adobe",
  "amazon.com": "Amazon",
  "apple.com": "Apple",
  "broadcom.com": "Broadcom",
  "chatgpt.com": "ChatGPT",
  "claude.ai": "Claude",
  "cloudflare.com": "Cloudflare",
  "discord.com": "Discord",
  "dropbox.com": "Dropbox",
  "facebook.com": "Facebook",
  "figma.com": "Figma",
  "flipkart.com": "Flipkart",
  "github.com": "GitHub",
  "google.com": "Google",
  "icloud.com": "iCloud",
  "instagram.com": "Instagram",
  "linkedin.com": "LinkedIn",
  "live.com": "Microsoft",
  "microsoft.com": "Microsoft",
  "netflix.com": "Netflix",
  "notion.so": "Notion",
  "openai.com": "OpenAI",
  "paypal.com": "PayPal",
  "reddit.com": "Reddit",
  "slack.com": "Slack",
  "spotify.com": "Spotify",
  "stripe.com": "Stripe",
  "swiggy.com": "Swiggy",
  "twitter.com": "Twitter",
  "vercel.com": "Vercel",
  "x.com": "X",
  "yahoo.com": "Yahoo",
  "youtube.com": "YouTube",
  "zomato.com": "Zomato",
  "zoom.us": "Zoom",
};

/**
 * Strips Apple's " (username)" suffix and maps login domains to clean service names.
 */
export function cleanServiceTitle(rawTitle, domain, username) {
  let title = (rawTitle || "").trim();
  if (title && username) {
    const m = title.match(/^(.+?)\s+\(([^()]+)\)$/);
    if (m) {
      const base = m[1].trim();
      const paren = m[2].trim().toLowerCase();
      const userLower = username.toLowerCase();
      if (
        paren === userLower ||
        userLower.startsWith(paren) ||
        (domain && base.toLowerCase() === domain.toLowerCase())
      ) {
        title = base;
      }
    }
  }

  if (!title) title = domain || "";
  if (!title || /\s/.test(title) || !title.includes(".")) return title;

  const host = title.toLowerCase().replace(/^www\./, "");
  const rootHost = host.replace(
    /^(?:accounts|account|signin|auth|login|id|sso|access|my|portal|secure)\.([a-z0-9-]+\.[a-z]{2,})$/,
    "$1"
  );

  if (KNOWN_BRANDS[rootHost]) return KNOWN_BRANDS[rootHost];

  const comMatch = rootHost.match(/^([a-z0-9-]+)\.com$/);
  if (comMatch) {
    const name = comMatch[1];
    return name[0].toUpperCase() + name.slice(1);
  }

  if (/^[a-z0-9-]+\.[a-z]{2,}$/.test(rootHost)) {
    return rootHost[0].toUpperCase() + rootHost.slice(1);
  }

  return host;
}

/**
 * Converts parsed Apple Passwords CSV rows into normalized credential entries.
 */
export function csvToEntries(csvText) {
  const rows = parseCsv(csvText);
  if (rows.length < 2) {
    throw new Error("CSV appears empty or missing credential rows.");
  }

  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const idx = (name) => headers.indexOf(name);

  const iTitle = idx("title");
  const iUrl = idx("url");
  const iUser = idx("username");
  const iPass = idx("password");
  const iNotes = idx("notes");
  const iOtp = idx("otpauth");

  if (iUser === -1 && iPass === -1) {
    throw new Error(
      `Unexpected CSV headers: [${rows[0].join(", ")}]. Expected Apple Passwords export format.`
    );
  }

  const get = (row, i) => (i >= 0 && i < row.length ? row[i].trim() : "");

  return rows.slice(1).map((row, n) => {
    const url = get(row, iUrl);
    const domain = extractDomain(url);
    const username = get(row, iUser);
    const title =
      cleanServiceTitle(get(row, iTitle), domain, username) ||
      domain ||
      `Entry ${n + 1}`;
    return {
      id: String(n + 1),
      title,
      url: url.split(",")[0].trim(),
      domain,
      username,
      password: get(row, iPass),
      notes: get(row, iNotes),
      otpauth: get(row, iOtp),
    };
  });
}

/**
 * Encrypts a JSON-serializable payload into the WebCrypto-compatible vault envelope.
 */
export function encryptVault(payload, masterPassword) {
  const salt = crypto.randomBytes(SALT_BYTES);
  const iv = crypto.randomBytes(IV_BYTES);
  const key = crypto.pbkdf2Sync(
    masterPassword,
    salt,
    KDF_ITERATIONS,
    32,
    "sha256"
  );

  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const plaintext = Buffer.from(JSON.stringify(payload), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  // WebCrypto AES-GCM expects ciphertext and 16-byte auth tag concatenated.
  const combined = Buffer.concat([ciphertext, authTag]);

  return {
    v: 1,
    kdf: "PBKDF2-SHA256",
    iterations: KDF_ITERATIONS,
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    data: combined.toString("base64"),
  };
}

function promptHidden(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
      terminal: true,
    });

    const originalWrite = rl._writeToOutput;
    rl._writeToOutput = function (str) {
      if (str.includes(question) || str === "\n" || str === "\r\n") {
        originalWrite.call(this, str);
      }
    };

    rl.question(question, (answer) => {
      rl.close();
      process.stdout.write("\n");
      resolve(answer);
    });
  });
}

async function main() {
  const rawArgs = process.argv.slice(2);
  const doSync = rawArgs.includes("--sync");
  const args = rawArgs.filter((a) => a !== "--sync");

  if (args.length < 1 || args.includes("-h") || args.includes("--help")) {
    console.log("Usage: node pack.mjs <Passwords.csv> [vault.enc] [--sync]");
    process.exit(args.length < 1 ? 1 : 0);
  }

  const inputPath = path.resolve(args[0]);
  const outputPath = path.resolve(args[1] || "vault.enc");

  if (!fs.existsSync(inputPath)) {
    console.error(`Input file not found: ${inputPath}`);
    process.exit(1);
  }

  const csvText = fs.readFileSync(inputPath, "utf8");
  const entries = csvToEntries(csvText);

  const password = await promptHidden("Master password: ");
  if (password.length < 8) {
    console.error("Master password must be at least 8 characters.");
    process.exit(1);
  }
  const confirm = await promptHidden("Confirm master password: ");
  if (password !== confirm) {
    console.error("Passwords do not match.");
    process.exit(1);
  }

  const payload = {
    v: 1,
    exportedAt: new Date().toISOString(),
    entries,
  };

  const envelope = encryptVault(payload, password);
  fs.writeFileSync(outputPath, JSON.stringify(envelope), { mode: 0o600 });

  console.log(`Encrypted ${entries.length} entries -> ${outputPath}`);
  console.log("Reminder: delete the plaintext CSV once you have verified the vault.");

  if (doSync) {
    await syncVault(outputPath);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  main().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}
