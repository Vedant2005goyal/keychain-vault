#!/usr/bin/env node

import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { renderQrTerminal } from "./qr.mjs";

const DEFAULT_APP_URL = "https://vedant2005goyal.github.io/keychain-vault/";
const TIMEOUT_MS = 5 * 60 * 1000;

/**
 * Serves an encrypted vault file once over a temporary cloudflared HTTPS tunnel
 * and prints a scannable QR code for the web app.
 */
export async function syncVault(vaultPath, appUrl = DEFAULT_APP_URL) {
  const resolved = path.resolve(vaultPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Vault file not found: ${resolved}`);
  }

  const vaultBytes = fs.readFileSync(resolved);
  const parsed = JSON.parse(vaultBytes.toString("utf8"));
  if (parsed?.v !== 1 || !parsed?.data) {
    throw new Error("Invalid vault.enc format.");
  }

  const token = crypto.randomBytes(18).toString("base64url");
  let served = false;
  let tunnelProc = null;
  let timeoutId = null;

  const server = http.createServer((req, res) => {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
    res.setHeader("Cache-Control", "no-store");

    if (req.method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === "GET" && req.url === `/${token}` && !served) {
      served = true;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(vaultBytes);
      console.log("\n✓ Vault transferred to phone! Closing tunnel...");
      setTimeout(cleanup, 500);
      return;
    }

    res.writeHead(404);
    res.end("Not found");
  });

  function cleanup() {
    clearTimeout(timeoutId);
    server.close();
    if (tunnelProc && !tunnelProc.killed) {
      tunnelProc.kill("SIGTERM");
    }
  }

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();

  return new Promise((resolve, reject) => {
    let urlFound = false;
    tunnelProc = spawn(
      "cloudflared",
      ["tunnel", "--url", `http://127.0.0.1:${port}`],
      { stdio: ["ignore", "pipe", "pipe"] }
    );

    const handleOutput = (chunk) => {
      if (urlFound) return;
      const match = chunk.toString("utf8").match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/);
      if (!match) return;
      urlFound = true;

      const syncEndpoint = `${match[0]}/${token}`;
      const fullUrl = `${appUrl}#sync=${syncEndpoint}`;

      console.log("\nScan this QR code with your phone camera to sync vault.enc:\n");
      console.log(renderQrTerminal(fullUrl));
      console.log(`\nOr open: ${fullUrl}`);
      console.log("\nWaiting for phone to download (auto-closes in 5 min, Ctrl+C to cancel)...");
    };

    tunnelProc.stdout.on("data", handleOutput);
    tunnelProc.stderr.on("data", handleOutput);

    tunnelProc.on("error", (err) => {
      cleanup();
      reject(
        new Error(
          `Failed to start cloudflared (${err.message}). Install with: brew install cloudflared`
        )
      );
    });

    tunnelProc.on("close", () => {
      cleanup();
      resolve(served);
    });

    process.on("SIGINT", () => {
      console.log("\nCancelled.");
      cleanup();
    });

    timeoutId = setTimeout(() => {
      if (!served) console.log("\nTimed out after 5 minutes.");
      cleanup();
    }, TIMEOUT_MS);
  });
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes("-h") || args.includes("--help")) {
    console.log("Usage: node sync.mjs [vault.enc] [app-url]");
    process.exit(0);
  }
  const vaultPath = args[0] || "vault.enc";
  const appUrl = args[1] || DEFAULT_APP_URL;
  await syncVault(vaultPath, appUrl);
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href
) {
  main().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}
