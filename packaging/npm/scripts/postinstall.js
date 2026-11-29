#!/usr/bin/env node
"use strict";

const { execFileSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");

const OFFICIAL_KEY_PIN_FP = "SHA256:NWAw8jK8DjgH48oD/JuX9O0E438pCC+rpEdGisgMBFk=";
const DEFAULT_DL_BASE = "https://fatext.com/dl";
const DEFAULT_KEY_URL = "https://fatext.com/k/ftx_fatextoffice.pem";

function targetSpec() {
  const platMap = { darwin: "macos", linux: "linux", win32: "windows" };
  const archMap = { arm64: "arm64", x64: "x64" };
  const targetOs = platMap[process.platform];
  const targetArch = archMap[process.arch];
  if (!targetOs || !targetArch) {
    throw new Error(`Unsupported platform/arch: ${process.platform}/${process.arch}`);
  }
  const ext = targetOs === "windows" ? "zip" : "tar.gz";
  const binName = targetOs === "windows" ? "fatext.exe" : "fatext";
  return { targetOs, targetArch, ext, binName };
}

function vendorDir() {
  return path.resolve(__dirname, "..", "vendor");
}

function binaryPath() {
  const { binName } = targetSpec();
  return path.join(vendorDir(), binName);
}

function downloadBuffer(rawUrl, redirectsLeft = 5) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(rawUrl);
    const mod = parsed.protocol === "http:" ? http : https;
    const req = mod.get(
      parsed,
      { headers: { "User-Agent": "fatext-cli-npm-installer/1.0" }, timeout: 30000 },
      (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          if (redirectsLeft <= 0) {
            reject(new Error(`Too many redirects fetching ${rawUrl}`));
            return;
          }
          const next = new URL(res.headers.location, parsed).toString();
          resolve(downloadBuffer(next, redirectsLeft - 1));
          return;
        }
        if (res.statusCode !== 200) {
          res.resume();
          reject(new Error(`HTTP ${res.statusCode} fetching ${rawUrl}`));
          return;
        }
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve(Buffer.concat(chunks)));
      }
    );
    req.on("timeout", () => {
      req.destroy(new Error(`Timeout fetching ${rawUrl}`));
    });
    req.on("error", reject);
  });
}

function findExpectedSha(sumsText, assetName) {
  for (const rawLine of sumsText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const m = line.match(/^([a-fA-F0-9]{64})\s+\*?(\.\/)?(.+)$/);
    if (!m) continue;
    if (m[3].trim() === assetName) {
      return m[1].toLowerCase();
    }
  }
  return "";
}

function decodeSignature(sigBuf) {
  const txt = sigBuf.toString("utf8").trim();
  if (/^[A-Za-z0-9+/=\s]+$/.test(txt) && txt.length >= 64) {
    const cleaned = txt.replace(/\s+/g, "");
    const decoded = Buffer.from(cleaned, "base64");
    if (decoded.length >= 128) return decoded;
  }
  return sigBuf;
}

function verifyOfficialKeyAndSums(keyUrl, pemBuf, sumsBuf, sigBuf) {
  const pubKey = crypto.createPublicKey(pemBuf);
  const spkiDer = pubKey.export({ type: "spki", format: "der" });
  const actualFp = "SHA256:" + crypto.createHash("sha256").update(spkiDer).digest("base64");

  let expectedFp = (process.env.FATEXT_OFFICIAL_KEY_FP || "").trim();
  if (!expectedFp) {
    if (
      keyUrl === "https://fatext.com/k/ftx_fatextoffice.pem" ||
      keyUrl === "https://www.fatext.com/k/ftx_fatextoffice.pem"
    ) {
      expectedFp = OFFICIAL_KEY_PIN_FP;
    }
  }
  if (expectedFp && actualFp !== expectedFp) {
    throw new Error(`Official key fingerprint mismatch: expected=${expectedFp} actual=${actualFp}`);
  }

  const rawSig = decodeSignature(sigBuf);
  const ok = crypto.verify(
    "sha256",
    sumsBuf,
    {
      key: pubKey,
      padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
      saltLength: 32,
    },
    rawSig
  );
  if (!ok) {
    throw new Error("RSA-PSS signature verification failed on SHA256SUMS");
  }
}

function findFileRecursive(dir, filename) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      const hit = findFileRecursive(full, filename);
      if (hit) return hit;
    } else if (entry.isFile() && entry.name === filename) {
      return full;
    }
  }
  return "";
}

async function ensureInstalled() {
  if (process.env.FATEXT_NPM_SKIP_DOWNLOAD === "1") {
    return "";
  }
  const dest = binaryPath();
  if (fs.existsSync(dest)) {
    return dest;
  }

  const pkg = require("../package.json");
  const version = String(process.env.FATEXT_VERSION || pkg.version || "").replace(/^v/, "");
  const dlBase = (process.env.FATEXT_DL_BASE || DEFAULT_DL_BASE).replace(/\/+$/, "");
  const keyUrl = process.env.FATEXT_OFFICIAL_KEY_URL || DEFAULT_KEY_URL;
  const { targetOs, targetArch, ext, binName } = targetSpec();
  const asset = version ? `fatext-v${version}-${targetOs}-${targetArch}.${ext}` : `fatext-${targetOs}-${targetArch}.${ext}`;

  const [sumsBuf, sigBuf, pemBuf, archiveBuf] = await Promise.all([
    downloadBuffer(`${dlBase}/SHA256SUMS`),
    downloadBuffer(`${dlBase}/SHA256SUMS.sig`),
    downloadBuffer(keyUrl),
    downloadBuffer(`${dlBase}/${asset}`),
  ]);

  verifyOfficialKeyAndSums(keyUrl, pemBuf, sumsBuf, sigBuf);

  const expectedSha = findExpectedSha(sumsBuf.toString("utf8"), asset);
  if (!expectedSha) {
    throw new Error(`Checksum entry for ${asset} not found in SHA256SUMS`);
  }
  const actualSha = crypto.createHash("sha256").update(archiveBuf).digest("hex");
  if (actualSha !== expectedSha) {
    throw new Error(`SHA256 mismatch for ${asset}: expected=${expectedSha} actual=${actualSha}`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fatext-npm-"));
  try {
    const archivePath = path.join(tmpDir, asset);
    const extractDir = path.join(tmpDir, "extract");
    fs.mkdirSync(extractDir, { recursive: true });
    fs.writeFileSync(archivePath, archiveBuf);

    if (ext === "tar.gz") {
      execFileSync("tar", ["-xzf", archivePath, "-C", extractDir], { stdio: "pipe" });
    } else {
      execFileSync(
        "powershell",
        [
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          `Expand-Archive -LiteralPath '${archivePath.replace(/'/g, "''")}' -DestinationPath '${extractDir.replace(/'/g, "''")}' -Force`,
        ],
        { stdio: "pipe" }
      );
    }

    const found = findFileRecursive(extractDir, binName);
    if (!found) {
      throw new Error(`Binary ${binName} not found inside ${asset}`);
    }

    fs.mkdirSync(vendorDir(), { recursive: true });
    const tmpDest = `${dest}.tmp-${process.pid}`;
    fs.copyFileSync(found, tmpDest);
    if (process.platform !== "win32") {
      fs.chmodSync(tmpDest, 0o755);
    }
    fs.renameSync(tmpDest, dest);
    return dest;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

if (require.main === module) {
  ensureInstalled().catch((err) => {
    console.error(`fatext-cli postinstall failed: ${err && err.message ? err.message : String(err)}`);
    process.exit(1);
  });
}

module.exports = { binaryPath, ensureInstalled, targetSpec, verifyOfficialKeyAndSums };
