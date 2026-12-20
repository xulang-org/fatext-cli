#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { binaryPath, ensureInstalled } = require("../scripts/postinstall");

async function main() {
  const bin = binaryPath();
  if (!fs.existsSync(bin)) {
    await ensureInstalled();
  }
  const res = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
  if (res.error) {
    console.error(`fatext-cli: failed to launch binary: ${res.error.message}`);
    process.exit(1);
  }
  if (res.signal) {
    process.kill(process.pid, res.signal);
    return;
  }
  process.exit(typeof res.status === "number" ? res.status : 1);
}

main().catch((err) => {
  console.error(`fatext-cli: ${err && err.message ? err.message : String(err)}`);
  process.exit(1);
});
