#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const { binaryPath, ensureBinary } = require("./install");

async function main() {
  let bin = binaryPath("koi-k8s");
  if (!fs.existsSync(bin)) {
    bin = await ensureBinary("koi-k8s");
  }
  const res = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
  if (res.error) {
    console.error(`koi-k8s: failed to launch ${bin}: ${res.error.message}`);
    process.exit(1);
  }
  process.exit(res.status ?? 0);
}

main().catch((err) => {
  console.error(`koi-k8s: ${err.message}`);
  process.exit(1);
});
