#!/usr/bin/env node
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const https = require("node:https");
const path = require("node:path");
const zlib = require("node:zlib");

const pkg = require("../package.json");
const checksums = require("../checksums.json");

const REPO = process.env.KOI_RELEASE_REPO || "sylin-org/koi";
const VENDOR_DIR = path.join(__dirname, "..", "vendor");
const PROGRAMS = ["koi", "koi-k8s"];

function detectLinuxLibc() {
  if (process.env.KOI_LINUX_LIBC === "musl") return "musl";
  if (process.env.KOI_LINUX_LIBC === "gnu") return "gnu";
  try {
    const report = process.report && process.report.getReport();
    if (report && report.header && report.header.glibcVersionRuntime) {
      return "gnu";
    }
  } catch {
    // Fall through to filesystem check.
  }
  try {
    if (fs.existsSync("/etc/alpine-release")) return "musl";
    const entries = fs.readdirSync("/lib");
    if (entries.some((name) => name.startsWith("ld-musl-"))) return "musl";
  } catch {
    // Default to musl-free gnu target when libc cannot be inspected.
  }
  return "gnu";
}

const TARGETS = new Map([
  ["linux/ia32/", "i686-unknown-linux-musl"],
  ["linux/x64/gnu", "x86_64-unknown-linux-gnu"],
  ["linux/x64/musl", "x86_64-unknown-linux-musl"],
  ["linux/arm64/gnu", "aarch64-unknown-linux-gnu"],
  ["linux/arm64/musl", "aarch64-unknown-linux-musl"],
  ["darwin/x64/", "x86_64-apple-darwin"],
  ["darwin/arm64/", "aarch64-apple-darwin"],
  ["win32/x64/", "x86_64-pc-windows-msvc"],
]);

function resolveTarget(
  platform = process.platform,
  arch = process.arch,
  version = pkg.version,
  libc = platform === "linux" ? detectLinuxLibc() : null
) {
  const variant = platform === "linux" && arch !== "ia32"
    ? (libc === "musl" ? "musl" : "gnu") : "";
  const triple = TARGETS.get([platform, arch, variant].join("/"));
  if (!triple) throw new Error("Unsupported platform " + platform + "-" + arch);
  const format = platform === "win32" ? "zip" : "tar.gz";
  const ext = platform === "win32" ? ".exe" : "";

  return {
    triple,
    format,
    ext,
    archive: `koi-${version}-${triple}.${format}`,
    bins: PROGRAMS.map((name) => `${name}${ext}`),
  };
}

function binaryPath(
  program = "koi",
  platform = process.platform,
  arch = process.arch
) {
  if (!PROGRAMS.includes(program)) {
    throw new Error(`Unknown program '${program}'`);
  }
  const target = resolveTarget(platform, arch);
  return path.join(VENDOR_DIR, `${program}${target.ext}`);
}

function sha256Hex(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

function verifyChecksum(buffer, expectedHash, label) {
  if (!/^[0-9a-f]{64}$/i.test(expectedHash || "")) {
    throw new Error(`Invalid expected SHA-256 hash for ${label}`);
  }
  const actual = sha256Hex(buffer);
  if (actual !== expectedHash.toLowerCase()) {
    throw new Error(
      `SHA-256 mismatch for ${label}: expected ${expectedHash.toLowerCase()}, got ${actual}`
    );
  }
  return actual;
}

function pinnedChecksumFor(archive, manifest = checksums) {
  if (
    manifest &&
    manifest.archives &&
    typeof manifest.archives[archive] === "string" &&
    manifest.archives[archive].length === 64
  ) {
    return manifest.archives[archive].toLowerCase();
  }
  return null;
}

function downloadBuffer(url, redirects = 0) {
  if (redirects > 5) {
    return Promise.reject(new Error(`Too many redirects fetching ${url}`));
  }
  return new Promise((resolve, reject) => {
    const req = https.get(
      url,
      { headers: { "User-Agent": `@sylin-org/koi/${pkg.version}` } },
      (res) => {
        if (
          res.statusCode >= 300 &&
          res.statusCode < 400 &&
          res.headers.location
        ) {
          res.resume();
          const next = new URL(res.headers.location, url).toString();
          resolve(downloadBuffer(next, redirects + 1));
          return;
        }
        if (res.statusCode !== 200) {
          res.resume();
          reject(new Error(`HTTP ${res.statusCode} fetching ${url}`));
          return;
        }
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve(Buffer.concat(chunks)));
        res.on("error", reject);
      }
    );
    req.on("error", reject);
  });
}

function readCString(buf, start, end) {
  const slice = buf.subarray(start, end);
  const zero = slice.indexOf(0);
  return (zero === -1 ? slice : slice.subarray(0, zero)).toString("utf8");
}

function extractFromTarGz(gzBuffer, wantedNames) {
  const wanted = new Set(wantedNames);
  const tar = zlib.gunzipSync(gzBuffer);
  const found = new Map();
  let offset = 0;

  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;

    const name = readCString(header, 0, 100);
    const prefix = readCString(header, 345, 500);
    const fullName = prefix ? `${prefix}/${name}` : name;
    const sizeRaw = readCString(header, 124, 136).trim();
    const size = sizeRaw ? parseInt(sizeRaw, 8) : 0;
    const typeFlag = header[156];

    if (!Number.isFinite(size) || size < 0) {
      throw new Error(`Invalid tar entry size for '${fullName}'`);
    }
    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > tar.length) {
      throw new Error(`Truncated tar archive at '${fullName}'`);
    }

    const isRegular = typeFlag === 0 || typeFlag === 48; // '\0' or '0'
    if (isRegular && wanted.has(fullName) && !fullName.includes("/") && !fullName.includes("\\")) {
      found.set(fullName, Buffer.from(tar.subarray(dataStart, dataEnd)));
    }

    offset = dataStart + Math.ceil(size / 512) * 512;
  }

  for (const name of wantedNames) {
    if (!found.has(name)) {
      throw new Error(`Archive is missing expected binary '${name}'`);
    }
  }
  return found;
}

function extractFromZip(zipBuffer, wantedNames) {
  const wanted = new Set(wantedNames);
  const found = new Map();

  // Locate End of Central Directory record (0x06054b50) from the end of the file.
  const minPos = Math.max(0, zipBuffer.length - 65557);
  let eocd = -1;
  for (let i = zipBuffer.length - 22; i >= minPos; i--) {
    if (zipBuffer.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd === -1) {
    throw new Error("Invalid ZIP archive: End of Central Directory not found");
  }

  const cdEntries = zipBuffer.readUInt16LE(eocd + 10);
  const cdOffset = zipBuffer.readUInt32LE(eocd + 16);
  let pos = cdOffset;

  for (let i = 0; i < cdEntries; i++) {
    if (pos + 46 > zipBuffer.length || zipBuffer.readUInt32LE(pos) !== 0x02014b50) {
      throw new Error("Invalid ZIP central directory entry");
    }
    const method = zipBuffer.readUInt16LE(pos + 10);
    const compSize = zipBuffer.readUInt32LE(pos + 20);
    const uncompSize = zipBuffer.readUInt32LE(pos + 24);
    const nameLen = zipBuffer.readUInt16LE(pos + 28);
    const extraLen = zipBuffer.readUInt16LE(pos + 30);
    const commentLen = zipBuffer.readUInt16LE(pos + 32);
    const localOffset = zipBuffer.readUInt32LE(pos + 42);
    const name = zipBuffer.subarray(pos + 46, pos + 46 + nameLen).toString("utf8");
    pos += 46 + nameLen + extraLen + commentLen;

    if (!wanted.has(name) || name.includes("/") || name.includes("\\")) {
      continue;
    }

    if (localOffset + 30 > zipBuffer.length || zipBuffer.readUInt32LE(localOffset) !== 0x04034b50) {
      throw new Error(`Invalid ZIP local header for '${name}'`);
    }
    const localNameLen = zipBuffer.readUInt16LE(localOffset + 26);
    const localExtraLen = zipBuffer.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const compressed = zipBuffer.subarray(dataStart, dataStart + compSize);

    let output;
    if (method === 0) {
      output = Buffer.from(compressed);
    } else if (method === 8) {
      output = zlib.inflateRawSync(compressed);
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} for '${name}'`);
    }

    if (output.length !== uncompSize) {
      throw new Error(`ZIP size mismatch for '${name}': expected ${uncompSize}, got ${output.length}`);
    }
    found.set(name, output);
  }

  for (const name of wantedNames) {
    if (!found.has(name)) {
      throw new Error(`Archive is missing expected binary '${name}'`);
    }
  }
  return found;
}

function writeAtomicExecutable(dest, data) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const tmp = `${dest}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmp, data, { mode: 0o755, flag: "wx" });
  fs.renameSync(tmp, dest);
  if (process.platform !== "win32") {
    fs.chmodSync(dest, 0o755);
  }
}

function cacheDirectory(env = process.env, platform = process.platform) {
  const base = platform === "win32" ? env.LOCALAPPDATA : env.XDG_CACHE_HOME;
  return path.join(base && path.isAbsolute(base) ? base : path.join(require("node:os").homedir(), ".cache"),
    "sylin", "koi", pkg.version);
}

function installWithFallback(write, vendor = VENDOR_DIR, cache = cacheDirectory) {
  try {
    return write(vendor);
  } catch (error) {
    if (!["EACCES", "EROFS", "EPERM"].includes(error.code)) throw error;
    return write(cache());
  }
}

async function ensureBinary(program = "koi") {
  const target = resolveTarget();
  const requested = binaryPath(program);
  if (fs.existsSync(requested)) {
    return requested;
  }

  const tag = process.env.KOI_RELEASE_TAG || `v${pkg.version}`;
  const baseUrl = `https://github.com/${REPO}/releases/download/${tag}`;

  const expected = pinnedChecksumFor(target.archive);
  if (!expected || checksums.version !== pkg.version || checksums.algorithm !== "sha256") {
    throw new Error(`Missing release pin for ${target.archive}`);
  }
  const cache = cacheDirectory();
  const archive = path.join(cache, target.archive);
  const cached = fs.existsSync(archive);
  const archiveData = cached ? fs.readFileSync(archive) : await downloadBuffer(`${baseUrl}/${target.archive}`);
  verifyChecksum(archiveData, expected, target.archive);

  const extracted =
    target.format === "zip"
      ? extractFromZip(archiveData, target.bins)
      : extractFromTarGz(archiveData, target.bins);

  const install = (dir) => {
    if (dir === cache && !cached) writeAtomicExecutable(archive, archiveData);
    for (const [binName, bytes] of extracted.entries()) {
      const file = path.join(dir, binName);
      if (!fs.existsSync(file) || !fs.readFileSync(file).equals(bytes)) writeAtomicExecutable(file, bytes);
    }
    return path.join(dir, path.basename(requested));
  };
  return cached ? install(cache) : installWithFallback(install);
}

module.exports = {
  supportedTargets: () => Array.from(TARGETS.keys(), key => {
    const [os, arch, libc] = key.split("/");
    return resolveTarget(os, arch, pkg.version, libc).triple;
  }),
  cacheDirectory, installWithFallback,
  ensureBinary,
  binaryPath,
  resolveTarget,
  detectLinuxLibc,
  pinnedChecksumFor,
  verifyChecksum,
  sha256Hex,
  extractFromTarGz,
  extractFromZip,
  PROGRAMS,
};

if (require.main === module) {
  if (process.env.KOI_SKIP_DOWNLOAD === "1") {
    process.exit(0);
  }
  ensureBinary("koi")
    .then((p) => {
      console.log(`koi: ready at ${p}`);
    })
    .catch((err) => {
      console.warn(`koi: deferred download (${err.message})`);
    });
}
