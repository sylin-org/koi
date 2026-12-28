"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const zlib = require("node:zlib");

const pkg = require("../package.json");
const checksums = require("../checksums.json");
const {
  resolveTarget,
  pinnedChecksumFor,
  verifyChecksum,
  sha256Hex,
  extractFromTarGz,
  extractFromZip,
} = require("../bin/install");

function makeTarEntry(name, payload) {
  const data = Buffer.from(payload);
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, Math.min(name.length, 100), "utf8");
  header.write("0000755\0", 100, 8, "ascii");
  header.write("0000000\0", 108, 8, "ascii");
  header.write("0000000\0", 116, 8, "ascii");
  header.write(data.length.toString(8).padStart(11, "0") + "\0", 124, 12, "ascii");
  header.write("00000000000\0", 136, 12, "ascii");
  header.fill(0x20, 148, 156);
  header[156] = 48; // '0' regular file
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += header[i];
  header.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "ascii");
  const pad = (512 - (data.length % 512)) % 512;
  return Buffer.concat([header, data, Buffer.alloc(pad, 0)]);
}

function makeZip(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;

  for (const [name, raw] of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const data = Buffer.from(raw);
    const comp = zlib.deflateRawSync(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(8, 8); // DEFLATE
    local.writeUInt32LE(comp.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    localParts.push(local, nameBuf, comp);

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(8, 10);
    cd.writeUInt32LE(comp.length, 20);
    cd.writeUInt32LE(data.length, 24);
    cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(offset, 42);
    cdParts.push(cd, nameBuf);

    offset += local.length + nameBuf.length + comp.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, cdBuf, eocd]);
}

test("resolves all supported platform/arch/libc combinations", () => {
  assert.equal(
    resolveTarget("win32", "x64", "2.0.0").archive,
    "koi-2.0.0-x86_64-pc-windows-msvc.zip"
  );
  assert.equal(
    resolveTarget("darwin", "x64", "2.0.0").archive,
    "koi-2.0.0-x86_64-apple-darwin.tar.gz"
  );
  assert.equal(
    resolveTarget("darwin", "arm64", "2.0.0").archive,
    "koi-2.0.0-aarch64-apple-darwin.tar.gz"
  );
  assert.equal(
    resolveTarget("linux", "x64", "2.0.0", "gnu").archive,
    "koi-2.0.0-x86_64-unknown-linux-gnu.tar.gz"
  );
  assert.equal(
    resolveTarget("linux", "x64", "2.0.0", "musl").archive,
    "koi-2.0.0-x86_64-unknown-linux-musl.tar.gz"
  );
  assert.equal(
    resolveTarget("linux", "arm64", "2.0.0", "gnu").archive,
    "koi-2.0.0-aarch64-unknown-linux-gnu.tar.gz"
  );
  assert.equal(
    resolveTarget("linux", "arm64", "2.0.0", "musl").archive,
    "koi-2.0.0-aarch64-unknown-linux-musl.tar.gz"
  );
  assert.throws(() => resolveTarget("freebsd", "x64", "2.0.0"), /Unsupported platform/);
});

test("checksums.json version matches package.json and pins the original seven targets", () => {
  assert.equal(checksums.version, pkg.version);
  assert.equal(checksums.algorithm, "sha256");
  const expectedTargets = [
    ["win32", "x64", null],
    ["darwin", "x64", null],
    ["darwin", "arm64", null],
    ["linux", "x64", "gnu"],
    ["linux", "x64", "musl"],
    ["linux", "arm64", "gnu"],
    ["linux", "arm64", "musl"],
  ];
  for (const [platform, arch, libc] of expectedTargets) {
    const { archive } = resolveTarget(platform, arch, pkg.version, libc);
    const hash = pinnedChecksumFor(archive);
    assert.match(hash || "", /^[0-9a-f]{64}$/, `missing pinned hash for ${archive}`);
  }
});

test("verifyChecksum accepts exact digest and rejects tampered bytes", () => {
  const payload = Buffer.from("koi-test-archive-bytes");
  const digest = sha256Hex(payload);
  assert.equal(verifyChecksum(payload, digest, "koi-test"), digest);
  assert.throws(
    () => verifyChecksum(Buffer.from("tampered"), digest, "koi-test"),
    /SHA-256 mismatch/
  );
  assert.throws(
    () => verifyChecksum(payload, "not-a-hash", "koi-test"),
    /Invalid expected SHA-256/
  );
});

test("extractFromTarGz extracts koi and koi-k8s and ignores path traversal", () => {
  const tar = Buffer.concat([
    makeTarEntry("../evil", "nope"),
    makeTarEntry("koi", "koi-elf-binary"),
    makeTarEntry("koi-k8s", "k8s-elf-binary"),
    makeTarEntry("README.md", "docs"),
    Buffer.alloc(1024, 0),
  ]);
  const gz = zlib.gzipSync(tar);
  const extracted = extractFromTarGz(gz, ["koi", "koi-k8s"]);
  assert.equal(extracted.get("koi").toString("utf8"), "koi-elf-binary");
  assert.equal(extracted.get("koi-k8s").toString("utf8"), "k8s-elf-binary");
  assert.equal(extracted.size, 2);
});

test("extractFromZip extracts koi.exe and koi-k8s.exe safely", () => {
  const zip = makeZip([
    ["koi.exe", "koi-pe-binary"],
    ["koi-k8s.exe", "k8s-pe-binary"],
    ["README.md", "docs"],
  ]);
  const extracted = extractFromZip(zip, ["koi.exe", "koi-k8s.exe"]);
  assert.equal(extracted.get("koi.exe").toString("utf8"), "koi-pe-binary");
  assert.equal(extracted.get("koi-k8s.exe").toString("utf8"), "k8s-pe-binary");
  assert.equal(extracted.size, 2);
});

test("published and reference SDKs parse the shared KOI/2 contract", async () => {
  const fs = require("node:fs");
  const fixture = require("../../../docs/spec/conformance/member.json");
  const clients = ["../lib/koi-client.mjs", "../../../sdk/node/koi-client.mjs"];
  assert.deepEqual(...clients.map(p => fs.readFileSync(require.resolve(p))));
  for (const path of clients) {
    const sdk = await import(path);
    assert.equal(typeof sdk.KoiClient, "function");
    assert.equal(typeof sdk.KoiApiError, "function");
    for (const { line } of fixture.valid) {
      const [, kind, name, ...ids] = line.trimEnd().split(" ");
      const parsed = sdk.parseKoi2Preface(line);
      assert.equal(parsed?.kind, kind);
      assert.equal(parsed.name, name);
      assert.equal(parsed.targetKeyId, ids.at(-1));
      assert.equal(parsed.callerKeyId, kind === "member" ? ids[0] : undefined);
    }
    for (const bad of fixture.invalid) assert.equal(sdk.parseKoi2Preface(bad), null);
  }
});

test("read-only npm install falls back only on filesystem permission errors", () => {
  const { installWithFallback, cacheDirectory } = require("../bin/install");
  for (const code of ["EROFS", "EACCES"]) {
    const calls = [];
    const dir = installWithFallback(dest => {
      calls.push(dest);
      if (calls.length === 1) throw Object.assign(new Error(code), {code});
      return dest;
    });
    assert.equal(dir, cacheDirectory());
    assert.equal(calls.length, 2);
    assert.ok(dir.endsWith(require("node:path").join("sylin","koi",pkg.version)));
  }
  assert.throws(() => installWithFallback(() => { throw new Error("checksum"); }), /checksum/);
});

test("32-bit Linux always uses the static archive", () => {
  assert.match(resolveTarget("linux","ia32",pkg.version,"gnu").archive,/i686-unknown-linux-musl\.tar\.gz$/);
});
