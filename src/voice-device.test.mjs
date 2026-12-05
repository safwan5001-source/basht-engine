// B8-3: the voice device identity and token file (src/voice-device.js). Synthetic temp dirs only.
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { createVoiceDeviceProvider, VOICE_DEVICE_FILE, VOICE_DIR_NAME, buildDevicePayloadV3, loadOrCreateVoiceDevice, rawPublicKey, readVoiceTokenFile, signedDeviceBlock, voiceDevicePath, voiceTokenPath, writeVoiceToken } from "./voice-device.js";

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "voice-device-test-"));
const mode = (f) => fs.statSync(f).mode & 0o777;
const TOKEN = "dt_synthetic-device-token-0123456789abcdef";

test("identity: created once, 0600 file in a 0700 dir, the same one on every load, deviceId = sha256(raw public key)", () => {
  const dir = tmp();
  const a = loadOrCreateVoiceDevice(dir);
  const file = voiceDevicePath(dir);
  assert.equal(mode(file), 0o600); assert.equal(mode(path.dirname(file)), 0o700);
  const b = loadOrCreateVoiceDevice(dir);
  assert.equal(a.deviceId, b.deviceId); assert.equal(a.publicKeyRaw, b.publicKeyRaw);
  const raw = rawPublicKey(a.publicKeyPem);
  assert.equal(raw.length, 32);
  assert.equal(a.deviceId, crypto.createHash("sha256").update(raw).digest("hex"));
  assert.equal(a.publicKeyRaw, raw.toString("base64url"));
  assert.deepEqual(fs.readdirSync(path.dirname(file)), [VOICE_DEVICE_FILE], "no temp file is left behind");
});

test("identity: a lax file mode is tightened on load, never trusted", () => {
  const dir = tmp(); loadOrCreateVoiceDevice(dir);
  fs.chmodSync(voiceDevicePath(dir), 0o644); fs.chmodSync(path.dirname(voiceDevicePath(dir)), 0o755);
  loadOrCreateVoiceDevice(dir);
  assert.equal(mode(voiceDevicePath(dir)), 0o600); assert.equal(mode(path.dirname(voiceDevicePath(dir))), 0o700);
});

test("NEGATIVE: an unreadable, invalid or inconsistent identity file is an error and is NEVER replaced (a new identity would be an unapproved device)", () => {
  for (const body of ["not json", "{}", JSON.stringify({ v: 2 }), "x".repeat(9000)]) {
    const dir = tmp(); fs.mkdirSync(path.join(dir, VOICE_DIR_NAME), { mode: 0o700 }); fs.writeFileSync(voiceDevicePath(dir), body, { mode: 0o600 });
    assert.throws(() => loadOrCreateVoiceDevice(dir), /voice device/);
    assert.equal(fs.readFileSync(voiceDevicePath(dir), "utf8"), body, "the broken file is left untouched");
  }
  // a private key that does not belong to the public key
  const dir = tmp(); loadOrCreateVoiceDevice(dir);
  const rec = JSON.parse(fs.readFileSync(voiceDevicePath(dir), "utf8"));
  rec.privateKeyPem = crypto.generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
  fs.writeFileSync(voiceDevicePath(dir), JSON.stringify(rec));
  assert.throws(() => loadOrCreateVoiceDevice(dir), /inconsistent/);
});

test("NEGATIVE: an RSA key or a wrong deviceId in the file is refused", () => {
  const dir = tmp(); loadOrCreateVoiceDevice(dir);
  const rec = JSON.parse(fs.readFileSync(voiceDevicePath(dir), "utf8"));
  fs.writeFileSync(voiceDevicePath(dir), JSON.stringify({ ...rec, deviceId: "0".repeat(64) }));
  assert.throws(() => loadOrCreateVoiceDevice(dir), /inconsistent/);
  const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  fs.writeFileSync(voiceDevicePath(dir), JSON.stringify({ v: 1, publicKeyPem: rsa.publicKey.export({ type: "spki", format: "pem" }), privateKeyPem: rsa.privateKey.export({ type: "pkcs8", format: "pem" }) }));
  assert.throws(() => loadOrCreateVoiceDevice(dir), /inconsistent/);
});

test("NEGATIVE: a symlink as the voice dir or as the identity file is refused, a relative state dir is refused", () => {
  const dir = tmp(); const other = tmp();
  fs.symlinkSync(other, path.join(dir, VOICE_DIR_NAME));
  assert.throws(() => loadOrCreateVoiceDevice(dir), /not a plain directory/);
  assert.deepEqual(fs.readdirSync(other), [], "nothing was written through the link");
  const dir2 = tmp(); fs.mkdirSync(path.join(dir2, VOICE_DIR_NAME), { mode: 0o700 });
  fs.symlinkSync(path.join(other, "target"), voiceDevicePath(dir2)); // dangling
  assert.throws(() => loadOrCreateVoiceDevice(dir2), /voice device/);
  assert.deepEqual(fs.readdirSync(other), [], "a dangling link is not created through");
  assert.throws(() => loadOrCreateVoiceDevice("relative/dir"), /absolute/);
});

test("concurrent creation: a second creator never overwrites the first (create-if-absent), both end with the same identity", () => {
  const dir = tmp();
  const a = loadOrCreateVoiceDevice(dir);
  const before = fs.readFileSync(voiceDevicePath(dir), "utf8");
  for (let i = 0; i < 5; i++) assert.equal(loadOrCreateVoiceDevice(dir).deviceId, a.deviceId);
  assert.equal(fs.readFileSync(voiceDevicePath(dir), "utf8"), before);
});

test("token file: 0600, atomic replace, trimmed read; garbage / oversized / symlink / absent => null, never throws", () => {
  const dir = tmp(); loadOrCreateVoiceDevice(dir);
  assert.equal(readVoiceTokenFile(voiceTokenPath(dir)), null, "absent");
  writeVoiceToken(dir, TOKEN);
  assert.equal(mode(voiceTokenPath(dir)), 0o600);
  assert.equal(readVoiceTokenFile(voiceTokenPath(dir)), TOKEN);
  writeVoiceToken(dir, `${TOKEN}-2`);
  assert.equal(readVoiceTokenFile(voiceTokenPath(dir)), `${TOKEN}-2`);
  assert.deepEqual(fs.readdirSync(path.dirname(voiceTokenPath(dir))).sort(), ["device-token", "device.json"]);
  for (const bad of ["", "has space inside", "tab\tinside", "x".repeat(3000)]) { fs.writeFileSync(voiceTokenPath(dir), bad, { mode: 0o600 }); assert.equal(readVoiceTokenFile(voiceTokenPath(dir)), null, JSON.stringify(bad.slice(0, 12))); }
  fs.rmSync(voiceTokenPath(dir)); fs.symlinkSync(voiceDevicePath(dir), voiceTokenPath(dir));
  assert.equal(readVoiceTokenFile(voiceTokenPath(dir)), null, "a symlink is never followed");
  assert.throws(() => writeVoiceToken(dir, "short"), /not a device token/);
  assert.throws(() => writeVoiceToken(dir, "has space in it 0123456789"), /not a device token/);
});

test("v3 payload and signature: exact format, verifies with the public key, a changed field breaks it, an unusable challenge is never signed", () => {
  const dir = tmp(); const dev = loadOrCreateVoiceDevice(dir);
  const base = { clientId: "gateway-client", clientMode: "backend", role: "operator", scopes: ["operator.read", "operator.talk"], token: TOKEN, nonce: "nonce-1", ts: 1700000000123, platform: "Linux" };
  const blk = signedDeviceBlock(dev, base);
  assert.deepEqual(Object.keys(blk).sort(), ["id", "nonce", "publicKey", "signature", "signedAt"]);
  assert.equal(blk.id, dev.deviceId); assert.equal(blk.nonce, "nonce-1"); assert.equal(blk.signedAt, 1700000000123);
  const payload = buildDevicePayloadV3({ deviceId: dev.deviceId, clientId: "gateway-client", clientMode: "backend", role: "operator", scopes: base.scopes, signedAtMs: base.ts, token: TOKEN, nonce: "nonce-1", platform: "Linux", deviceFamily: "" });
  assert.equal(payload, `v3|${dev.deviceId}|gateway-client|backend|operator|operator.read,operator.talk|1700000000123|${TOKEN}|nonce-1|linux|`);
  const pub = crypto.createPublicKey(dev.publicKeyPem);
  assert.equal(crypto.verify(null, Buffer.from(payload), pub, Buffer.from(blk.signature, "base64url")), true);
  assert.equal(crypto.verify(null, Buffer.from(payload.replace("operator.talk", "operator.write")), pub, Buffer.from(blk.signature, "base64url")), false, "a different scope list does not verify");
  assert.equal(crypto.verify(null, Buffer.from(payload.replace(TOKEN, "other")), pub, Buffer.from(blk.signature, "base64url")), false, "the token is bound into the signature");
  for (const bad of [{ nonce: "" }, { nonce: undefined }, { ts: undefined }, { ts: -1 }, { ts: 1.5 }, { ts: "1700000000000" }]) assert.equal(signedDeviceBlock(dev, { ...base, ...bad }), null, JSON.stringify(bad));
});

test("no logging: the module never touches console or a logger", () => {
  const src = fs.readFileSync(new URL("./voice-device.js", import.meta.url), "utf8").replace(/\/\/.*$/gm, "");
  assert.ok(!/console\.|log\./.test(src));
});

test("provider (restore): follows the CURRENT state dir content: a swapped identity file is picked up, the old one is not served; a broken one closes", () => {
  const dir = tmp(); const other = tmp();
  const first = loadOrCreateVoiceDevice(dir); const second = loadOrCreateVoiceDevice(other);
  assert.notEqual(first.deviceId, second.deviceId);
  let loads = 0;
  const p = createVoiceDeviceProvider(dir, { load: (d) => { loads++; return loadOrCreateVoiceDevice(d); } });
  assert.equal(p.get().deviceId, first.deviceId); assert.equal(p.get().deviceId, first.deviceId);
  assert.equal(loads, 1, "unchanged file: no re-parse");
  // a restore replaces the whole voice-link dir with the backup's (a different identity)
  fs.rmSync(path.dirname(voiceDevicePath(dir)), { recursive: true });
  fs.cpSync(path.dirname(voiceDevicePath(other)), path.dirname(voiceDevicePath(dir)), { recursive: true });
  assert.equal(p.get().deviceId, second.deviceId, "the restored identity is served, together with the restored token file");
  assert.equal(loads, 2);
  fs.writeFileSync(voiceDevicePath(dir), "garbage");
  assert.equal(p.get(), null, "an unreadable file closes (no_voice_device), the old identity is not served from memory");
});
