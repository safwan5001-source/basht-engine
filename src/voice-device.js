// BASHT voice device (B8-3, device-token credential): the ed25519 identity and the paired-device token of the realtime voice link.
//
// WHY. OpenClaw 2026.11.10 has ONE shared gateway secret; on the loopback `gateway-client` path that secret is granted whatever scopes the
// client asks for, so it can never be the "read + talk only" credential the voice call needs. The only credential the GATEWAY itself
// limits is a PAIRED DEVICE: its approved scope set is a ceiling (a connect asking for more is refused with AUTH_SCOPE_MISMATCH), and its
// token is useless without the device's private key (a connect carrying the token but no valid signature is refused). So the voice link
// is a paired device approved for exactly `operator.read` + `operator.talk`, and this module holds its two pieces:
//   <stateDir>/voice-link/device.json     {"v":1,"deviceId","publicKeyPem","privateKeyPem","createdAtMs"}   0600, dir 0700
//   <stateDir>/voice-link/device-token    the device token returned by the gateway after approval              0600 (optional source)
// Nothing here is ever logged or returned by a route; an unreadable or inconsistent file is an error (the feature closes), never repaired
// silently (a new identity would be a new, unapproved device). Files are created atomically (temp file O_EXCL|O_NOFOLLOW, fsync, link),
// and a symlink or a non-directory at any of the paths is refused.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const VOICE_DIR_NAME = "voice-link";
export const VOICE_DEVICE_FILE = "device.json";
export const VOICE_TOKEN_FILE = "device-token";
const FILE_MAX = 8192;
const TOKEN_MAX = 2048;
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

const dirOf = (stateDir) => {
  if (typeof stateDir !== "string" || !path.isAbsolute(stateDir)) throw new Error("voice device: the state dir must be an absolute path");
  return path.join(stateDir, VOICE_DIR_NAME);
};
export const voiceDevicePath = (stateDir) => path.join(dirOf(stateDir), VOICE_DEVICE_FILE);
export const voiceTokenPath = (stateDir) => path.join(dirOf(stateDir), VOICE_TOKEN_FILE);

function ensureDir(stateDir) {
  const dir = dirOf(stateDir);
  try { fs.mkdirSync(dir, { mode: 0o700 }); } catch (e) { if (e?.code !== "EEXIST") throw e; }
  const st = fs.lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory()) throw new Error("voice device: the voice-link dir is not a plain directory");
  if ((st.mode & 0o077) !== 0) fs.chmodSync(dir, 0o700);
  return dir;
}

/** The raw 32-byte public key of an ed25519 SPKI PEM/DER (throws when it is not an ed25519 key). */
export function rawPublicKey(publicKey) {
  const key = crypto.createPublicKey(publicKey);
  if (key.asymmetricKeyType !== "ed25519") throw new Error("not ed25519");
  const der = key.export({ type: "spki", format: "der" });
  if (der.length !== ED25519_SPKI_PREFIX.length + 32 || !der.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX)) throw new Error("bad spki");
  return der.subarray(ED25519_SPKI_PREFIX.length);
}

/** What the gateway expects: deviceId = sha256(raw public key) hex, publicKey = raw key base64url. */
function describe(rec) {
  const raw = rawPublicKey(rec.publicKeyPem);
  const deviceId = crypto.createHash("sha256").update(raw).digest("hex");
  if (rec.deviceId !== undefined && rec.deviceId !== deviceId) throw new Error("device id does not match the key");
  const priv = crypto.createPrivateKey(rec.privateKeyPem);
  if (priv.asymmetricKeyType !== "ed25519") throw new Error("not ed25519");
  const check = crypto.createPublicKey(priv).export({ type: "spki", format: "der" });
  if (!rawPublicKey({ key: check, format: "der", type: "spki" }).equals(raw)) throw new Error("key pair mismatch");
  return { deviceId, publicKeyRaw: raw.toString("base64url"), publicKeyPem: rec.publicKeyPem, privateKeyPem: rec.privateKeyPem };
}

function readSmallFile(file, max) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > max) throw new Error("voice device: not a small regular file");
    if ((st.mode & 0o077) !== 0) fs.fchmodSync(fd, 0o600); // never readable by others, whatever created it
    return fs.readFileSync(fd, "utf8");
  } finally { fs.closeSync(fd); }
}

/** Atomic create-if-absent / replace of a 0600 file (temp file O_EXCL|O_NOFOLLOW, fsync, then link (no replace) or rename (replace)). */
function writeFileAtomic(dir, name, body, { replace }) {
  const tmp = path.join(dir, `${name}.${crypto.randomBytes(8).toString("hex")}.tmp`);
  let fd;
  try {
    fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    fs.writeSync(fd, body); fs.fsyncSync(fd); fs.closeSync(fd); fd = undefined;
    const target = path.join(dir, name);
    if (replace) fs.renameSync(tmp, target);
    else { try { fs.linkSync(tmp, target); } finally { fs.rmSync(tmp, { force: true }); } }
    return true;
  } catch (e) {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch { /* ignore */ } }
    fs.rmSync(tmp, { force: true });
    if (e?.code === "EEXIST") return false;
    throw e;
  }
}

/** The persisted voice identity; created once (0600) when absent. Throws on any unreadable / inconsistent file (never regenerates over it). */
export function loadOrCreateVoiceDevice(stateDir) {
  const dir = ensureDir(stateDir);
  const file = path.join(dir, VOICE_DEVICE_FILE);
  const load = () => {
    let rec;
    try { rec = JSON.parse(readSmallFile(file, FILE_MAX)); } catch { throw new Error("voice device: the identity file is unreadable"); }
    if (rec?.v !== 1 || typeof rec.publicKeyPem !== "string" || typeof rec.privateKeyPem !== "string") throw new Error("voice device: the identity file is invalid");
    try { return describe(rec); } catch { throw new Error("voice device: the identity file is inconsistent"); }
  };
  if (isPresent(file)) return load(); // any entry (also a dangling symlink) is judged by load(), never replaced
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const rec = { v: 1, publicKeyPem: publicKey.export({ type: "spki", format: "pem" }), privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }), createdAtMs: Date.now() };
  const withId = { ...rec, deviceId: describe(rec).deviceId };
  writeFileAtomic(dir, VOICE_DEVICE_FILE, JSON.stringify(withId), { replace: false }); // false = another process won the race: load its file
  return load();
}
const isPresent = (file) => { try { fs.lstatSync(file); return true; } catch { return false; } };

/**
 * The identity as a PROVIDER bound to a state dir, re-read when the file changes: a restore (/setup/api/import) replaces the whole state dir
 * while the wrapper keeps running, and the restored gateway only knows the restored identity's device token. get() => the identity or null
 * (unreadable / inconsistent: closed, never repaired). Cheap: one lstat per call, the key is parsed only when the file changed.
 */
export function createVoiceDeviceProvider(stateDir, { load = loadOrCreateVoiceDevice } = {}) {
  let sig = null; let device = null;
  const signature = () => { try { const st = fs.lstatSync(voiceDevicePath(stateDir)); return `${st.ino}:${st.size}:${st.mtimeMs}:${st.isSymbolicLink()}`; } catch { return "absent"; } };
  return {
    get() {
      const now = signature();
      if (device && now === sig) return device;
      try { device = load(stateDir); sig = signature(); } catch { device = null; sig = null; }
      return device;
    },
  };
}

/** The device token file's content (trimmed) or null when absent / unreadable / not a plausible token. Never throws. */
export function readVoiceTokenFile(file) {
  try {
    const v = readSmallFile(file, TOKEN_MAX).trim();
    return v && /^[\x21-\x7e]+$/.test(v) ? v : null;
  } catch { return null; }
}

/** Store the device token returned by the gateway (0600, atomic replace). The token is never logged or returned to a caller. */
export function writeVoiceToken(stateDir, token) {
  if (typeof token !== "string" || !/^[\x21-\x7e]{16,2048}$/.test(token)) throw new Error("voice device: not a device token");
  const dir = ensureDir(stateDir);
  writeFileAtomic(dir, VOICE_TOKEN_FILE, `${token}\n`, { replace: true });
}

const norm = (s) => (typeof s === "string" ? s.trim().toLowerCase() : "");
/** The gateway's v3 device-auth payload (protocol 4): what the device signs over the server's connect.challenge. */
export function buildDevicePayloadV3({ deviceId, clientId, clientMode, role, scopes, signedAtMs, token, nonce, platform, deviceFamily }) {
  return ["v3", deviceId, clientId, clientMode, role, scopes.join(","), String(signedAtMs), token ?? "", nonce, norm(platform), norm(deviceFamily)].join("|");
}

/** The `device` block of a connect frame, signed over the challenge. */
export function signedDeviceBlock(device, { clientId, clientMode, role, scopes, token, nonce, ts, platform }) {
  const signedAt = Number.isSafeInteger(ts) && ts >= 0 ? ts : null;
  if (signedAt === null || typeof nonce !== "string" || !nonce) return null; // a challenge without a usable nonce/ts is never signed
  const payload = buildDevicePayloadV3({ deviceId: device.deviceId, clientId, clientMode, role, scopes, signedAtMs: signedAt, token, nonce, platform, deviceFamily: "" });
  const signature = crypto.sign(null, Buffer.from(payload, "utf8"), crypto.createPrivateKey(device.privateKeyPem)).toString("base64url");
  return { id: device.deviceId, publicKey: device.publicKeyRaw, signature, signedAt, nonce };
}
