import childProcess from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import express from "express";
import httpProxy from "http-proxy";
import {
  authenticateSetupRequest,
  createFailureLimiter,
  createRequireSetupAuth,
  mayInjectGatewayToken,
  rejectCrossSiteRequests,
  setupSecurityHeaders,
} from "./setup-auth.js";
import {
  canServeGatewayRequest,
  describeGatewayHealth,
  isGatewayStartupReady,
} from "./gateway-readiness.js";
import { applyAgentDefaults, seedPersonaFiles } from "./agent-persona.js";
import { MIN_TOKEN_LENGTH as APP_MIN_TOKEN_LENGTH, createAppBridge, parseTranscribeOutput } from "./app-bridge.js";
import { CONTROL_READ_RPC, CONTROL_WRITE_RPC, validateControlRpc } from "./app-control.js";
import { createFilesDeps, startFilesSweepers } from "./files-wiring.js";
import { createTaintMarker, ensureTaintDir } from "./app-taint.js";
import { createGatewayLink } from "./gateway-link.js";
import { connectVoiceLink } from "./gateway-voice-link.js";
import { resolveVoiceCredentials, voiceCallEnabled } from "./app-bridge-voice-call.js";
import { createVoiceDeviceProvider, voiceTokenPath } from "./voice-device.js";
import { deviceCeilingIssue, pairVoiceDevice } from "./voice-pairing.js";
import { auditLedgerConfigFromEnv, createAuditLedgerEndpoint, startAuditLedgerServer } from "./audit-ledger-endpoint.js";
import { createGatewayWriteLink } from "./gateway-write-link.js";
import { applyAgentAdminTools } from "./agent-admin-tools.js";
import { applyProtectionPlugins } from "./protection-plugins.js";
import { applyHqPlugin } from "./hq-plugin.js";
import { applyHqAgents } from "./hq-agents.js";
import { withWrapperLock } from "./wrapper-lock.js";
import { exitCodeOf } from "./exit-code.js";
import { validateSessionRpc } from "./session-rpc-guard.js";
import { threadsEnabled } from "./thread-keys.js";
import { PROTECTION_RPC, RETRY_CLOSED_MS, createThreadsProtection, markPluginNotFound, verifyEveryFromEnv } from "./threads-protection.js";
import { signingConfigFromEnv } from "./app-bridge-signing.js";
import { registerBackupRoute } from "./backup.js";
import { recoverRestoredGatewayLock } from "./gateway-lock-recovery.js";
import { restrictToOwner } from "./private-permissions.js";
import { migrateDisabledWorkshop } from "./workshop-migration.js";
import { registerStreamingExport } from "./export-stream.js";
import { registerExportDownload } from "./exports-download.js";
import { rebuildForwardedHeaders } from "./proxy-headers.js";
import { startStorageDiagnostics } from "./storage-diagnostics.js";

const PORT = Number.parseInt(process.env.PORT ?? "8080", 10);
/** This wrapper's app dir (the repo root: /app in the image). */
const APP_DIR = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const STATE_DIR =
  process.env.OPENCLAW_STATE_DIR?.trim() ||
  path.join(os.homedir(), ".openclaw");
/** The persistent volume root (/data): the state dir minus its trailing /.openclaw. The wrapper-wide config lock and the HQ crash journal live in <DATA_DIR>/.basht-wrapper. */
const DATA_DIR = STATE_DIR ? STATE_DIR.replace(/\/\.openclaw\/?$/, "") : "/data";
const WORKSPACE_DIR =
  process.env.OPENCLAW_WORKSPACE_DIR?.trim() ||
  path.join(STATE_DIR, "workspace");

const SETUP_PASSWORD = process.env.SETUP_PASSWORD?.trim();
// The gateway, the agent's tools and every CLI child inherit process.env: the admin password must not travel with it.
delete process.env.SETUP_PASSWORD;

const LOG_FILE = path.join(STATE_DIR, "server.log");
const LOG_RING_BUFFER_MAX = 1000;
const MAX_LOG_FILE_SIZE = 5 * 1024 * 1024;
const logRingBuffer = [];
const sseClients = new Set();

function writeLog(level, category, message) {
  const timestamp = new Date().toISOString();
  const line = `[${timestamp}] [${level}] [${category}] ${message}`;

  const consoleFn =
    level === "ERROR"
      ? console.error
      : level === "WARN"
        ? console.warn
        : console.log;
  consoleFn(line);

  logRingBuffer.push(line);
  if (logRingBuffer.length > LOG_RING_BUFFER_MAX) {
    logRingBuffer.shift();
  }

  for (const client of sseClients) {
    try {
      client.write(`data: ${JSON.stringify(line)}\n\n`);
    } catch {
      sseClients.delete(client);
    }
  }

  try {
    fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });
    fs.appendFileSync(LOG_FILE, line + "\n");
    const stat = fs.statSync(LOG_FILE);
    if (stat.size > MAX_LOG_FILE_SIZE) {
      const content = fs.readFileSync(LOG_FILE, "utf8");
      const lines = content.split("\n");
      fs.writeFileSync(LOG_FILE, lines.slice(Math.floor(lines.length / 2)).join("\n"));
    }
  } catch {}
}

const log = {
  info: (category, message) => writeLog("INFO", category, message),
  warn: (category, message) => writeLog("WARN", category, message),
  error: (category, message) => writeLog("ERROR", category, message),
};

function resolveGatewayToken() {
  const envTok = process.env.OPENCLAW_GATEWAY_TOKEN?.trim();
  if (envTok) return envTok;

  const tokenPath = path.join(STATE_DIR, "gateway.token");
  try {
    const existing = fs.readFileSync(tokenPath, "utf8").trim();
    if (existing) return existing;
  } catch (err) {
    log.warn("gateway-token", `could not read existing token: ${err.code || err.message}`);
  }

  const generated = crypto.randomBytes(32).toString("hex");
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true });
    fs.writeFileSync(tokenPath, generated, { encoding: "utf8", mode: 0o600 });
  } catch (err) {
    log.warn("gateway-token", `could not persist token: ${err.code || err.message}`);
  }
  return generated;
}

const OPENCLAW_GATEWAY_TOKEN = resolveGatewayToken();
process.env.OPENCLAW_GATEWAY_TOKEN = OPENCLAW_GATEWAY_TOKEN;
process.env.OPENCLAW_SUPERVISOR_MODE = "external";

let cachedOpenclawVersion = null;

async function getOpenclawInfo() {
  if (!cachedOpenclawVersion) {
    const version = await runCmd(OPENCLAW_NODE, clawArgs(["--version"]));
    cachedOpenclawVersion = version.output.trim();
  }
  return { version: cachedOpenclawVersion };
}

const INTERNAL_GATEWAY_PORT = Number.parseInt(
  process.env.INTERNAL_GATEWAY_PORT ?? "18789",
  10,
);
// This is the wrapper's upstream target host, not an OpenClaw --bind mode.
// Railway exposes the Express wrapper on PORT; the gateway stays private.
const INTERNAL_GATEWAY_HOST = process.env.INTERNAL_GATEWAY_HOST ?? "127.0.0.1";
const GATEWAY_TARGET = `http://${INTERNAL_GATEWAY_HOST}:${INTERNAL_GATEWAY_PORT}`;

const OPENCLAW_ENTRY =
  process.env.OPENCLAW_ENTRY?.trim() || "/openclaw/dist/entry.js";
const OPENCLAW_NODE = process.env.OPENCLAW_NODE?.trim() || "node";

function clawArgs(args) {
  return [OPENCLAW_ENTRY, ...args];
}

function stripAnsi(value) {
  return String(value)
    .replace(/\x1b\]8;;.*?\x1b\\|\x1b\]8;;\x1b\\/g, "")
    .replace(/\x1b\[[\x20-\x3f]*[\x40-\x7e]/g, "");
}

let deviceBootstrapSdkPromise = null;

function resolveDeviceBootstrapSdkPath() {
  const entryPath = path.resolve(OPENCLAW_ENTRY);
  try {
    const requireFromOpenclaw = createRequire(entryPath);
    return requireFromOpenclaw.resolve("openclaw/plugin-sdk/device-bootstrap");
  } catch {
    const openclawRoot = path.dirname(path.dirname(entryPath));
    return path.join(openclawRoot, "dist", "plugin-sdk", "device-bootstrap.js");
  }
}

async function loadDeviceBootstrapSdk() {
  if (!deviceBootstrapSdkPromise) {
    deviceBootstrapSdkPromise = import(
      pathToFileURL(resolveDeviceBootstrapSdkPath()).href
    ).catch((err) => {
      deviceBootstrapSdkPromise = null;
      throw err;
    });
  }
  return deviceBootstrapSdkPromise;
}

async function probeDeviceBootstrapSdk() {
  try {
    await loadDeviceBootstrapSdk();
    log.info(
      "devices",
      `device bootstrap SDK ready: ${resolveDeviceBootstrapSdkPath()}`,
    );
  } catch (err) {
    log.warn(
      "devices",
      `device bootstrap SDK unavailable at startup (${resolveDeviceBootstrapSdkPath()}): ${err?.message || String(err)}`,
    );
  }
}

function devicePairingTimestamp(request) {
  const ts = request?.ts;
  if (typeof ts === "number") return ts;
  if (typeof ts === "string") {
    const parsed = Date.parse(ts);
    return Number.isNaN(parsed) ? 0 : parsed;
  }
  return 0;
}

function newestPendingDevicePairing(pending) {
  if (!Array.isArray(pending) || pending.length === 0) return null;
  return pending.reduce((latest, current) =>
    devicePairingTimestamp(current) > devicePairingTimestamp(latest)
      ? current
      : latest,
  );
}

function describeDeviceApprovalForbidden(result) {
  const scope = result?.scope || "unknown";
  const role = result?.role || "unknown";

  switch (result?.reason) {
    case "caller-scopes-required":
      return `missing scope: ${scope}`;
    case "caller-missing-scope":
      return `missing scope: ${scope}`;
    case "scope-outside-requested-roles":
      return `invalid scope for requested roles: ${scope}`;
    case "bootstrap-role-not-allowed":
      return `bootstrap profile does not allow role: ${role}`;
    case "bootstrap-scope-not-allowed":
      return `bootstrap profile does not allow scope: ${scope}`;
    default:
      return "Device approval is forbidden by bootstrap policy.";
  }
}

function configPath() {
  return (
    process.env.OPENCLAW_CONFIG_PATH?.trim() ||
    path.join(STATE_DIR, "openclaw.json")
  );
}

function isConfigured() {
  try {
    return fs.existsSync(configPath());
  } catch {
    return false;
  }
}

async function syncAllowedOrigins() {
  const publicDomain = process.env.RAILWAY_PUBLIC_DOMAIN;
  if (!publicDomain) return;

  const origin = `https://${publicDomain}`;

  const current = await runCmd(
    OPENCLAW_NODE,
    clawArgs(["config", "get", "gateway.controlUi.allowedOrigins"]),
  );
  if (current.code === 0 && current.output.includes(origin)) {
    return;
  }

  const result = await runCmd(
    OPENCLAW_NODE,
    clawArgs([
      "config",
      "set",
      "--json",
      "gateway.controlUi.allowedOrigins",
      JSON.stringify([origin]),
    ]),
  );
  if (result.code === 0) {
    log.info("gateway", `set allowedOrigins to [${origin}]`);
  } else {
    log.warn("gateway", `failed to set allowedOrigins (exit=${result.code})`);
  }
}

async function syncTrustedProxies() {
  const expected = ["127.0.0.1", "::1"];
  const current = await runCmd(
    OPENCLAW_NODE,
    clawArgs(["config", "get", "gateway.trustedProxies"]),
  );

  try {
    if (
      current.code === 0 &&
      JSON.stringify(JSON.parse(stripAnsi(current.output).trim())) ===
        JSON.stringify(expected)
    ) {
      return;
    }
  } catch {}

  const result = await runCmd(
    OPENCLAW_NODE,
    clawArgs([
      "config",
      "set",
      "--json",
      "gateway.trustedProxies",
      JSON.stringify(expected),
    ]),
  );
  if (result.code !== 0) {
    throw new Error(`Failed to set gateway.trustedProxies (exit=${result.code})`);
  }
  log.info("gateway", `set trustedProxies to ${JSON.stringify(expected)}`);
}

let gatewayProc = null;
let gatewayStarting = null;
let shuttingDown = false;
let gatewayRestartCount = 0;
let gatewayLastStartTime = 0;
let intentionalRestart = false;

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function hasChildExited(proc) {
  return proc.exitCode !== null || proc.signalCode !== null;
}

function waitForChildExit(proc, timeoutMs) {
  if (hasChildExited(proc)) return Promise.resolve(true);

  return new Promise((resolve) => {
    const onExit = () => {
      clearTimeout(timeout);
      resolve(true);
    };
    const timeout = setTimeout(() => {
      proc.off("exit", onExit);
      resolve(false);
    }, timeoutMs);
    proc.once("exit", onExit);
  });
}

// graceMs: how long the Gateway gets after SIGTERM before SIGKILL. A Gateway that is killed leaves its state owner lease
// behind; OpenClaw 2026.11.10 only recovers that automatically inside the same container/PID namespace, so a container
// shutdown (gracefulShutdown) allows far longer than the 2 s used when we merely pause and restart it ourselves.
async function stopGatewayProcess({ graceMs = 2000 } = {}) {
  const proc = gatewayProc;
  if (!proc) return;

  intentionalRestart = true;
  try {
    if (!hasChildExited(proc)) {
      proc.kill("SIGTERM");
      if (!(await waitForChildExit(proc, graceMs))) {
        log.warn("gateway", "did not stop after SIGTERM; sending SIGKILL");
        proc.kill("SIGKILL");
        if (!(await waitForChildExit(proc, 2000))) {
          throw new Error("Gateway did not stop after SIGKILL");
        }
      }
    }
  } finally {
    if (gatewayProc === proc && hasChildExited(proc)) gatewayProc = null;
    intentionalRestart = false;
  }
}

async function probeGatewayOnce(opts = {}) {
  const endpoint = "/startupz";
  const timeoutMs = opts.timeoutMs ?? 2000;

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${GATEWAY_TARGET}${endpoint}`, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
    });
    if (isGatewayStartupReady(res.status)) {
      return { ok: true, endpoint };
    }
  } catch (err) {
    if (
      err.name !== "AbortError" &&
      err.code !== "ECONNREFUSED" &&
      err.cause?.code !== "ECONNREFUSED"
    ) {
      const msg = err.code || err.message;
      if (msg !== "fetch failed" && msg !== "UND_ERR_CONNECT_TIMEOUT") {
        log.warn("gateway", `startup check error: ${msg}`);
      }
    }
  } finally {
    clearTimeout(timeout);
  }

  return { ok: false, endpoint: null };
}

// Maintenance lock: while a backup or an import holds the gateway down, nothing may start it (proxied requests,
// WebSocket reconnects, the auto-restart timer). Otherwise a request arriving mid-snapshot or mid-swap would restart the
// gateway and let it write to the databases / WhatsApp session that are being copied or replaced.
let gatewayPausedFor = null;

async function pauseGateway(reason) {
  if (gatewayPausedFor) throw new Error(`gateway is already paused for ${gatewayPausedFor}`);
  gatewayPausedFor = reason;
  // A start already in flight sees the lock, stops waiting and settles; then the process is stopped.
  try {
    await gatewayStarting;
  } catch {}
  try {
    await stopGatewayProcess();
  } catch (err) {
    gatewayPausedFor = null;
    throw err;
  }
}

async function resumeGateway() {
  gatewayPausedFor = null;
  gatewayRestartCount = 0;
  return ensureGatewayRunning();
}

async function waitForGatewayReady(opts = {}) {
  const timeoutMs = opts.timeoutMs ?? 60_000;
  const start = Date.now();

  while (Date.now() - start < timeoutMs) {
    if (gatewayPausedFor) {
      log.info("gateway", `start abandoned: paused for ${gatewayPausedFor}`);
      return false;
    }
    const probe = await probeGatewayOnce();
    if (probe.ok) {
      log.info("gateway", `ready at ${probe.endpoint}`);
      return true;
    }
    await sleep(250);
  }
  log.error("gateway", `failed to become ready after ${timeoutMs / 1000} seconds`);
  return false;
}

async function startGateway() {
  if (gatewayProc) return;
  if (gatewayPausedFor) throw new Error(`Gateway is paused for ${gatewayPausedFor}`);
  if (!isConfigured()) throw new Error("Gateway cannot start: not configured");

  fs.mkdirSync(STATE_DIR, { recursive: true });
  fs.mkdirSync(WORKSPACE_DIR, { recursive: true });

  const args = [
    "gateway",
    "run",
    "--bind",
    // Intentional for Railway: only the wrapper is public, and it proxies to the
    // gateway over loopback while injecting auth.
    "loopback",
    "--port",
    String(INTERNAL_GATEWAY_PORT),
    "--auth",
    "token",
    "--token",
    OPENCLAW_GATEWAY_TOKEN,
    "--allow-unconfigured",
  ];

  gatewayLastStartTime = Date.now();
  const proc = childProcess.spawn(OPENCLAW_NODE, clawArgs(args), {
    stdio: "inherit",
    env: {
      ...process.env,
      OPENCLAW_STATE_DIR: STATE_DIR,
      OPENCLAW_WORKSPACE_DIR: WORKSPACE_DIR,
      // the resume guard's tamper protection (review #3 item 3) protects this app dir; the gateway runs a CAPTURED copy of each
      // plugin (<state>/tmp/plugin-captures/…), so the plugin cannot find the app from its own import.meta.url
      BASHT_APP_DIR: APP_DIR,
    },
  });
  gatewayProc = proc;

  const safeArgs = args.map((arg, i) =>
    args[i - 1] === "--token" ? "[REDACTED]" : arg
  );
  log.info("gateway", `starting with command: ${OPENCLAW_NODE} ${clawArgs(safeArgs).join(" ")}`);
  log.info("gateway", `STATE_DIR: ${STATE_DIR}`);
  log.info("gateway", `WORKSPACE_DIR: ${WORKSPACE_DIR}`);
  log.info("gateway", `config path: ${configPath()}`);

  proc.on("error", (err) => {
    log.error("gateway", `spawn error: ${String(err)}`);
    if (gatewayProc === proc) gatewayProc = null;
  });

  proc.on("exit", (code, signal) => {
    log.error("gateway", `exited code=${code} signal=${signal}`);
    const uptime = Date.now() - gatewayLastStartTime;
    const wasCurrentProcess = gatewayProc === proc;
    if (wasCurrentProcess) gatewayProc = null;
    if (wasCurrentProcess) threadsGate?.invalidate("gateway_exit"); // fail closed until the next pass verifies the new gateway
    if (
      wasCurrentProcess &&
      !shuttingDown &&
      !intentionalRestart &&
      isConfigured()
    ) {
      if (uptime > 30_000) {
        gatewayRestartCount = 0;
      } else {
        gatewayRestartCount++;
      }
      const delay = Math.min(2000 * Math.pow(2, gatewayRestartCount), 60_000);
      log.info("gateway", `scheduling auto-restart in ${delay / 1000}s (attempt ${gatewayRestartCount}, uptime ${Math.round(uptime / 1000)}s)...`);
      setTimeout(async () => {
        if (shuttingDown || gatewayProc || !isConfigured()) {
          return;
        }

        const probe = await probeGatewayOnce();
        if (probe.ok) {
          log.info(
            "gateway",
            `gateway still reachable at ${probe.endpoint}; assuming OpenClaw restarted itself`,
          );
          gatewayRestartCount = 0;
          // review I3: a gateway this wrapper did not start: verify the protections on it now (the gate closed at the exit above)
          void threadsGate?.kick("gateway_self_restart");
          return;
        }

        ensureGatewayRunning().catch((err) => {
          log.error("gateway", `auto-restart failed: ${err.message}`);
        });
      }, delay);
    }
  });
}

// OPT-IN (BASHT_RECOVER_STALE_GATEWAY_LOCK=1). A Gateway that was killed (container SIGKILL, OOM, a deploy with no draining
// time) leaves its state owner lease; a replacement container has another hostname/PID namespace, so OpenClaw 2026.11.10
// refuses to reclaim it on its own and the Gateway (and every CLI call below) waits and then fails. With this flag the
// wrapper clears such a lease once per boot, before it starts or configures anything, using OpenClaw's own
// `gateway recover-lock` (it refuses a locally live holder and any record that changed). Only enable it where a single
// container owns the volume (Railway volumes attach to one deployment at a time); it overrides OpenClaw's protection
// against two Gateways sharing state. Default off. See docs/BACKUP.md.
let staleLockRecoveryDone = false;
async function recoverStaleGatewayLockOnBoot() {
  if (staleLockRecoveryDone || process.env.BASHT_RECOVER_STALE_GATEWAY_LOCK !== "1") return;
  staleLockRecoveryDone = true;
  try {
    const lock = await recoverRestoredGatewayLock((args) => runCmd(OPENCLAW_NODE, clawArgs(args)));
    if (lock.recovered) log.warn("gateway", `cleared ${lock.holders} stale gateway owner record(s) left by a previous container`);
    else if (lock.holders) log.warn("gateway", `stale gateway owner record(s) kept: ${lock.reason}`);
  } catch (err) {
    log.warn("gateway", `stale gateway owner recovery skipped: ${err.message}`);
  }
}

async function ensureGatewayRunning() {
  if (gatewayPausedFor) throw new Error(`Gateway is paused for ${gatewayPausedFor}`);
  if (!isConfigured()) return { ok: false, reason: "not configured" };
  if (gatewayProc) return { ok: true };
  const probe = await probeGatewayOnce();
  if (probe.ok) {
    return { ok: true, reason: "reachable" };
  }
  if (!gatewayStarting) {
    gatewayStarting = (async () => {
      await recoverStaleGatewayLockOnBoot();
      // Every step that writes the OpenClaw config runs under ONE wrapper-wide lock (src/wrapper-lock.js), so two overlapping starts cannot interleave
      // half-applied states. Contention (a live holder after 20 s) skips the whole block: the holder applies it. A lock that cannot be created at all (error)
      // keeps the previous behaviour for the legacy steps (they run unlocked) while the HQ agents step (src/hq-agents.js), which needs the lock to journal safely, writes nothing.
      const configSteps = async (lock) => {
        await syncTrustedProxies();
        await syncAllowedOrigins();
        try {
          const seeded = seedPersonaFiles(WORKSPACE_DIR);
          if (seeded.created.length) log.info("persona", `seeded ${seeded.created.join(", ")}`);
          if (seeded.errors.length) log.warn("persona", seeded.errors.join("; "));
          await applyAgentDefaults(
            (args) => runCmd(OPENCLAW_NODE, clawArgs(args)),
            process.env,
            log,
          );
        } catch (err) {
          log.warn("persona", `skipped: ${err.message}`);
        }
        // W2-P: load/unload the protection plugins (only when BASHT_PROTECTION_PLUGINS says so; never throws)
        await applyProtectionPlugins((args) => runCmd(OPENCLAW_NODE, clawArgs(args)), process.env, log, { appDir: APP_DIR });
        // BASHT HQ: load/unload the HQ governance plugin (only when BASHT_HQ_PLUGIN says so; never throws; src/hq-plugin.js)
        await applyHqPlugin((args) => runCmd(OPENCLAW_NODE, clawArgs(args)), process.env, log, { appDir: APP_DIR });
        // BASHT HQ: provision/remove the first-team agents (only when BASHT_HQ_AGENTS / BASHT_HQ_AGENTS_REMOVE say so, or a crash journal needs replaying; never touches main; never throws; src/hq-agents.js)
        await applyHqAgents((args) => runCmd(OPENCLAW_NODE, clawArgs(args)), process.env, log, { appDir: APP_DIR, dataDir: DATA_DIR, lock });
        // D-B4-12: deny the agent's plugin/gateway admin tools (only when BASHT_AGENT_ADMIN_TOOLS says so; never throws)
        await applyAgentAdminTools((args) => runCmd(OPENCLAW_NODE, clawArgs(args)), process.env, log, { stateDir: STATE_DIR });
      };
      const locked = await withWrapperLock(DATA_DIR, configSteps, { waitMs: 20_000 });
      if (locked.locked) log.warn("wrapper-lock", "another start holds the config lock: the config steps are skipped on this start (the holder applies them)");
      else if (locked.phase === "run") throw locked.cause;
      else if (locked.error) { log.warn("wrapper-lock", `the config lock is unusable (${locked.error}): the config steps run WITHOUT it; HQ agents are not touched`); await configSteps(null); }
      await startGateway();
      const ready = await waitForGatewayReady({ timeoutMs: 60_000 });
      if (!ready) {
        throw new Error(
          gatewayPausedFor ? `Gateway start cancelled: paused for ${gatewayPausedFor}` : "Gateway did not become ready in time",
        );
      }
      // the threads readiness gate (flag on only): verify the protections on THIS gateway (boot, restart, auto-restart), then every 5 min
      void threadsGate?.start("gateway_start");
    })().finally(() => {
      gatewayStarting = null;
    });
  }
  await gatewayStarting;
  return { ok: true };
}

function isGatewayStarting() {
  return gatewayStarting !== null;
}

function isGatewayReady() {
  return gatewayProc !== null && gatewayStarting === null;
}

async function restartGateway() {
  threadsGate?.invalidate("gateway_restart");
  await stopGatewayProcess();
  gatewayRestartCount = 0;
  // Also after first-time onboarding / a raw config save: the app bridge needs the gateway's chat endpoint (no-op without the bridge).
  await ensureAppChatEndpoint();
  const started = await ensureGatewayRunning();
  gatewayLink?.kick();
  gatewayWriteLink?.kick();
  return started;
}

// Failed-login throttling (per client and global); successful requests are never counted. See src/setup-auth.js.
const RAILWAY_PUBLIC_DOMAIN = process.env.RAILWAY_PUBLIC_DOMAIN?.trim() || "";
const setupLoginLimiter = createFailureLimiter();
const setupLimiterSweep = setInterval(() => setupLoginLimiter.sweep(), 60_000);
setupLimiterSweep.unref();
const setupAuthOptions = {
  password: SETUP_PASSWORD,
  limiter: setupLoginLimiter,
  railwayPublicDomain: RAILWAY_PUBLIC_DOMAIN,
};
const requireSetupAuth = createRequireSetupAuth(setupAuthOptions);

const app = express();
app.disable("x-powered-by");
// Admin surface: anti-framing/no-store headers and a same-origin check on every state-changing request (CSRF).
app.use(["/setup", "/logs"], setupSecurityHeaders, rejectCrossSiteRequests({ railwayPublicDomain: RAILWAY_PUBLIC_DOMAIN }));
// JSON parsing only for the wrapper's own API: a global parser would consume the body of proxied gateway requests
// (e.g. JSON /hooks/* webhooks), which then reach the gateway empty and time out.
app.use("/setup", express.json({ limit: "1mb" }));

app.get("/styles.css", (_req, res) => {
  res.sendFile(path.join(process.cwd(), "src", "public", "styles.css"));
});

app.get("/healthz", async (_req, res) => {
  const configured = isConfigured();
  const health = describeGatewayHealth({
    configured,
    hasProcessHandle: isGatewayReady(),
    starting: isGatewayStarting(),
    reachable: configured ? (await probeGatewayOnce()).ok : false,
  });
  res.json({ ok: true, gateway: health.gateway });
});

// The only gateway RPCs the app bridge may make. Run as `openclaw gateway call` against the local gateway;
// the CLI reads the gateway token from OPENCLAW_GATEWAY_TOKEN in its environment, never from argv.
// Model control (M): models.list, sessions.describe, sessions.patch. Chat basics + media (B1/B2): sessions.reset (the app session
// only, params built by the bridge), sessions.search, chat.history (anchored reads), artifacts.download (one image of one message).
// App control (B5–B7): read methods and the two cron switches, whose params are re-checked here (validateControlRpc).
const APP_BRIDGE_RPC = new Set(["models.list", "sessions.describe", "sessions.patch",
  "sessions.reset", "sessions.search", "chat.history", "artifacts.download", ...CONTROL_READ_RPC, ...CONTROL_WRITE_RPC]);
// an image artifact comes back as base64 inside the JSON (<= 10 MB image -> ~14 MB): only that call gets the bigger buffer
const APP_BRIDGE_RPC_BUFFER = { "artifacts.download": 32 * 1024 * 1024 };
// B0: reads go over the persistent gateway link when it is up (no process spawn); the CLI stays the fallback and the only path
// for writes (sessions.patch, sessions.reset, cron.*) and for the reads the link does not carry (see LINK_METHODS in src/gateway-link.js).
const APP_BRIDGE_LINK_READS = new Set(["models.list", "sessions.describe"]);
let gatewayLink = null;
function appBridgeGatewayCall(method, params) {
  if (!APP_BRIDGE_RPC.has(method)) return Promise.reject(new Error(`gateway call ${method} is not allowed`));
  if (!validateControlRpc(method, params)) return Promise.reject(new Error(`gateway call ${method}: params not allowed`));
  // wrapper-level session-key check (B4 §3.2): only key shapes the bridge can build, exact, never normalised; closed session writes
  if (!validateSessionRpc(method, params)) return Promise.reject(new Error(`gateway call ${method}: session key not allowed`));
  if (gatewayLink?.isUp() && APP_BRIDGE_LINK_READS.has(method)) {
    return gatewayLink.request(method, params ?? {}).catch((err) => {
      if (err?.code === "link_down" || err?.code === "timeout") return appBridgeCliCall(method, params);
      throw err; // a refusal from the gateway (err.refused) is an answer, not an outage
    });
  }
  return appBridgeCliCall(method, params);
}
function appBridgeCliCall(method, params) {
  const args = clawArgs(["gateway", "call", method, "--json", "--port", String(INTERNAL_GATEWAY_PORT),
    "--timeout", "15000", "--params", JSON.stringify(params ?? {})]);
  return new Promise((resolve, reject) => {
    childProcess.execFile(OPENCLAW_NODE, args, {
      env: { ...process.env, OPENCLAW_STATE_DIR: STATE_DIR, OPENCLAW_WORKSPACE_DIR: WORKSPACE_DIR },
      timeout: 30_000, maxBuffer: APP_BRIDGE_RPC_BUFFER[method] ?? 8 * 1024 * 1024,
    }, (err, stdout) => {
      let j = null;
      try { j = JSON.parse(stdout); } catch { /* not JSON */ }
      if (!j || typeof j !== "object" || j.ok === false) {
        const type = typeof j?.error?.type === "string" ? j.error.type : err?.code ?? "no_json";
        const e = new Error(`gateway call ${method} failed (${type})`);
        e.refused = !!j && j.ok === false; // the gateway answered and said no (a refusal), as opposed to not answering
        // the gateway's own "no such plugin" answer to plugins.inspect (the readiness gate's codex check: no codex = no codex runs)
        markPluginNotFound(e, j);
        return reject(e);
      }
      resolve(j);
    });
  });
}

// Voice notes from the app (V3): transcribed exactly like WhatsApp voice notes, with the agent's own audio config (tools.media).
// There is no transcription RPC, so the wrapper runs the CLI. The only argv from outside is the bridge's own temp file path;
// no shell, no user text.
// OpenClaw sniffs WebM as video/webm and its audio step then skips it ("No transcript returned"), while Chrome/Android record
// voice notes as WebM/Opus. Such a note is remuxed (stream copy, no re-encode) to Ogg/Opus next to it, in the bridge's private dir.
function remuxWebmToOgg(filePath) {
  const out = String(filePath).replace(/\.webm$/, ".ogg");
  return new Promise((resolve, reject) => {
    childProcess.execFile("ffmpeg", ["-nostdin", "-hide_banner", "-loglevel", "error", "-y", "-i", String(filePath), "-vn", "-map", "0:a:0", "-c:a", "copy", out],
      { timeout: 30_000 }, (err) => (err ? reject(Object.assign(new Error("remux failed"), { badAudio: true })) : resolve(out)));
  });
}

async function appBridgeTranscribe(filePath) {
  const file = /\.webm$/.test(String(filePath)) ? await remuxWebmToOgg(filePath) : String(filePath);
  const args = clawArgs(["infer", "audio", "transcribe", "--agent", "main", "--file", file, "--json"]);
  return new Promise((resolve, reject) => {
    childProcess.execFile(OPENCLAW_NODE, args, {
      env: { ...process.env, OPENCLAW_STATE_DIR: STATE_DIR, OPENCLAW_WORKSPACE_DIR: WORKSPACE_DIR },
      timeout: 90_000, maxBuffer: 4 * 1024 * 1024,
    }, (err, stdout) => {
      const j = parseTranscribeOutput(stdout);
      if (!j || j.ok !== true) {
        const type = typeof j?.error?.type === "string" ? j.error.type : err?.code ?? "no_json";
        const e = new Error(`transcribe failed (${type})`);
        e.refused = !!j && j.ok === false; // the CLI answered and said no (no audio model, provider error)
        return reject(e);
      }
      const outputs = Array.isArray(j.outputs) ? j.outputs : [];
      resolve(outputs.map((o) => (typeof o?.text === "string" ? o.text : "")).join("\n"));
    });
  });
}

// BASHT app bridge (C2/C4): off unless BASHT_APP_TOKEN is set. See src/app-bridge.js for the trust model.
// B0: with the bridge on, one persistent loopback operator link to the gateway (src/gateway-link.js); it reconnects on its own.
// B4 (BASHT_THREADS=on only): thread fields on approvals/events, the thread reads on this link, and a SEPARATE write link for
// chat.send / chat.abort (src/gateway-write-link.js; its scopes are WRITE_LINK_CONFIG, D-B4-10 approved: option A).
// Flag off: no write link is created and the admin link behaves exactly as before.
const BASHT_THREADS_ON = threadsEnabled(process.env);
// BASHT HQ audit-ledger proxy (src/audit-ledger-endpoint.js): off unless BASHT_AUDIT_LEDGER_SECRET is set. Then the link also carries
// the two closed audit reads (audit.activity.list, audit.run.inspect) for the broker's attestation correlation; nothing else changes.
const AUDIT_LEDGER = auditLedgerConfigFromEnv(process.env);
for (const issue of AUDIT_LEDGER.issues) log.warn("audit-ledger", issue);
// Removed from process.env so that it is NOT INHERITED by the gateway, its tools or CLI children (they are spawned with a copy of
// process.env). This does NOT remove it from the kernel's copy of this process's initial environment: /proc/<wrapper-pid>/environ
// still holds it and is readable by any process running as the SAME uid. The claim "main's exec cannot read the ledger secret" therefore
// holds only with BASHT_MAIN_EXEC_SANDBOX=1 (main's exec runs as a separate, unprivileged user: docs/HQ-MAIN-EXEC-SANDBOX.md); hence
// the warning below when the ledger is on without it (review r6).
delete process.env.BASHT_AUDIT_LEDGER_SECRET;
delete process.env.BASHT_AUDIT_LEDGER_SECRET_PREVIOUS;
if (AUDIT_LEDGER.enabled && process.env.BASHT_MAIN_EXEC_SANDBOX !== "1")
  log.warn("audit-ledger", "WARNING: BASHT_AUDIT_LEDGER_SECRET is set but BASHT_MAIN_EXEC_SANDBOX is not 1: the secret stays readable from /proc/<wrapper-pid>/environ by any same-uid process, including main's exec; enable the exec sandbox (docs/HQ-MAIN-EXEC-SANDBOX.md)");
const pendingLink = createGatewayLink({ url: `ws://${INTERNAL_GATEWAY_HOST}:${INTERNAL_GATEWAY_PORT}`, token: OPENCLAW_GATEWAY_TOKEN, log, threads: BASHT_THREADS_ON, auditLedger: AUDIT_LEDGER.enabled });
// Owner review #3 (item 1): the readiness gate. With the flag on, the thread routes and capability ids exist only while the last pass
// verified every protection (src/threads-protection.js says exactly what a pass reads). Its only gateway RPCs are config.get and
// plugins.inspect (read-only), plus the CLI reads `openclaw plugins inspect <id> --runtime --json` (which carries the running gateway's
// plugins.list view) and `openclaw config get tools.deny --json`. Flag off: never created, nothing runs. Review I4: created only when
// the bridge itself will be (the same MIN_TOKEN_LENGTH test as createAppBridge; checked again below once the bridge exists).
const appTokenOk = String(process.env.BASHT_APP_TOKEN ?? "").trim().length >= APP_MIN_TOKEN_LENGTH;
const threadsGateCandidate = BASHT_THREADS_ON && appTokenOk ? createThreadsProtection({
  enabled: true, env: process.env, log,
  // review N2: the dotenv files OpenClaw loads into the gateway's env at start (it runs with the wrapper's cwd)
  dotenvFiles: [path.join(STATE_DIR, ".env"), path.join(process.cwd(), ".env")],
  everyMs: verifyEveryFromEnv(process.env), retryMs: Math.min(verifyEveryFromEnv(process.env), RETRY_CLOSED_MS),
  gatewayCall: (method, params) => (PROTECTION_RPC.includes(method) ? appBridgeCliCall(method, params) : Promise.reject(new Error(`gateway call ${method} is not allowed`))),
  // Bounded: a runtime inspection that hangs is killed after 60 s and counts as a failed read (the pass itself has a 120 s deadline).
  runCli: async (args) => {
    const r = await runCmd(OPENCLAW_NODE, clawArgs(args), { timeout: 60_000, killSignal: "SIGKILL" });
    if (r.signal) throw new Error(`openclaw ${args[0]} ${args[1]} killed (${r.signal})`);
    return r;
  },
}) : null;
const pendingWriteLink = BASHT_THREADS_ON ? createGatewayWriteLink({ url: `ws://${INTERNAL_GATEWAY_HOST}:${INTERNAL_GATEWAY_PORT}`, token: OPENCLAW_GATEWAY_TOKEN, log }) : null;
let gatewayWriteLink = null;
// B8-3 (BASHT_VOICE_CALL=on only): the realtime voice call opens its OWN short-lived connection per call (src/gateway-voice-link.js), never the
// admin or the write link, as a PAIRED DEVICE the gateway itself limits to operator.read + operator.talk (src/voice-device.js, src/voice-pairing.js).
// Credential: the device token from BASHT_VOICE_GATEWAY_TOKEN, else from the token file the pairing step wrote (<state dir>/voice-link/device-token).
// There is NO fallback to the shared gateway token: missing, blank or equal to it => closed with reason `no_voice_token` (/status, start 404); an
// identity that cannot be loaded => `no_voice_device`. The env value is read once and removed from the environment, never logged. Flag off: nothing is created.
const VOICE_CALL_ON = voiceCallEnabled(process.env);
const VOICE_TOKEN_ENV = VOICE_CALL_ON ? String(process.env.BASHT_VOICE_GATEWAY_TOKEN ?? "").trim() : "";
delete process.env.BASHT_VOICE_GATEWAY_TOKEN; // like the other secrets: never inherited by the gateway, its tools or CLI children
// The identity and its token are always read TOGETHER from the CURRENT state dir (a restore via /setup/api/import swaps the whole dir while the wrapper runs).
const VOICE_DEVICE_PROVIDER = createVoiceDeviceProvider(STATE_DIR);
if (VOICE_CALL_ON) {
  try { ensureTaintDir(STATE_DIR); } catch { /* the guard reads a missing taint dir as tainted (fail closed); a call is refused while no mark can be written */ }
  if (!VOICE_DEVICE_PROVIDER.get()) log.warn("voice-call", "the voice device identity is unavailable: voice stays closed (no_voice_device)");
}
// The device's persisted CEILING (approvedScopes / token scopes), read from the gateway's pairing store: hello-ok only shows what a connect asked for.
// Checked when the token is stored AND before every voice connection (calls and re-probes); anything but exactly read + talk closes the feature.
const verifyVoiceCeiling = async (deviceId) => {
  try {
    const { listDevicePairing } = await loadDeviceBootstrapSdk();
    const data = await listDevicePairing();
    return deviceCeilingIssue((Array.isArray(data?.paired) ? data.paired : []).find((p) => p?.deviceId === deviceId));
  } catch { return "ceiling_unverifiable"; }
};
const voiceCredentials = () => resolveVoiceCredentials({ envToken: VOICE_TOKEN_ENV, tokenFile: voiceTokenPath(STATE_DIR), sharedToken: OPENCLAW_GATEWAY_TOKEN, device: VOICE_DEVICE_PROVIDER.get() });
const appBridge = createAppBridge({
  token: process.env.BASHT_APP_TOKEN,
  gatewayUrl: GATEWAY_TARGET,
  gatewayToken: OPENCLAW_GATEWAY_TOKEN,
  configPath: configPath(),
  log,
  gatewayCall: appBridgeGatewayCall,
  link: pendingLink,
  writeLink: pendingWriteLink,
  threadsGate: threadsGateCandidate,
  stateDir: STATE_DIR,
  workspaceDir: WORKSPACE_DIR,
  transcribe: appBridgeTranscribe,
  // Optional request signing ("basht-bridge-v1"): unset mode = `optional` (a signed request is verified, an unsigned one still passes; no secret = nothing to verify). See docs/BASHT_APP_BRIDGE.md ("Signing").
  signing: signingConfigFromEnv(process.env, (msg) => log.warn("app-bridge", msg)),
  // B7 documents (src/files-wiring.js): {} unless BASHT_FILES=on; then the safe extractor, the guard's taint mark and the outbox.
  // The files routes and files.v1 open only while the threads readiness gate is open (fail closed).
  filesDeps: createFilesDeps({ env: process.env, stateDir: STATE_DIR, workspaceDir: WORKSPACE_DIR, log: { info: (t, m) => console.log(`[${t}] ${m}`) } }),
  // B8-3 (BASHT_VOICE_CALL=on only): the call's own read+talk connection factory (see above); {} = the voice routes do not exist
  voiceCallDeps: VOICE_CALL_ON ? {
    tokenIssue: () => voiceCredentials().issue,
    connect: ({ onClose }) => {
      const c = voiceCredentials();
      if (c.issue) return Promise.reject(Object.assign(new Error("no_credential"), { code: "no_credential" }));
      return verifyVoiceCeiling(c.device.deviceId).then((issue) => {
        if (issue) { const code = issue === "scopes_too_broad" || issue === "scopes_not_granted" ? issue : "voice_auth_failed"; throw Object.assign(new Error(code), { code }); }
        return connectVoiceLink({ url: `ws://${INTERNAL_GATEWAY_HOST}:${INTERNAL_GATEWAY_PORT}`, token: c.token, device: c.device, onClose });
      });
    },
    // a call always leaves the owner app session tainted (sticky) unless the owner explicitly sets BASHT_VOICE_CALL_TAINT_STICKY=off (discouraged)
    markTainted: createTaintMarker(STATE_DIR), taintSticky: String(process.env.BASHT_VOICE_CALL_TAINT_STICKY ?? "").trim().toLowerCase() !== "off",
  } : {},
});
// B7 (BASHT_FILES=on and the bridge on only): the sweeper of the engine's openclaw-staged-* copies, per BASHT_STAGED_SWEEP (default
// dry-run: counts only). The bridge's own app-staging sweeper starts with its files store. Flag off: nothing starts.
if (appBridge) startFilesSweepers({ env: process.env, workspaceDir: WORKSPACE_DIR, log });
const threadsGate = appBridge ? threadsGateCandidate : null; // review I4: no bridge, no gate (nothing verifies, nothing is spawned)
// review I3: an in-process gateway restart or plugin reload is not a process exit: a link that drops closes the gate at once, a link
// that (re)connects and the gateway's config.changed / plugins.changed events re-verify soon (coalesced: one pass for a burst)
const onGatewayChange = (what) => (what === "down" ? threadsGate?.invalidate("gateway_link_down") : threadsGate?.nudge(`gateway_${String(what).replace(".", "_")}`));
if (appBridge) { gatewayLink = pendingLink; if (threadsGate) gatewayLink.watch(onGatewayChange); gatewayLink.start(); }
if (appBridge && pendingWriteLink) { gatewayWriteLink = pendingWriteLink; if (threadsGate) gatewayWriteLink.watch(onGatewayChange); gatewayWriteLink.start(); }
delete process.env.BASHT_APP_TOKEN; // like SETUP_PASSWORD: never inherited by the gateway, its tools or CLI children
delete process.env.BASHT_BRIDGE_SIGNING_SECRET; // same for the signing secrets
delete process.env.BASHT_BRIDGE_SIGNING_SECRET_PREVIOUS;
if (appBridge) app.use("/app/v1", appBridge);
// The audit-ledger proxy forwards over the EXISTING link only. That link runs only with the app bridge (BASHT_APP_TOKEN): it is never
// started just for the ledger, because a running link is also an approval client (see src/gateway-link.js). Without it every ledger
// request answers 503 LEDGER_LINK_DOWN and the broker stays fail-closed (AUDIT_UNAVAILABLE).
let auditLedgerServer = null;
if (AUDIT_LEDGER.enabled) {
  if (!appBridge) log.warn("audit-ledger", "BASHT_AUDIT_LEDGER_SECRET is set but the gateway link is off (BASHT_APP_TOKEN unset or too short): every ledger request is refused (503 LEDGER_LINK_DOWN)");
  const endpoint = createAuditLedgerEndpoint({
    secrets: AUDIT_LEDGER.secrets, allowedHosts: AUDIT_LEDGER.hosts, agents: AUDIT_LEDGER.agents, log, getLink: () => gatewayLink,
    ratePerMin: Number(process.env.BASHT_AUDIT_LEDGER_RATE_PER_MIN) > 0 ? Number(process.env.BASHT_AUDIT_LEDGER_RATE_PER_MIN) : 300,
  });
  startAuditLedgerServer({ endpoint, port: AUDIT_LEDGER.port, host: process.env.BASHT_AUDIT_LEDGER_BIND || "::" })
    .then((srv) => { auditLedgerServer = srv; log.info("audit-ledger", `internal audit-ledger endpoint listening on port ${AUDIT_LEDGER.port} (private network only)`); })
    // review r6: fail closed. A ledger that is configured but not listening would leave the port free for any same-uid process to
    // bind and answer the broker (it still needs the secret to sign, but the secret is readable without the exec sandbox): exit
    // non-zero, stopping the gateway first, so the platform restarts the service and the operator sees the error.
    .catch(async (err) => {
      log.error("audit-ledger", `audit-ledger endpoint could not listen on port ${AUDIT_LEDGER.port}: ${err?.code || err?.message}; exiting (fail closed)`);
      try { await stopGatewayProcess({ graceMs: 5_000 }); } catch { /* exiting anyway */ }
      process.exit(1);
    });
}
else app.use("/app/v1", (_req, res) => res.status(404).json({ ok: false, error: "not_enabled" }));

/** The bridge speaks to the gateway's chat endpoint, which OpenClaw keeps off by default. Enable it only with the bridge. */
async function ensureAppChatEndpoint() {
  if (!appBridge) return;
  try {
    const r = await runCmd(OPENCLAW_NODE, clawArgs(["config", "set", "gateway.http.endpoints.chatCompletions.enabled", "true", "--strict-json"]));
    log.info("app-bridge", `chat endpoint enable exit=${r.code}`);
  } catch (err) {
    log.warn("app-bridge", `could not enable the chat endpoint: ${err.message}`);
  }
}

app.get("/setup/healthz", async (_req, res) => {
  const configured = isConfigured();
  const health = describeGatewayHealth({
    configured,
    hasProcessHandle: isGatewayReady(),
    starting: isGatewayStarting(),
    reachable: configured ? (await probeGatewayOnce()).ok : false,
  });

  res.status(health.statusCode).json({
    ok: true,
    wrapper: true,
    configured,
    gatewayRunning: health.gatewayRunning,
    gatewayStarting: health.gatewayStarting,
    gatewayReachable: health.gatewayReachable,
  });
});

app.get("/setup", requireSetupAuth, (_req, res) => {
  res.sendFile(path.join(process.cwd(), "src", "public", "setup.html"));
});

app.get("/setup/config", requireSetupAuth, (_req, res) => {
  res.sendFile(path.join(process.cwd(), "src", "public", "config.html"));
});

app.get("/setup/api/config/raw", requireSetupAuth, (_req, res) => {
  const p = configPath();
  const exists = fs.existsSync(p);
  const content = exists ? fs.readFileSync(p, "utf8") : "";
  res.json({ ok: true, path: p, exists, content });
});

app.post("/setup/api/config/raw", requireSetupAuth, async (req, res) => {
  const content = String((req.body && req.body.content) || "");
  if (content.length > 500_000) {
    return res
      .status(413)
      .json({ ok: false, error: "Config too large (max 500KB)" });
  }
  try {
    JSON.parse(content);
  } catch (err) {
    return res
      .status(400)
      .json({ ok: false, error: `Invalid JSON: ${err.message}` });
  }

  fs.mkdirSync(STATE_DIR, { recursive: true });
  const p = configPath();
  let backupPath = null;
  if (fs.existsSync(p)) {
    backupPath = `${p}.bak-${new Date().toISOString().replace(/[:.]/g, "-")}`;
    fs.copyFileSync(p, backupPath);
  }

  // Write to a sibling tmp file then renameSync over the live config so a
  // crash or disk-full mid-write can't leave openclaw.json truncated.
  const tmp = `${p}.tmp-${process.pid}-${Date.now()}`;
  try {
    fs.writeFileSync(tmp, content, { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmp, p);
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch {}
    return res
      .status(500)
      .json({ ok: false, error: `Failed to write config: ${err.message}` });
  }

  let restarted = false;
  if (isConfigured()) {
    await restartGateway();
    restarted = true;
  }
  res.json({ ok: true, path: p, backupPath, restarted });
});

app.get("/setup/api/status", requireSetupAuth, async (_req, res) => {
  const { version } = await getOpenclawInfo();

  const authGroups = [
    {
      value: "anthropic",
      label: "Anthropic",
      hint: "API key",
      options: [
        { value: "apiKey", label: "Anthropic API key" },
      ],
    },
    {
      value: "openai",
      label: "OpenAI",
      hint: "API key / Codex",
      options: [
        { value: "openai-api-key", label: "OpenAI API key" },
        {
          value: "openai-device-code",
          label: "ChatGPT device pairing",
          hint: "ChatGPT login without an API key",
        },
      ],
    },
    {
      value: "google",
      label: "Google",
      hint: "API key",
      options: [
        { value: "gemini-api-key", label: "Google Gemini API key" },
      ],
    },
    {
      value: "deepseek",
      label: "DeepSeek",
      hint: "API key",
      options: [
        { value: "deepseek-api-key", label: "DeepSeek API key" },
      ],
    },
    {
      value: "openrouter",
      label: "OpenRouter",
      hint: "API key",
      options: [{ value: "openrouter-api-key", label: "OpenRouter API key" }],
    },
    {
      value: "xai",
      label: "xAI (Grok)",
      hint: "API key / device code",
      options: [
        { value: "xai-api-key", label: "xAI API key" },
        {
          value: "xai-device-code",
          label: "xAI device code",
          hint: "SuperGrok or X Premium login without an API key",
        },
      ],
    },
    {
      value: "mistral",
      label: "Mistral AI",
      hint: "API key",
      options: [{ value: "mistral-api-key", label: "Mistral API key" }],
    },
    {
      value: "together",
      label: "Together AI",
      hint: "API key",
      options: [{ value: "together-api-key", label: "Together AI API key" }],
    },
    {
      value: "huggingface",
      label: "Hugging Face",
      hint: "API key",
      options: [{ value: "huggingface-api-key", label: "Hugging Face API key" }],
    },
    {
      value: "copilot",
      label: "Copilot",
      hint: "GitHub + local proxy",
      options: [
        {
          value: "github-copilot",
          label: "GitHub Copilot (GitHub device login)",
        },
        { value: "copilot-proxy", label: "Copilot Proxy (local)" },
      ],
    },
    {
      value: "moonshot",
      label: "Moonshot AI",
      hint: "Kimi K2 + Kimi Code",
      options: [
        { value: "moonshot-api-key", label: "Moonshot AI API key" },
        { value: "moonshot-api-key-cn", label: "Moonshot AI API key (CN)" },
        { value: "kimi-code-api-key", label: "Kimi Code API key" },
      ],
    },
    {
      value: "minimax",
      label: "MiniMax",
      hint: "API key / OAuth",
      options: [
        { value: "minimax-global-api", label: "MiniMax API key (Global)" },
        { value: "minimax-global-oauth", label: "MiniMax OAuth (Global)" },
        { value: "minimax-cn-api", label: "MiniMax API key (CN)" },
        { value: "minimax-cn-oauth", label: "MiniMax OAuth (CN)" },
      ],
    },
    {
      value: "zai",
      label: "Z.AI (GLM 4.7)",
      hint: "API key / OAuth",
      options: [
        { value: "zai-api-key", label: "Z.AI API key" },
        { value: "zai-coding-global", label: "Z.AI Coding (Global)" },
        { value: "zai-coding-cn", label: "Z.AI Coding (CN)" },
        { value: "zai-global", label: "Z.AI (Global)" },
        { value: "zai-cn", label: "Z.AI (CN)" },
      ],
    },
    {
      value: "qwen",
      label: "Qwen Cloud",
      hint: "Standard / Coding Plan",
      options: [
        { value: "qwen-api-key", label: "Coding Plan (Global)" },
        { value: "qwen-api-key-cn", label: "Coding Plan (CN)" },
        { value: "qwen-standard-api-key", label: "Standard Plan (Global)" },
        { value: "qwen-standard-api-key-cn", label: "Standard Plan (CN)" },
      ],
    },
    {
      value: "venice",
      label: "Venice AI",
      hint: "API key",
      options: [{ value: "venice-api-key", label: "Venice AI API key" }],
    },
    {
      value: "chutes",
      label: "Chutes",
      hint: "OAuth / API key",
      options: [
        { value: "chutes", label: "Chutes OAuth" },
        { value: "chutes-api-key", label: "Chutes API key" },
      ],
    },
    {
      value: "kilocode",
      label: "Kilocode",
      hint: "API key",
      options: [{ value: "kilocode-api-key", label: "Kilocode API key" }],
    },
    {
      value: "xiaomi",
      label: "Xiaomi",
      hint: "API key",
      options: [{ value: "xiaomi-api-key", label: "Xiaomi API key" }],
    },
    {
      value: "volcengine",
      label: "Volcano Engine (Doubao)",
      hint: "API key",
      options: [{ value: "volcengine-api-key", label: "Volcano Engine API key" }],
    },
    {
      value: "byteplus",
      label: "BytePlus",
      hint: "API key",
      options: [{ value: "byteplus-api-key", label: "BytePlus API key" }],
    },
    {
      value: "qianfan",
      label: "Qianfan (Baidu)",
      hint: "API key",
      options: [{ value: "qianfan-api-key", label: "Qianfan API key" }],
    },
    {
      value: "ai-gateway",
      label: "Vercel AI Gateway",
      hint: "API key",
      options: [
        { value: "ai-gateway-api-key", label: "Vercel AI Gateway API key" },
      ],
    },
    {
      value: "cloudflare-ai-gateway",
      label: "Cloudflare AI Gateway",
      hint: "API key",
      options: [
        { value: "cloudflare-ai-gateway-api-key", label: "Cloudflare AI Gateway API key" },
      ],
    },
    {
      value: "litellm",
      label: "LiteLLM",
      hint: "Unified gateway",
      options: [{ value: "litellm-api-key", label: "LiteLLM API key" }],
    },
    {
      value: "opencode",
      label: "OpenCode",
      hint: "Zen / Go",
      options: [
        { value: "opencode-zen", label: "OpenCode Zen (multi-model proxy)" },
        { value: "opencode-go", label: "OpenCode Go" },
      ],
    },
    {
      value: "synthetic",
      label: "Synthetic",
      hint: "Anthropic-compatible (multi-model)",
      options: [{ value: "synthetic-api-key", label: "Synthetic API key" }],
    },
    {
      value: "self-hosted",
      label: "Self-hosted",
      hint: "Ollama / vLLM / SGLang",
      options: [
        { value: "ollama", label: "Ollama (local)" },
        { value: "vllm", label: "vLLM" },
        { value: "sglang", label: "SGLang" },
      ],
    },
    {
      value: "custom",
      label: "Custom endpoint",
      hint: "OpenAI / Anthropic compatible",
      options: [{ value: "custom-api-key", label: "Custom provider" }],
    },
  ];

  res.json({
    configured: isConfigured(),
    gatewayTarget: GATEWAY_TARGET,
    openclawVersion: version,
    authGroups,
  });
});

function buildOnboardArgs(payload) {
  const args = [
    "onboard",
    "--accept-risk",
    "--mode",
    "local",
    "--no-install-daemon",
    "--skip-health",
    "--workspace",
    WORKSPACE_DIR,
    "--gateway-bind",
    "loopback",
    "--gateway-port",
    String(INTERNAL_GATEWAY_PORT),
    "--gateway-auth",
    "token",
    "--gateway-token",
    OPENCLAW_GATEWAY_TOKEN,
    "--flow",
    "quickstart",
    "--non-interactive",
    "--json",
  ];

  if (payload.authChoice) {
    args.push("--auth-choice", payload.authChoice);

    const secret = (payload.authSecret || "").trim();
    const map = {
      apiKey: "--anthropic-api-key",
      "openai-api-key": "--openai-api-key",
      "gemini-api-key": "--gemini-api-key",
      "deepseek-api-key": "--deepseek-api-key",
      "openrouter-api-key": "--openrouter-api-key",
      "xai-api-key": "--xai-api-key",
      "mistral-api-key": "--mistral-api-key",
      "together-api-key": "--together-api-key",
      "huggingface-api-key": "--huggingface-api-key",
      "moonshot-api-key": "--moonshot-api-key",
      "moonshot-api-key-cn": "--moonshot-api-key",
      "kimi-code-api-key": "--kimi-code-api-key",
      "minimax-global-api": "--minimax-api-key",
      "minimax-cn-api": "--minimax-api-key",
      "zai-api-key": "--zai-api-key",
      "qwen-api-key": "--modelstudio-api-key",
      "qwen-api-key-cn": "--modelstudio-api-key-cn",
      "qwen-standard-api-key": "--modelstudio-standard-api-key",
      "qwen-standard-api-key-cn": "--modelstudio-standard-api-key-cn",
      "venice-api-key": "--venice-api-key",
      "chutes-api-key": "--chutes-api-key",
      "kilocode-api-key": "--kilocode-api-key",
      "xiaomi-api-key": "--xiaomi-api-key",
      "volcengine-api-key": "--volcengine-api-key",
      "byteplus-api-key": "--byteplus-api-key",
      "qianfan-api-key": "--qianfan-api-key",
      "ai-gateway-api-key": "--ai-gateway-api-key",
      "cloudflare-ai-gateway-api-key": "--cloudflare-ai-gateway-api-key",
      "litellm-api-key": "--litellm-api-key",
      "opencode-zen": "--opencode-zen-api-key",
      "opencode-go": "--opencode-go-api-key",
      "synthetic-api-key": "--synthetic-api-key",
      "custom-api-key": "--custom-api-key",
    };
    const flag = map[payload.authChoice];
    if (flag && secret) {
      args.push(flag, secret);
    }

    if (payload.authChoice === "custom-api-key") {
      const baseUrl = (payload.customBaseUrl || "").trim();
      const modelId = (payload.customModelId || "").trim();
      const compat = (payload.customCompatibility || "").trim();
      if (baseUrl) args.push("--custom-base-url", baseUrl);
      if (modelId) args.push("--custom-model-id", modelId);
      if (compat) args.push("--custom-compatibility", compat);
    }

    if (payload.authChoice === "cloudflare-ai-gateway-api-key") {
      const accountId = (payload.cloudflareAccountId || "").trim();
      const gatewayId = (payload.cloudflareGatewayId || "").trim();
      if (accountId) args.push("--cloudflare-ai-gateway-account-id", accountId);
      if (gatewayId) args.push("--cloudflare-ai-gateway-gateway-id", gatewayId);
    }

  }

  return args;
}

function runCmd(cmd, args, opts = {}) {
  return new Promise((resolve) => {
    const { autoInputs: _autoInputs, onOutput, stripOutput, ...spawnOpts } = opts;
    const proc = childProcess.spawn(cmd, args, {
      ...spawnOpts,
      env: {
        ...process.env,
        OPENCLAW_STATE_DIR: STATE_DIR,
        OPENCLAW_WORKSPACE_DIR: WORKSPACE_DIR,
      },
    });

    let out = "";
    const append = (d) => {
      const rawChunk = d.toString("utf8");
      const streamChunk = stripOutput ? stripAnsi(rawChunk) : rawChunk;
      out += rawChunk;
      onOutput?.(streamChunk);
    };
    proc.stdout?.on("data", append);
    proc.stderr?.on("data", append);

    proc.on("error", (err) => {
      out += `\n[spawn error] ${String(err)}\n`;
      resolve({ code: 127, output: out });
    });

    // a child killed by a signal has code null: never report that as success (src/exit-code.js)
    proc.on("close", (code, signal) => resolve({ code: exitCodeOf(code, signal), output: out, signal: signal ?? null }));
  });
}

const VALID_AUTH_CHOICES = [
  "apiKey",
  "openai-api-key",
  "openai-device-code",
  "gemini-api-key",
  "deepseek-api-key",
  "openrouter-api-key",
  "xai-api-key",
  "xai-device-code",
  "mistral-api-key",
  "together-api-key",
  "huggingface-api-key",
  "github-copilot",
  "copilot-proxy",
  "moonshot-api-key",
  "moonshot-api-key-cn",
  "kimi-code-api-key",
  "minimax-global-api",
  "minimax-global-oauth",
  "minimax-cn-api",
  "minimax-cn-oauth",
  "zai-api-key",
  "zai-coding-global",
  "zai-coding-cn",
  "zai-global",
  "zai-cn",
  "qwen-api-key",
  "qwen-api-key-cn",
  "qwen-standard-api-key",
  "qwen-standard-api-key-cn",
  "venice-api-key",
  "chutes",
  "chutes-api-key",
  "kilocode-api-key",
  "xiaomi-api-key",
  "volcengine-api-key",
  "byteplus-api-key",
  "qianfan-api-key",
  "ai-gateway-api-key",
  "cloudflare-ai-gateway-api-key",
  "litellm-api-key",
  "opencode-zen",
  "opencode-go",
  "synthetic-api-key",
  "ollama",
  "vllm",
  "sglang",
  "custom-api-key",
];

// Auth methods that rely on an interactive device-code / browser login. These
// can't be driven from the web wizard — direct the operator to run
// `openclaw wizard` from the Railway console instead.
const RAILWAY_CONSOLE_AUTH_CHOICES = [
  "openai-device-code",
  "xai-device-code",
];

function validatePayload(payload) {
  if (payload.authChoice && !VALID_AUTH_CHOICES.includes(payload.authChoice)) {
    return `Invalid authChoice: ${payload.authChoice}`;
  }
  if (RAILWAY_CONSOLE_AUTH_CHOICES.includes(payload.authChoice)) {
    return "This login uses an interactive device-code flow that the web setup can't run. Open the Railway console and run `openclaw wizard` to complete it, then return here.";
  }
  const stringFields = [
    "telegramToken",
    "discordToken",
    "slackBotToken",
    "slackAppToken",
    "authSecret",
    "model",
    "customBaseUrl",
    "customModelId",
    "customCompatibility",
    "cloudflareAccountId",
    "cloudflareGatewayId",
  ];
  for (const field of stringFields) {
    if (payload[field] !== undefined && typeof payload[field] !== "string") {
      return `Invalid ${field}: must be a string`;
    }
  }
  return null;
}

app.post("/setup/api/run", requireSetupAuth, async (req, res) => {
  const stream = (chunk) => {
    if (chunk) res.write(chunk);
  };

  try {
    if (isConfigured()) {
      await ensureGatewayRunning();
      return res
        .type("text/plain")
        .send("Already configured.\nUse Reset setup if you want to rerun onboarding.\n");
    }

    fs.mkdirSync(STATE_DIR, { recursive: true });
    fs.mkdirSync(WORKSPACE_DIR, { recursive: true });

    const payload = req.body || {};
    const validationError = validatePayload(payload);
    if (validationError) {
      return res.status(400).type("text/plain").send(`${validationError}\n`);
    }

    res.set({
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-cache",
    });

    const onboardArgs = buildOnboardArgs(payload);
    stream("Starting OpenClaw onboarding...\n\n");

    const onboard = await runCmd(OPENCLAW_NODE, clawArgs(onboardArgs), {
      onOutput: stream,
      stripOutput: true,
    });

    const ok = onboard.code === 0 && isConfigured();
    stream(`\n[setup] Onboarding exit=${onboard.code} configured=${isConfigured()}\n`);

    if (ok) {
      stream("\n[setup] Configuring gateway settings...\n");

      const tokenResult = await runCmd(
        OPENCLAW_NODE,
        clawArgs([
          "config",
          "set",
          "gateway.auth.token",
          OPENCLAW_GATEWAY_TOKEN,
        ]),
      );
      stream(`[config] gateway.auth.token exit=${tokenResult.code}\n`);

      if (payload.model?.trim()) {
        stream(`[setup] Setting model to ${payload.model.trim()}...\n`);
        const modelResult = await runCmd(
          OPENCLAW_NODE,
          clawArgs(["models", "set", payload.model.trim()]),
          { onOutput: stream, stripOutput: true },
        );
        stream(`[models set] exit=${modelResult.code}\n`);
      }

      async function configureChannel(name, cfgObj) {
        const set = await runCmd(
          OPENCLAW_NODE,
          clawArgs([
            "config",
            "set",
            "--json",
            `channels.${name}`,
            JSON.stringify(cfgObj),
          ]),
        );
        const get = await runCmd(
          OPENCLAW_NODE,
          clawArgs(["config", "get", `channels.${name}`]),
        );
        stream(
          `\n[${name} config] exit=${set.code} (output ${set.output.length} chars)\n${set.output || "(no output)"}` +
            `\n[${name} verify] exit=${get.code} (output ${get.output.length} chars)\n${get.output || "(no output)"}\n`,
        );
      }

      if (payload.telegramToken?.trim()) {
        await configureChannel("telegram", {
          enabled: true,
          dmPolicy: "pairing",
          botToken: payload.telegramToken.trim(),
          groupPolicy: "open",
          streaming: { mode: "partial" },
        });
      }

      if (payload.discordToken?.trim()) {
        await configureChannel("discord", {
          enabled: true,
          token: payload.discordToken.trim(),
          groupPolicy: "open",
          dm: { policy: "pairing" },
        });
      }

      if (payload.slackBotToken?.trim() || payload.slackAppToken?.trim()) {
        await configureChannel("slack", {
          enabled: true,
          botToken: payload.slackBotToken?.trim() || undefined,
          appToken: payload.slackAppToken?.trim() || undefined,
        });
      }

      stream("\n[setup] Starting gateway...\n");
      await restartGateway();
      stream("[setup] Gateway started.\n");
    }

    stream(ok ? "\n[setup] Complete.\n" : "\n[setup] Failed. Review the output above.\n");
    return res.end();
  } catch (err) {
    log.error("setup", `run error: ${String(err)}`);
    if (!res.headersSent) {
      return res.status(500).type("text/plain").send(`Internal error: ${String(err)}\n`);
    }
    stream(`\n[setup] Internal error: ${String(err)}\n`);
    return res.end();
  }
});

app.get("/setup/api/debug", requireSetupAuth, async (_req, res) => {
  const v = await runCmd(OPENCLAW_NODE, clawArgs(["--version"]));
  const help = await runCmd(
    OPENCLAW_NODE,
    clawArgs(["channels", "add", "--help"]),
  );
  res.json({
    wrapper: {
      node: process.version,
      port: PORT,
      stateDir: STATE_DIR,
      workspaceDir: WORKSPACE_DIR,
      configPath: configPath(),
      gatewayTokenFromEnv: Boolean(process.env.OPENCLAW_GATEWAY_TOKEN?.trim()),
      gatewayTokenPersisted: fs.existsSync(
        path.join(STATE_DIR, "gateway.token"),
      ),
      railwayCommit: process.env.RAILWAY_GIT_COMMIT_SHA || null,
    },
    openclaw: {
      entry: OPENCLAW_ENTRY,
      node: OPENCLAW_NODE,
      version: v.output.trim(),
      channelsAddHelpIncludesTelegram: help.output.includes("telegram"),
    },
  });
});

app.post("/setup/api/pairing/approve", requireSetupAuth, async (req, res) => {
  const { channel, code } = req.body || {};
  const channelValue = String(channel || "").trim().toLowerCase();
  const codeValue = String(code || "").trim();
  if (!channelValue || !codeValue) {
    return res
      .status(400)
      .json({
        ok: false,
        code: "invalid_request",
        message: "Choose a channel and enter a pairing code.",
        error: "Missing channel or code",
      });
  }
  if (!["telegram", "discord"].includes(channelValue)) {
    return res.status(400).json({
      ok: false,
      code: "invalid_channel",
      message: "Channel must be Telegram or Discord.",
      error: `Invalid channel: ${channelValue}`,
    });
  }
  const r = await runCmd(
    OPENCLAW_NODE,
    clawArgs(["pairing", "approve", channelValue, codeValue]),
  );
  const output = r.output || "";
  const cleanOutput = stripAnsi(output);

  if (r.code === 0) {
    return res.status(200).json({
      ok: true,
      code: "approved",
      message: "Channel access approved.",
      output,
    });
  }

  if (/no pending pairing request/i.test(cleanOutput)) {
    return res.status(404).json({
      ok: false,
      code: "no_pending_request",
      message:
        "No pending request matched that code. It may already be approved, expired, or replaced by a newer code.",
      output,
    });
  }

  return res.status(500).json({
    ok: false,
    code: "pairing_failed",
    message: "Channel approval failed. Review the log output for details.",
    output,
  });
});

app.post("/setup/api/reset", requireSetupAuth, async (_req, res) => {
  try {
    await stopGatewayProcess();
    fs.rmSync(configPath(), { force: true });
    res
      .type("text/plain")
      .send("OK - stopped gateway and deleted config file. You can rerun setup now.");
  } catch (err) {
    res.status(500).type("text/plain").send(String(err));
  }
});

app.post("/setup/api/doctor", requireSetupAuth, async (_req, res) => {
  const args = ["doctor", "--non-interactive", "--fix"];
  const result = await runCmd(OPENCLAW_NODE, clawArgs(args));
  return res.status(result.code === 0 ? 200 : 500).json({
    ok: result.code === 0,
    output: result.output,
  });
});

app.get("/setup/api/devices", requireSetupAuth, async (_req, res) => {
  try {
    const { listDevicePairing } = await loadDeviceBootstrapSdk();
    const data = await listDevicePairing();
    log.info(
      "devices",
      `local list pending=${data?.pending?.length ?? 0} paired=${data?.paired?.length ?? 0}`,
    );
    return res.json({ ok: true, data });
  } catch (err) {
    const message = err?.message || String(err);
    log.warn("devices", `local list failed: ${message}`);
    return res.status(500).json({ ok: false, error: message });
  }
});

app.post("/setup/api/devices/approve", requireSetupAuth, async (req, res) => {
  const requestId = String(req.body?.requestId || "").trim();

  try {
    const { approveDevicePairing, listDevicePairing } =
      await loadDeviceBootstrapSdk();
    const pairings = await listDevicePairing();
    const pending = Array.isArray(pairings?.pending) ? pairings.pending : [];

    let targetRequestId = requestId;
    if (targetRequestId) {
      const exists = pending.some(
        (request) => request?.requestId === targetRequestId,
      );
      if (!exists) {
        return res.status(404).json({
          ok: false,
          error: `Unknown pending device pairing request: ${targetRequestId}`,
        });
      }
    } else {
      const latest = newestPendingDevicePairing(pending);
      targetRequestId = latest?.requestId || "";
      if (!targetRequestId) {
        return res.status(404).json({
          ok: false,
          error: "No pending device pairing requests.",
        });
      }
    }

    const result = await approveDevicePairing(targetRequestId, {
      // /setup is guarded by SETUP_PASSWORD and runs in the same state volume
      // as the gateway, so it acts as the trusted bootstrap admin surface.
      callerScopes: ["operator.admin"],
    });

    if (!result) {
      return res.status(404).json({
        ok: false,
        error: `Unknown pending device pairing request: ${targetRequestId}`,
      });
    }

    if (result.status === "forbidden") {
      return res.status(403).json({
        ok: false,
        error: describeDeviceApprovalForbidden(result),
        reason: result.reason,
      });
    }

    return res.json({
      ok: true,
      requestId: targetRequestId,
      device: result.device,
      output: `Approved device pairing request ${targetRequestId}.`,
    });
  } catch (err) {
    const message = err?.message || String(err);
    log.error("devices", `local approve failed: ${message}`);
    return res.status(500).json({ ok: false, error: message });
  }
});

// B8-3 (BASHT_VOICE_CALL=on only): the one-time pairing of the voice device. SETUP_PASSWORD only (like /setup/api/devices/approve). It asks the gateway
// to pair the voice identity for exactly read + talk, then (after the owner approved the request) stores the device token it is issued in
// <state dir>/voice-link/device-token (0600). The token is never returned or logged. Run it, approve the printed requestId, run it again.
if (VOICE_CALL_ON) {
  app.post("/setup/api/voice/pair", requireSetupAuth, async (_req, res) => {
    const device = VOICE_DEVICE_PROVIDER.get();
    if (!device) return res.status(409).json({ ok: false, error: "no_voice_device" });
    try {
      await ensureGatewayRunning();
      const r = await pairVoiceDevice({ url: `ws://${INTERNAL_GATEWAY_HOST}:${INTERNAL_GATEWAY_PORT}`, sharedToken: OPENCLAW_GATEWAY_TOKEN, device, stateDir: STATE_DIR, verifyCeiling: verifyVoiceCeiling });
      log.info("voice-call", `pairing ${r.state}${r.code ? ` ${r.code}` : ""}${r.detail ? ` (${r.detail})` : ""}`);
      if (r.state === "refused") return res.status(r.code === "scopes_too_broad" ? 409 : 502).json({ ok: false, error: r.code, ...(r.detail ? { detail: r.detail } : {}), deviceId: device.deviceId });
      return res.json({ ok: true, state: r.state, deviceId: device.deviceId, ...(r.requestId ? { requestId: r.requestId } : {}), ...(r.scopes ? { scopes: r.scopes } : {}) });
    } catch (err) {
      log.warn("voice-call", `pairing error ${err?.code ?? "error"}`);
      return res.status(500).json({ ok: false, error: "pairing_failed" });
    }
  });
}

app.post("/setup/api/devices/reject", requireSetupAuth, async (req, res) => {
  const { requestId } = req.body || {};
  if (!requestId) {
    return res.status(400).json({ ok: false, error: "Missing requestId" });
  }
  // TODO: switch this to the bootstrap SDK once rejectDevicePairing is exported
  // from openclaw/plugin-sdk/device-bootstrap.
  const args = [
    "devices", "reject", String(requestId),
    "--token", OPENCLAW_GATEWAY_TOKEN,
  ];
  const result = await runCmd(OPENCLAW_NODE, clawArgs(args));
  return res
    .status(result.code === 0 ? 200 : 500)
    .json({ ok: result.code === 0, output: result.output });
});

// Streaming export (src/export-stream.js): starts sending at once, no temp file, one at a time, stops with the client.
registerStreamingExport(app, requireSetupAuth, {
  stateDir: STATE_DIR,
  workspaceDir: WORKSPACE_DIR,
  password: SETUP_PASSWORD,
  log,
});

const IMPORT_MAX_BYTES = 1024 * 1024 * 1024;

/** Streams a request body to `file` (created exclusively, 0600), enforcing `max` bytes. Resolves to the byte count. */
function receiveUpload(req, file, max) {
  return new Promise((resolve, reject) => {
    const out = fs.createWriteStream(file, { flags: "wx", mode: 0o600 });
    let n = 0;
    req.on("data", (chunk) => {
      n += chunk.length;
      if (n > max) {
        req.unpipe(out);
        out.destroy();
        const e = new Error(`Archive too large (max ${Math.round(max / 1e6)} MB).`);
        e.status = 413;
        reject(e);
        req.resume();
      }
    });
    req.on("aborted", () => {
      out.destroy();
      const e = new Error("Upload interrupted.");
      e.status = 400;
      reject(e);
    });
    out.on("error", (err) => {
      err.status = /ENOSPC/.test(String(err.code)) ? 507 : 500;
      reject(err);
    });
    out.on("finish", () => resolve(n));
    req.pipe(out);
  });
}

app.post(
  "/setup/api/import",
  requireSetupAuth,
  async (req, res) => {
    const dataRoot = "/data";
    const isUnder = (p) => {
      const abs = path.resolve(p);
      return abs === dataRoot || abs.startsWith(dataRoot + path.sep);
    };

    if (!isUnder(STATE_DIR) || !isUnder(WORKSPACE_DIR)) {
      return res.status(400).json({
        ok: false,
        error: "Import only supported when state/workspace dirs are under /data.",
      });
    }

    // The upload is streamed to the volume (it used to be buffered in memory, up to 250 MB). Refuse early when it
    // cannot fit: the archive and its extracted copy both live on the volume until the swap.
    if (!/^application\/zip\b/i.test(String(req.get("content-type") || ""))) {
      return res.status(415).json({ ok: false, error: "Upload must be application/zip." });
    }
    const declared = Number(req.get("content-length") || 0);
    if (declared > IMPORT_MAX_BYTES) {
      return res.status(413).json({ ok: false, error: `Archive too large (max ${Math.round(IMPORT_MAX_BYTES / 1e6)} MB).` });
    }
    if (declared > 0) {
      try {
        const st = fs.statfsSync(dataRoot);
        const free = Number(st.bavail) * Number(st.bsize);
        if (free < declared * 2.2 + 200e6) {
          return res.status(507).json({
            ok: false,
            error: `Not enough free space on the volume for this restore: needs about ${Math.round((declared * 2.2 + 200e6) / 1e6)} MB, ${Math.round(free / 1e6)} MB free.`,
          });
        }
      } catch {}
    }

    const ts = new Date().toISOString().replace(/[:.]/g, "-");
    const tmpZip = path.join(dataRoot, `.import-${ts}.zip`);
    const tmpExtract = path.join(dataRoot, `.import-extract-${ts}`);
    const stateAbs = path.resolve(STATE_DIR);
    const workspaceAbs = path.resolve(WORKSPACE_DIR);
    // Archive entries are stored relative — `zip` strips the leading "/" from
    // absolute paths it was given, so /data/.openclaw becomes data/.openclaw.
    const stateRel = stateAbs.replace(/^\//, "");
    const workspaceRel = workspaceAbs.replace(/^\//, "");
    const allowedPrefixes = [stateRel, workspaceRel];
    const cleanup = () => {
      try { fs.rmSync(tmpZip, { force: true }); } catch {}
      try { fs.rmSync(tmpExtract, { recursive: true, force: true }); } catch {}
    };

    let archivePassword = SETUP_PASSWORD;
    const headerPw = req.get("x-archive-password");
    if (headerPw) {
      try {
        const decoded = Buffer.from(headerPw, "base64").toString("utf8").trim();
        if (decoded) archivePassword = decoded;
      } catch {
        return res.status(400).json({
          ok: false,
          error: "Invalid X-Archive-Password header.",
        });
      }
    }

    const reject = (status, error, extra = {}) => {
      const e = new Error(error);
      e.status = status;
      e.extra = extra;
      return e;
    };
    const walkRejectSymlinks = (dir) => {
      const st = fs.lstatSync(dir);
      if (st.isSymbolicLink()) {
        const rel = path.relative(tmpExtract, dir) || path.basename(dir);
        throw reject(400, `Refusing symlink in archive: ${rel}`);
      }
      if (st.isDirectory()) {
        for (const name of fs.readdirSync(dir)) {
          walkRejectSymlinks(path.join(dir, name));
        }
        return;
      }
      if (!st.isFile()) {
        const rel = path.relative(tmpExtract, dir) || path.basename(dir);
        throw reject(400, `Refusing non-regular entry in archive: ${rel}`);
      }
    };

    const backups = [];
    let gatewayWasStopped = false;
    try {
      const uploaded = await receiveUpload(req, tmpZip, IMPORT_MAX_BYTES);
      if (uploaded === 0) throw reject(400, "Empty or invalid request body.");

      // Pre-validate every archive entry. Reject anything that isn't under one
      // of the configured state/workspace prefixes — the archive is gated by
      // SETUP_PASSWORD but we never want a malformed or hand-crafted backup to
      // write outside /data.
      // -Z (ZipInfo) doesn't accept -P; entry names aren't encrypted so we
      // don't need the password just to list them.
      const list = await runCmd("unzip", ["-Z1", tmpZip]);
      if (list.code !== 0) {
        throw reject(
          400,
          "Failed to read archive. Check the file and that SETUP_PASSWORD matches.",
          { output: list.output },
        );
      }
      const entries = list.output.split("\n").map((s) => s.trim()).filter(Boolean);
      const entryAllowed = (e) => {
        if (e.startsWith("/") || /^[A-Za-z]:[\\/]/.test(e)) return false;
        const norm = e.replace(/\\/g, "/").replace(/\/+$/, "");
        if (norm.split("/").includes("..")) return false;
        return allowedPrefixes.some((p) => norm === p || norm.startsWith(p + "/"));
      };
      const bad = entries.filter((e) => !entryAllowed(e));
      if (bad.length) {
        throw reject(
          400,
          `Archive contains ${bad.length} entries outside ${STATE_DIR} / ${WORKSPACE_DIR}. ` +
            `First few: ${bad.slice(0, 3).join(", ")}`,
        );
      }

      // Extract into a sibling directory under /data so renames into
      // STATE_DIR / WORKSPACE_DIR are intra-volume (atomic on POSIX).
      // We extract BEFORE stopping the gateway so a wrong password or
      // corrupt archive doesn't cost the user any gateway downtime.
      fs.mkdirSync(tmpExtract, { recursive: true });
      const extractResult = await runCmd("unzip", ["-P", archivePassword, "-o", tmpZip, "-d", tmpExtract]);
      if (extractResult.code !== 0) {
        log.error("import", `unzip exit ${extractResult.code}: ${extractResult.output}`);
        // unzip exit 82 = wrong password; 81 = needs password but none given.
        if (extractResult.code === 82 || extractResult.code === 81) {
          throw reject(
            400,
            headerPw
              ? "Incorrect archive password."
              : "Incorrect archive password. If this backup was exported from another instance, supply that instance's SETUP_PASSWORD.",
          );
        }
        throw reject(500, "Failed to extract archive.", { output: extractResult.output });
      }

      // unzip can restore symlinks (zip -y) and other non-regular entries that
      // would let a crafted archive smuggle e.g. data/.openclaw → /etc. Walk
      // the extracted tree with lstat and reject anything that isn't a plain
      // dir or file before we move it into place.
      walkRejectSymlinks(tmpExtract);

      // Replace each target dir wholesale: rename target → backup, then move
      // extracted dir into place. Skips dirs absent from the backup so a
      // partial archive doesn't wipe an unrelated dir.
      const replacements = [
        { target: stateAbs, source: path.join(tmpExtract, stateRel) },
        { target: workspaceAbs, source: path.join(tmpExtract, workspaceRel) },
      ];

      // Even after walkRejectSymlinks, the entry at the source path itself
      // could be a regular file masquerading as data/.openclaw. Require an
      // actual directory before swapping it in for STATE_DIR / WORKSPACE_DIR.
      // Run this validation BEFORE stopping the gateway so a malformed
      // archive doesn't cost any downtime.
      const validReplacements = [];
      for (const r of replacements) {
        if (!fs.existsSync(r.source)) continue;
        if (!fs.lstatSync(r.source).isDirectory()) {
          throw reject(
            400,
            `Archive entry ${path.relative(tmpExtract, r.source)} is not a directory.`,
          );
        }
        validReplacements.push(r);
      }

      // The state tree must be private to this user (OpenClaw 2026.11.10 refuses to start on a group/other-readable
      // client credential directory, and an import ZIP has no directory modes). Only ever removes access. Done before
      // the gateway is stopped so a failure costs no downtime.
      if (validReplacements.some((r) => r.target === stateAbs)) restrictToOwner(path.join(tmpExtract, stateRel));

      // Now that the archive is fully extracted and validated, take down the
      // gateway. From here through the rename swap, downtime is unavoidable.
      // Hold the maintenance lock for the whole swap (also when the gateway was not running).
      await pauseGateway("import");
      gatewayWasStopped = true;

      for (const { target, source } of validReplacements) {
        const backup = `${target}.bak-${ts}`;
        if (fs.existsSync(target)) {
          fs.renameSync(target, backup);
          backups.push({ target, backup });
        }
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.renameSync(source, target);
      }

      for (const { backup } of backups) {
        try { fs.rmSync(backup, { recursive: true, force: true }); } catch {}
      }
      backups.length = 0;

      log.info("import", `restored ${uploaded} bytes from archive`);
      // A live export carries the Gateway owner lease of the instance it was copied from; OpenClaw 2026.11.10 never reclaims
      // such an unverifiable owner by itself. Our Gateway is stopped (maintenance lock), so a lease still present is the
      // source's, not ours: clear it with OpenClaw's own recover-lock (see src/gateway-lock-recovery.js).
      // Set BASHT_IMPORT_KEEP_FOREIGN_LOCK=1 to skip this and recover manually instead. Never blocks the import.
      if (process.env.BASHT_IMPORT_KEEP_FOREIGN_LOCK !== "1") {
        try {
          const lock = await recoverRestoredGatewayLock((args) => runCmd(OPENCLAW_NODE, clawArgs(args)));
          if (lock.recovered) log.info("import", `cleared ${lock.holders} gateway owner record(s) carried by the archive`);
          else if (lock.holders) log.warn("import", `gateway owner record(s) from the archive kept: ${lock.reason}`);
        } catch (err) {
          log.warn("import", `gateway owner recovery skipped: ${err.message}`);
        }
      }
      gatewayWasStopped = false;
      await resumeGateway();
      return res.json({ ok: true, output: extractResult.output });
    } catch (err) {
      const status = err.status ?? 500;
      const extra = err.extra ?? {};
      if (status >= 500) log.error("import", `error: ${err.message}`);
      // Roll back any partial replacement.
      for (const { target, backup } of backups) {
        try { fs.rmSync(target, { recursive: true, force: true }); } catch {}
        try { fs.renameSync(backup, target); } catch {}
      }
      if (gatewayWasStopped) await resumeGateway().catch(() => {});
      return res.status(status).json({ ok: false, error: err.message, ...extra });
    } finally {
      cleanup();
    }
  },
);

// Official Daftra invoice PDFs created by the `pdf` command, behind the existing setup login.
registerExportDownload(app, requireSetupAuth, WORKSPACE_DIR);

// Encrypted off-Railway backup (opt-in via BASHT_BACKUP_PUBLIC_KEY; the server holds only the public key).
registerBackupRoute(app, requireSetupAuth, {
  stateDir: STATE_DIR,
  workspaceDir: WORKSPACE_DIR,
  publicKeyPem: process.env.BASHT_BACKUP_PUBLIC_KEY,
  pauseGateway,
  resumeGateway,
  log,
});

app.get("/logs", requireSetupAuth, (_req, res) => {
  res.sendFile(path.join(process.cwd(), "src", "public", "logs.html"));
});

app.get("/setup/api/logs", requireSetupAuth, async (_req, res) => {
  try {
    const content = fs.readFileSync(LOG_FILE, "utf8");
    const lines = content.split("\n").filter(Boolean);
    const requested = Number.parseInt(String(_req.query.lines ?? "500"), 10);
    const limit = Number.isFinite(requested) && requested > 0 ? Math.min(requested, 5000) : 500;
    return res.json({ ok: true, lines: lines.slice(-limit) });
  } catch (err) {
    if (err.code === "ENOENT") {
      return res.json({ ok: true, lines: [] });
    }
    return res.status(500).json({ ok: false, error: err.message });
  }
});

app.get("/setup/api/logs/stream", requireSetupAuth, (req, res) => {
  res.writeHead(200, {
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-cache",
    Connection: "keep-alive",
  });

  for (const line of logRingBuffer) {
    res.write(`data: ${JSON.stringify(line)}\n\n`);
  }

  sseClients.add(res);
  req.on("close", () => {
    sseClients.delete(res);
  });
});

const proxy = httpProxy.createProxyServer({
  target: GATEWAY_TARGET,
  ws: true,
  changeOrigin: true,
  proxyTimeout: 120_000,
  timeout: 120_000,
});

proxy.on("error", (err, _req, res) => {
  log.error("proxy", String(err));
  // WebSocket proxying passes the raw client socket here (no headersSent): close it instead of leaving it open.
  if (res && typeof res.headersSent === "undefined" && typeof res.destroy === "function") {
    res.destroy();
    return;
  }
  if (res && typeof res.headersSent !== "undefined" && !res.headersSent) {
    res.writeHead(503, { "Content-Type": "text/html" });
    try {
      const html = fs.readFileSync(
        path.join(process.cwd(), "src", "public", "loading.html"),
        "utf8",
      );
      res.end(html);
    } catch {
      res.end("Gateway unavailable. Retrying...");
    }
  }
});

const PROXY_ORIGIN = process.env.RAILWAY_PUBLIC_DOMAIN
  ? `https://${process.env.RAILWAY_PUBLIC_DOMAIN}`
  : GATEWAY_TARGET;

// The gateway token is attached ONLY to requests that carry the valid setup password (decided per request in
// classifyProxiedRequest). Anonymous internet traffic reaches the gateway with its own credentials, so the gateway's
// own auth applies; previously every anonymous request was upgraded to full operator access.
const INJECT_GATEWAY_TOKEN = Symbol("injectGatewayToken");
const CARRIES_SETUP_PASSWORD = Symbol("carriesSetupPassword");

function classifyProxiedRequest(req) {
  const auth = authenticateSetupRequest(req, setupAuthOptions);
  req[INJECT_GATEWAY_TOKEN] = mayInjectGatewayToken(req.url, auth);
  req[CARRIES_SETUP_PASSWORD] = auth === "ok";
  return auth;
}

function setProxiedAuthorization(proxyReq, req) {
  if (req[INJECT_GATEWAY_TOKEN] === true) {
    proxyReq.setHeader("Authorization", `Bearer ${OPENCLAW_GATEWAY_TOKEN}`);
  } else if (req[CARRIES_SETUP_PASSWORD] === true) {
    // e.g. /hooks/* opened in a logged-in browser: never forward the admin password upstream.
    proxyReq.removeHeader("Authorization");
  }
}

proxy.on("proxyReq", (proxyReq, req, res) => {
  setProxiedAuthorization(proxyReq, req);
  proxyReq.setHeader("Origin", PROXY_ORIGIN);
  rebuildForwardedHeaders(
    proxyReq,
    req,
    process.env.RAILWAY_PUBLIC_DOMAIN,
  );
});

proxy.on("proxyReqWs", (proxyReq, req, socket, options, head) => {
  setProxiedAuthorization(proxyReq, req);
  proxyReq.setHeader("Origin", PROXY_ORIGIN);
  rebuildForwardedHeaders(
    proxyReq,
    req,
    process.env.RAILWAY_PUBLIC_DOMAIN,
  );
});

app.use(async (req, res) => {
  if (req.path === "/") {
    return res.sendFile(path.join(process.cwd(), "src", "public", "loading.html"));
  }

  if (!isConfigured() && !req.path.startsWith("/setup")) {
    return res.redirect("/setup");
  }

  if (isConfigured()) {
    if (!isGatewayReady()) {
      let gatewayReachable = false;
      try {
        await ensureGatewayRunning();
        gatewayReachable = (await probeGatewayOnce()).ok;
      } catch {
        return res
          .status(503)
          .sendFile(path.join(process.cwd(), "src", "public", "loading.html"));
      }

      if (
        !canServeGatewayRequest({
          configured: true,
          reachable: gatewayReachable,
        })
      ) {
        return res
          .status(503)
          .sendFile(path.join(process.cwd(), "src", "public", "loading.html"));
      }
    }
  }

  const auth = classifyProxiedRequest(req);
  if (auth === "blocked") {
    res.set("Retry-After", String(Math.ceil(setupLoginLimiter.windowMs / 1000)));
    return res.status(429).type("text/plain").send("Too many failed logins. Try again later.");
  }
  if (auth === "invalid") {
    res.set("WWW-Authenticate", 'Basic realm="OpenClaw Setup"');
    return res.status(401).type("text/plain").send("Invalid password");
  }

  if (req.path === "/openclaw" && !req.query.token) {
    // The token-bearing link is handed out only after the setup login (it used to be given to any visitor).
    if (auth !== "ok") {
      res.set("WWW-Authenticate", 'Basic realm="OpenClaw Setup"');
      return res.status(401).type("text/plain").send("Auth required");
    }
    res.set("Cache-Control", "no-store");
    res.set("Referrer-Policy", "no-referrer");
    return res.redirect(`/openclaw?token=${encodeURIComponent(OPENCLAW_GATEWAY_TOKEN)}`);
  }

  return proxy.web(req, res, { target: GATEWAY_TARGET });
});

const server = app.listen(PORT, () => {
  log.info("wrapper", `listening on port ${PORT}`);
  log.info("wrapper", `setup wizard: http://localhost:${PORT}/setup`);
  log.info("wrapper", `configured: ${isConfigured()}`);
  void probeDeviceBootstrapSdk();
  // Start the opt-in read-only storage heartbeat only after boot-time doctor/gateway initialization.
  // This prevents its first scan racing OpenClaw's legitimate state migrations.
  if (isConfigured()) {
    (async () => {
      await recoverStaleGatewayLockOnBoot();
      if (migrateDisabledWorkshop(configPath())) log.info("wrapper", "Removed disabled legacy skills.workshop; private backup preserved");
      try {
        log.info("wrapper", "running openclaw doctor --fix...");
        const dr = await runCmd(OPENCLAW_NODE, clawArgs(["doctor", "--fix"]));
        log.info("wrapper", `doctor --fix exit=${dr.code}`);
        if (dr.output) log.info("wrapper", dr.output);
      } catch (err) {
        log.warn("wrapper", `doctor --fix failed: ${err.message}`);
      }
      await ensureAppChatEndpoint();
      await ensureGatewayRunning();
      gatewayLink?.kick();
      gatewayWriteLink?.kick();
    })().catch((err) => {
      log.error("wrapper", `failed to start gateway at boot: ${err.message}`);
    }).finally(() => {
      startStorageDiagnostics({ log, env: process.env });
    });
  } else {
    startStorageDiagnostics({ log, env: process.env });
  }
});

server.on("upgrade", async (req, socket, head) => {
  // A client may reset the TCP connection at any point of the handshake. Without a listener that 'error' is unhandled
  // and kills the whole wrapper (and with it the gateway and WhatsApp): any anonymous client could do that at will.
  socket.on("error", (err) => {
    if (err?.code !== "ECONNRESET" && err?.code !== "EPIPE") log.warn("websocket", `client socket error: ${err?.code || err?.message}`);
    socket.destroy();
  });
  if (!isConfigured()) {
    socket.destroy();
    return;
  }
  try {
    await ensureGatewayRunning();
  } catch (err) {
    log.warn("websocket", `gateway not ready: ${err.message}`);
    socket.destroy();
    return;
  }
  const auth = classifyProxiedRequest(req);
  if (auth === "blocked" || auth === "invalid") {
    const status = auth === "blocked" ? "429 Too Many Requests" : "401 Unauthorized";
    socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
    return;
  }
  proxy.ws(req, socket, head, { target: GATEWAY_TARGET });
});

async function gracefulShutdown(signal) {
  log.info("wrapper", `received ${signal}, shutting down`);
  shuttingDown = true;

  clearInterval(setupLimiterSweep);
  gatewayLink?.stop();
  gatewayWriteLink?.stop();

  server.close();
  auditLedgerServer?.close();

  try {
    await stopGatewayProcess({ graceMs: 25_000 });
  } catch (err) {
    log.warn("wrapper", `error stopping gateway: ${err.message}`);
  }

  process.exit(0);
}

process.on("SIGTERM", () => gracefulShutdown("SIGTERM"));
process.on("SIGINT", () => gracefulShutdown("SIGINT"));
