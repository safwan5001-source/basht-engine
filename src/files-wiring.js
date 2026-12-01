// B7 integration: how the wrapper (src/server.js) wires the documents feature into the app bridge. ONE place, so the wiring is
// testable without starting the server (src/files-wiring.test.mjs boots the bridge with BASHT_FILES off and on).
//
// BASHT_FILES unset/off: createFilesDeps returns {} and startFilesSweepers starts nothing: no extractor, no taint marker, no outbox, no
// sweeper, no timer, no file touched. The bridge with `filesDeps: {}` and the flag off is exactly the bridge before batch 7.
// BASHT_FILES=on:
//   extractor   ENG-2's safe extractor (src/office-extract.js) as { extract, capabilities() -> {office, ocr} }; office = the venv
//               Python ($OFFICE_PYTHON, default /opt/basht-office/bin/python) and the extractor files exist; ocr = office + tesseract
//               with Arabic and English data. Checked on every /status and upload (cheap stat calls), so an image without the layer
//               simply does not advertise files.office.v1 / files.ocr.v1. Rejected files: <stateDir>/app-quarantine (reason only).
//   app-taint   <stateDir>/app-taint is created (0700) here at start (review F8: the guard reads a missing dir as tainted while on).
//   markTainted ENG-3's taint mark (src/app-taint.js) on the state dir the guard reads; `requireTaint` makes the bridge refuse to open
//               files without it (fail closed: a file turn must never run without the guard knowing it is untrusted).
//   outbox      ENG-3's outgoing files (src/outbox-files.js) under <workspace>/outbox.
//   The files routes open only while the threads readiness gate is open (src/app-bridge.js filesOpen = store ready AND threadsOpen()):
//   files.v1 is never advertised unless the threads protections were verified by the last pass.
// Sweepers (BASHT_FILES=on only): the bridge's own app-staging sweeper starts with the files store (src/files-store.js); the engine's
// openclaw-staged-* copies (src/staged-sweeper.js) per BASHT_STAGED_SWEEP: unset/"dry-run"/anything else = dry-run (counts only),
// "on" = deletes (older than 7 days, every check of staged-sweeper.js), "off" = not started. Logs carry counts only.
import { filesEnabled } from "./app-bridge-files.js";
import { createTaintMarker, ensureTaintDir } from "./app-taint.js";
import { createOfficeExtractor } from "./office-extract.js";
import { createOutbox } from "./outbox-files.js";
import { startStagedSweeper } from "./staged-sweeper.js";

/** The staged-copies sweeper mode for this environment: "off" whenever BASHT_FILES is not on. */
export function filesStagedSweepMode(env = process.env) {
  if (!filesEnabled(env)) return "off";
  const v = env?.BASHT_STAGED_SWEEP;
  return v === "on" ? "on" : v === "off" ? "off" : "dry-run";
}

/**
 * The bridge's `filesDeps` ({} with the flag off). `extractor` may be injected (tests); otherwise ENG-2's extractor on `stateDir`.
 * @param {{ env?: object, stateDir: string, workspaceDir: string, extractor?: any }} o
 */
export function createFilesDeps({ env = process.env, stateDir, workspaceDir, extractor } = {}) {
  if (!filesEnabled(env)) return {};
  // review F8: the taint dir exists from the start (0700), so the guard can read a MISSING dir as tainted (someone removed it to open
  // the gate). A failure here is not fatal: the guard then treats every app session as tainted (fail closed) until it exists.
  try { ensureTaintDir(stateDir); } catch { /* fail closed in the guard */ }
  let ex = extractor;
  if (ex === undefined) {
    const office = createOfficeExtractor({ stateDir, ...(env?.OFFICE_PYTHON?.trim() ? { python: env.OFFICE_PYTHON.trim() } : {}) });
    ex = {
      extract: (a) => office.extractFile(a),
      capabilities: () => { const o = office.officeAvailable(); return { office: o, ocr: o && office.ocrAvailable() }; },
    };
  }
  return {
    extractor: ex,
    markTainted: createTaintMarker(stateDir),
    outbox: createOutbox({ workspaceRoot: workspaceDir }),
    requireTaint: true,
  };
}

/**
 * Start the sweeper of the engine's staged copies (BASHT_FILES=on only; see filesStagedSweepMode). Returns {mode, stop()} or null.
 * `log` is the wrapper's logger ({info}); lines are counts only.
 */
export function startFilesSweepers({ env = process.env, workspaceDir, log, start = startStagedSweeper } = {}) {
  const mode = filesStagedSweepMode(env);
  if (mode === "off") return null;
  const s = start({ workspaceDir, dryRun: mode !== "on", log: (line) => log?.info?.("staged-sweep", line) });
  log?.info?.("staged-sweep", `started (${mode})`);
  return { mode, stop: () => s?.stop?.() };
}
