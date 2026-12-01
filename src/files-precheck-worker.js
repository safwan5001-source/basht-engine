// B7 review fix 9: the PDF pre-check runs here, in a worker thread, never on the engine's main event loop. A crafted PDF that makes
// PDFium spin or grow is ended by the parent (terminate after PDF_PRECHECK_TIMEOUT_MS) without stalling the bridge.
import { parentPort, workerData } from "node:worker_threads";
import { precheckPdf } from "./files-precheck.js";

let r;
try {
  const lib = await import(workerData.libUrl);
  r = typeof lib?.openPdf === "function" ? await precheckPdf(Buffer.from(workerData.buf), lib) : { error: "engine_unavailable" };
} catch { r = { error: "engine_unavailable" }; }
parentPort.postMessage(r);
