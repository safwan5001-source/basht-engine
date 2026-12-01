// Reads storage-diag summary lines ("[storage-diag] {"v":1,"ts":...,"level":...}") on stdin and checks that each FIRST-scan alert level equals what the
// product's own thresholds (src/storage-diagnostics.js nextAlertState) dictate for the filesystem usage that scan measured.
// A "warn" on a runner whose disk is >= 85 % used is CORRECT behaviour; a "warn" on a roomy disk, or "ok" on a nearly full one, is a bug.
// Hermetic by construction: the verdict never depends on how full the CI runner's disk happens to be. Exit 0 = every line agrees (>= 1 line).
import { createInterface } from 'node:readline';
import { DEFAULTS, nextAlertState } from '../src/storage-diagnostics.js';

let n = 0; let bad = 0;
for await (const line of createInterface({ input: process.stdin })) {
  const i = line.indexOf('[storage-diag] {'); if (i < 0) continue;
  let j; try { j = JSON.parse(line.slice(i + '[storage-diag] '.length)); } catch { continue; }
  if (typeof j.level !== 'string' || typeof j.fs?.usedPct !== 'number') continue;
  const want = nextAlertState(undefined, j.fs.usedPct, 0).state.level;     // first scan: previous state is "ok"
  n++;
  if (j.level !== want) { bad++; console.log(`MISMATCH: reported ${j.level}, thresholds (${DEFAULTS.warnPct}/${DEFAULTS.critPct}%) dictate ${want} at usedPct=${j.fs.usedPct}`); }
  else console.log(`ok: level=${j.level} at usedPct=${j.fs.usedPct} (thresholds ${DEFAULTS.warnPct}/${DEFAULTS.critPct}%)`);
}
if (n === 0) { console.log('no storage-diag summary line to check'); process.exit(1); }
process.exit(bad ? 1 : 0);
