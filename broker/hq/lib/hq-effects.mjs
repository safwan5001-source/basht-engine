// BASHT HQ — at-most-once external effects (review point 3).
//
// INERT unless a caller uses it. Rule: before ANY external effect the broker RESERVES the effect in a ledger, keyed by
//     key = sha256(agentId | task_id | step | payload_digest)
// and persists `in_flight` before sending. The effect id is sent to the target as an external FINGERPRINT where the target
// supports it (Daftra: appended to the draft's `notes`), so the target itself can later answer "did this effect happen?".
//
// States:  reserved -> in_flight -> confirmed            (target answered with success)
//                                 -> failed               (target answered with a DEFINITE refusal: nothing was created)
//                                 -> unknown              (timeout, network error, 5xx, crash after send)
//          unknown  --reconcile--> confirmed | not_found  (fingerprint looked up IN THE TARGET)
//          failed | not_found --explicit retry--> reserved (attempt + 1; the fingerprint is looked up again first)
// NEVER auto-retry: an `unknown` / `in_flight` effect refuses every new request with the same key until reconciled.
// Concurrency: reservation and every transition are compare-and-set; for the file ledger the reservation is an O_EXCL create
// and transitions hold an O_EXCL lock file, so two concurrent identical requests produce exactly one external effect.
// Production ledger = the control plane (executeEffectViaControlPlane below); the memory/file ledgers are for the lab and tests.
import { createHash } from 'node:crypto';
import { mkdir, open, readFile, rename, unlink, readdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

export const EFFECT_STATES = Object.freeze(['reserved', 'in_flight', 'confirmed', 'failed', 'unknown', 'not_found']);
const RETRYABLE = new Set(['failed', 'not_found']);
const KEY = /^[0-9a-f]{64}$/;

export class EffectRejected extends Error {           // the target DEFINITELY did not perform the effect
  constructor(message, code = 'TARGET_REJECTED') { super(message); this.name = 'EffectRejected'; this.code = code; }
}
export class EffectConflict extends Error {
  constructor(message, code = 'EFFECT_CONFLICT') { super(message); this.name = 'EffectConflict'; this.code = code; }
}

/** Stable JSON = Python json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False) for JSON-native values
 *  (strings, integers, booleans, null, arrays, objects) — the control plane's digest_of(). Non-integer numbers are refused:
 *  Python and JavaScript print floats differently, and the digest must be the same on both sides. */
export function stableJson(v) {
  if (v === null || typeof v === 'boolean' || typeof v === 'string') return JSON.stringify(v);
  if (typeof v === 'number') { if (!Number.isSafeInteger(v)) throw new Error('payload numbers must be safe integers (encode amounts as strings)'); return String(v); }
  if (Array.isArray(v)) return '[' + v.map(stableJson).join(',') + ']';
  if (typeof v === 'object') return '{' + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ':' + stableJson(v[k])).join(',') + '}';
  throw new Error('payload is not JSON');
}
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const payloadDigest = (payload) => createHash('sha256').update(stableJson(payload ?? null)).digest('hex');
/** sha256(agent|task|step|payload_digest) — the control plane's effect_key(), which canonicalises the task UUID (lower case). */
export function effectKey({ agentId, taskId, step, payloadDigest: pd }) {
  for (const [n, v] of [['agentId', agentId], ['taskId', taskId], ['step', step], ['payloadDigest', pd]])
    if (typeof v !== 'string' || !v || v.includes('|')) throw new Error('effect key part ' + n + ' must be a non-empty string without |');
  const task = UUID_RE.test(taskId) ? taskId.toLowerCase() : taskId;
  return createHash('sha256').update(`${agentId}|${task}|${step}|${pd}`).digest('hex');
}
export const effectIdOf = (key) => 'eff_' + key.slice(0, 32);
export const fingerprintOf = (effectId) => `[basht-effect:${effectId}]`;

// ---------------------------------------------------------------------------------------------------------------------
// Ledger interface: reserve(record) -> { created, record };  get(key) -> record|null;
//                   transition(key, fromStates[], patch) -> record (throws EffectConflict when the state is not in fromStates)
//                   list() -> record[]
// ---------------------------------------------------------------------------------------------------------------------
export function createMemoryEffectLedger() {
  const rows = new Map();
  return {
    async reserve(rec) { if (rows.has(rec.key)) return { created: false, record: structuredClone(rows.get(rec.key)) }; rows.set(rec.key, structuredClone(rec)); return { created: true, record: structuredClone(rec) }; },
    async get(key) { return rows.has(key) ? structuredClone(rows.get(key)) : null; },
    async transition(key, from, patch) {
      const r = rows.get(key);
      if (!r) throw new EffectConflict('no such effect', 'EFFECT_MISSING');
      if (!from.includes(r.state)) throw new EffectConflict(`effect is ${r.state}, expected ${from.join('|')}`);
      const next = { ...r, ...patch, history: [...(r.history ?? []), { from: r.state, to: patch.state ?? r.state, at: patch.updated_at }] };
      rows.set(key, next); return structuredClone(next);
    },
    async list() { return [...rows.values()].map((r) => structuredClone(r)); },
  };
}

/** One JSON file per effect under `dir` (mode 0700/0600). Safe across processes that share the directory. */
export function createFileEffectLedger(dir) {
  const file = (key) => { if (!KEY.test(key)) throw new Error('bad effect key'); return join(dir, key + '.json'); };
  const ensure = () => mkdir(dir, { recursive: true, mode: 0o700 });
  async function writeAtomic(path, obj) { const tmp = path + '.tmp-' + process.pid + '-' + Math.random().toString(36).slice(2); await writeFile(tmp, JSON.stringify(obj), { mode: 0o600 }); await rename(tmp, path); }
  async function withLock(key, fn) {
    const lock = join(dir, key + '.lock'); let fh;
    for (let i = 0; i < 200 && !fh; i++) { try { fh = await open(lock, 'wx', 0o600); } catch (e) { if (e.code !== 'EEXIST') throw e; await new Promise((r) => setTimeout(r, 5)); } }
    if (!fh) throw new EffectConflict('effect is locked by another writer', 'EFFECT_LOCKED');
    try { return await fn(); } finally { await fh.close(); await unlink(lock).catch(() => {}); }
  }
  return {
    async reserve(rec) {
      await ensure();
      let fh;
      try { fh = await open(file(rec.key), 'wx', 0o600); }
      catch (e) { if (e.code === 'EEXIST') { for (let i = 0; i < 50; i++) { const cur = await this.get(rec.key); if (cur) return { created: false, record: cur }; await new Promise((r) => setTimeout(r, 5)); } throw new EffectConflict('effect exists but is unreadable', 'EFFECT_UNREADABLE'); } throw e; }
      try { await fh.writeFile(JSON.stringify(rec)); await fh.sync(); } finally { await fh.close(); }
      return { created: true, record: structuredClone(rec) };
    },
    async get(key) { try { const t = await readFile(file(key), 'utf8'); return t ? JSON.parse(t) : null; } catch (e) { if (e.code === 'ENOENT' || e instanceof SyntaxError) return null; throw e; } },
    async transition(key, from, patch) {
      return withLock(key, async () => {
        const r = await this.get(key);
        if (!r) throw new EffectConflict('no such effect', 'EFFECT_MISSING');
        if (!from.includes(r.state)) throw new EffectConflict(`effect is ${r.state}, expected ${from.join('|')}`);
        const next = { ...r, ...patch, history: [...(r.history ?? []), { from: r.state, to: patch.state ?? r.state, at: patch.updated_at }] };
        await writeAtomic(file(key), next); return next;
      });
    },
    async list() {
      let names = []; try { names = (await readdir(dir)).filter((n) => /^[0-9a-f]{64}\.json$/.test(n)); } catch { return []; }
      const out = []; for (const n of names) { const r = await this.get(n.slice(0, -5)); if (r) out.push(r); } return out;
    },
  };
}

const iso = (t) => new Date(t).toISOString();
function withTimeout(promise, ms) {
  let timer;
  return Promise.race([promise, new Promise((_, rej) => { timer = setTimeout(() => rej(Object.assign(new Error('effect timed out'), { code: 'EFFECT_TIMEOUT' })), ms); timer.unref?.(); })]).finally(() => clearTimeout(timer));
}

/**
 * executeEffect({ ledger, agentId, taskId, step, payload, perform, lookup, timeoutMs, now })
 *   perform({ effectId, fingerprint, attempt, payload }) -> result (resolve = confirmed; throw EffectRejected = definitely nothing
 *           happened; any other throw / timeout = UNKNOWN)
 *   lookup(fingerprint) -> { found: true, result } | { found: false }   (needed for any retry after failed/not_found)
 * Returns { status, effectId, key, attempt, result?, replay? } with status one of:
 *   confirmed | failed | effect_unknown | in_progress
 */
export async function executeEffect({ ledger, agentId, taskId, step, payload, perform, lookup, timeoutMs = 30_000, now = Date.now }) {
  const pd = payloadDigest(payload);
  const key = effectKey({ agentId, taskId, step, payloadDigest: pd });
  const effectId = effectIdOf(key); const fingerprint = fingerprintOf(effectId);
  const t0 = now();
  const fresh = { key, effect_id: effectId, fingerprint, agent_id: agentId, task_id: taskId, step, payload_digest: pd, state: 'reserved', attempt: 1, created_at: iso(t0), updated_at: iso(t0), history: [] };
  let { created, record } = await ledger.reserve(fresh);
  const out = (status, r, extra = {}) => ({ status, effectId, key, attempt: r.attempt, ...extra });

  if (!created) {
    if (record.state === 'confirmed') return out('confirmed', record, { result: record.result, replay: true });
    if (record.state === 'unknown') return out('effect_unknown', record, { reason: 'a previous attempt has an unknown outcome; reconcile before retrying' });
    if (record.state === 'in_flight' || record.state === 'reserved') return out('in_progress', record, { reason: 'an identical effect is already in progress' });
    if (!RETRYABLE.has(record.state)) return out('effect_unknown', record, { reason: 'unexpected state ' + record.state });
    // explicit retry of a failed / not_found effect: claim it (CAS: only one concurrent retry wins), then re-check the target
    try { record = await ledger.transition(key, [...RETRYABLE], { state: 'reserved', attempt: record.attempt + 1, updated_at: iso(now()), error_code: undefined }); }
    catch (e) { if (e instanceof EffectConflict) { const cur = await ledger.get(key); return out(cur?.state === 'confirmed' ? 'confirmed' : 'in_progress', cur ?? record, { result: cur?.result, replay: cur?.state === 'confirmed' }); } throw e; }
    if (typeof lookup !== 'function') {
      await ledger.transition(key, ['reserved'], { state: 'unknown', updated_at: iso(now()), error_code: 'NO_LOOKUP_FOR_RETRY' });
      return out('effect_unknown', record, { reason: 'retry needs a fingerprint lookup in the target' });
    }
    let seen; try { seen = await lookup(fingerprint); } catch { seen = null; }
    if (!seen) { await ledger.transition(key, ['reserved'], { state: 'unknown', updated_at: iso(now()), error_code: 'LOOKUP_FAILED' }); return out('effect_unknown', record, { reason: 'target lookup failed before retry' }); }
    if (seen.found) { const r = await ledger.transition(key, ['reserved'], { state: 'confirmed', result: seen.result ?? null, updated_at: iso(now()), confirmed_by: 'lookup' }); return out('confirmed', r, { result: r.result, replay: true }); }
  }

  // persist in_flight BEFORE the request leaves (a crash after this point is recovered as `unknown`, never as "not sent")
  record = await ledger.transition(key, ['reserved'], { state: 'in_flight', updated_at: iso(now()), sent_at: iso(now()) });
  try {
    const result = await withTimeout(Promise.resolve().then(() => perform({ effectId, fingerprint, attempt: record.attempt, payload })), timeoutMs);
    const r = await ledger.transition(key, ['in_flight'], { state: 'confirmed', result: result ?? null, updated_at: iso(now()), confirmed_by: 'response' });
    return out('confirmed', r, { result: r.result });
  } catch (e) {
    if (e instanceof EffectRejected) {
      const r = await ledger.transition(key, ['in_flight'], { state: 'failed', error_code: e.code, updated_at: iso(now()) });
      return out('failed', r, { reason: e.message, code: e.code });
    }
    const r = await ledger.transition(key, ['in_flight'], { state: 'unknown', error_code: e?.code ?? 'EFFECT_ERROR', updated_at: iso(now()) }).catch(() => record);
    return out('effect_unknown', r, { reason: 'the outcome is unknown (' + (e?.code ?? 'error') + '); it will NOT be retried automatically' });
  }
}

/** Crash recovery: every effect left `in_flight` (process died after persisting it) becomes `unknown`. */
export async function recoverInFlight(ledger, { now = Date.now, olderThanMs = 0 } = {}) {
  const changed = [];
  for (const r of await ledger.list()) {
    if (r.state !== 'in_flight' || now() - Date.parse(r.updated_at) < olderThanMs) continue;
    try { changed.push(await ledger.transition(r.key, ['in_flight'], { state: 'unknown', error_code: 'CRASH_RECOVERED', updated_at: iso(now()) })); } catch { /* raced */ }
  }
  return changed;
}

/**
 * Reconciler: resolve an `unknown` effect by looking its fingerprint up IN THE TARGET.
 *   -> confirmed (found) | not_found (a retry is now allowed) | unknown (lookup failed: stays blocked)
 * `minAgeMs` keeps a slow in-flight request from being declared not_found too early.
 */
export async function reconcileEffect({ ledger, key, lookup, now = Date.now, minAgeMs = 0 }) {
  const r = await ledger.get(key);
  if (!r) throw new EffectConflict('no such effect', 'EFFECT_MISSING');
  if (r.state !== 'unknown') return { status: r.state, record: r };
  if (now() - Date.parse(r.sent_at ?? r.updated_at) < minAgeMs) return { status: 'unknown', record: r, reason: 'too early to reconcile' };
  let seen; try { seen = await lookup(r.fingerprint); } catch { return { status: 'unknown', record: r, reason: 'lookup failed' }; }
  if (seen?.found) { const n = await ledger.transition(key, ['unknown'], { state: 'confirmed', result: seen.result ?? null, confirmed_by: 'reconcile', updated_at: iso(now()) }); return { status: 'confirmed', record: n }; }
  if (seen && seen.found === false) { const n = await ledger.transition(key, ['unknown'], { state: 'not_found', reconciled_at: iso(now()), updated_at: iso(now()) }); return { status: 'not_found', record: n }; }
  return { status: 'unknown', record: r, reason: 'lookup gave no answer' };
}

// ---------------------------------------------------------------------------------------------------------------------
// The SAME protocol on the real control plane (safwan-api hq.effects; routes /internal/v1/hq/effects/*). The control plane owns
// the ledger: reserve -> { execute, effect } (exactly one caller gets execute:true per (tenant, sha256(agent|task|step|digest)));
// states pending -> confirmed | unknown | failed; unknown -> confirmed | not_found ONLY via reconcile by the OWNER principal;
// retry only from failed / not_found (attempt + 1, max 3); an expired pending lease becomes unknown, never a retry.
// An approval given to reserve is consumed in the same transaction (one approval backs at most one effect).
// ---------------------------------------------------------------------------------------------------------------------
const CP_REF = /^[A-Za-z0-9_.:/#@+=-]{1,200}$/;
const refOf = (result) => { const r = String(result?.record_id ?? result?.ref ?? 'ok'); return CP_REF.test(r) ? r : 'ok'; };
const errOf = (e) => String(e?.code ?? e?.name ?? 'error').slice(0, 200) || 'error';

/**
 * executeEffectViaControlPlane({ cp, agentId, tenantId, taskId, step, payload, perform, lookup, approvalRequestId, action, timeoutMs })
 * Returns { status: confirmed | failed | effect_unknown | in_progress | paused, effectId, attempt, result?, replay?, reasons? }.
 * NEVER auto-retries: an `unknown` effect stays blocked until the owner reconciles it (see reconcileLookup).
 */
export async function executeEffectViaControlPlane({ cp, agentId, tenantId, taskId, step, payload, perform, lookup, approvalRequestId, action, leaseSeconds, timeoutMs = 30_000 }) {
  const payload_digest = payloadDigest(payload);
  let r;
  try { r = await cp.reserveEffect(agentId, { tenant_id: tenantId, task_id: taskId, step, payload_digest, ...(approvalRequestId ? { approval_request_id: approvalRequestId, action: action ?? step } : {}), ...(leaseSeconds ? { lease_seconds: leaseSeconds } : {}) }); }
  catch (e) { if (e?.status === 423) return { status: 'paused', code: e.code, reasons: e.reasons ?? [] }; throw e; }
  let eff = r.effect; const out = (status, extra = {}) => ({ status, effectId: eff.effect_id, attempt: eff.attempt, ...extra });
  const fingerprint = fingerprintOf(eff.effect_id);
  if (!r.execute) {
    if (eff.state === 'confirmed') return out('confirmed', { result: { record_id: eff.effect_ref }, replay: true });
    if (eff.state === 'pending') return out('in_progress', { reason: 'an identical effect is already in progress' });
    if (eff.state === 'unknown') return out('effect_unknown', { reason: 'unknown outcome: the owner must reconcile before any retry' });
    if (eff.state !== 'failed' && eff.state !== 'not_found') return out('effect_unknown', { reason: 'unexpected state ' + eff.state });
    // explicit retry: re-check the target BEFORE sending again
    if (typeof lookup !== 'function') return out('effect_unknown', { reason: 'retry needs a fingerprint lookup in the target' });
    let seen; try { seen = await lookup(fingerprint); } catch { seen = null; }
    if (!seen) return out('effect_unknown', { reason: 'target lookup failed before retry' });
    try { r = await cp.retryEffect(agentId, { tenant_id: tenantId, effect_id: eff.effect_id }); }
    catch (e) { if (e?.status === 423) return out('paused', { code: e.code, reasons: e.reasons ?? [] }); if (e?.status === 409) return out('in_progress', { code: e.code }); throw e; }
    eff = r.effect;
    if (seen.found) { eff = await cp.confirmEffect(agentId, { tenant_id: tenantId, effect_id: eff.effect_id, effect_ref: refOf(seen.result) }); return out('confirmed', { result: seen.result, replay: true }); }
  }
  // the reservation (state pending, with a lease) is committed BEFORE anything leaves
  let result;
  try { result = await withTimeout(Promise.resolve().then(() => perform({ effectId: eff.effect_id, fingerprint, attempt: eff.attempt, payload })), timeoutMs); }
  catch (e) {
    if (e instanceof EffectRejected) { await cp.failEffect(agentId, { tenant_id: tenantId, effect_id: eff.effect_id, error: errOf(e) }).catch(() => {}); return out('failed', { code: e.code, reason: e.message }); }
    // unknown outcome; if even this report fails, the lease expiry turns the effect unknown on the control plane
    await cp.markEffectUnknown(agentId, { tenant_id: tenantId, effect_id: eff.effect_id, error: errOf(e) }).catch(() => {});
    return out('effect_unknown', { reason: 'the outcome is unknown (' + errOf(e) + '); it will NOT be retried automatically' });
  }
  try { eff = await cp.confirmEffect(agentId, { tenant_id: tenantId, effect_id: eff.effect_id, effect_ref: refOf(result) }); }
  catch { return out('effect_unknown', { result, reason: 'the effect happened but its confirmation was not recorded; the lease will mark it unknown for reconciliation' }); }
  return out('confirmed', { result });
}

/** For the owner's reconciler (the control plane accepts reconcile ONLY from the owner principal): look the fingerprint up in the
 *  target and return the body for POST /internal/v1/hq/effects/reconcile. Never submits it itself. */
export async function reconcileLookup({ tenantId, effectId, lookup }) {
  const seen = await lookup(fingerprintOf(effectId));
  return seen?.found ? { tenant_id: tenantId, effect_id: effectId, result: 'found', found_ref: refOf(seen.result) } : { tenant_id: tenantId, effect_id: effectId, result: 'not_found' };
}

// ---------------------------------------------------------------------------------------------------------------------
// Daftra draft target: the fingerprint travels in the draft's `notes`; lookup scans recent drafts' notes.
// ASSUMPTIONS (not verified against a live tenant): POST /api2/invoices.json accepts {Invoice:{..., notes}} and the list endpoint
// returns `notes` on each row. Lookup does NOT rely on a server-side notes filter; it pages the most recent `maxPages` pages.
// ---------------------------------------------------------------------------------------------------------------------
export function createDaftraDraftTarget({ baseUrl, fetcher = fetch, headers = {}, maxPages = 3, pageSize = 50 }) {
  const origin = new URL(baseUrl).origin;
  return {
    async perform({ fingerprint, payload }) {
      const invoice = { ...(payload?.Invoice ?? payload ?? {}), draft: 1 };
      invoice.notes = [invoice.notes, fingerprint].filter(Boolean).join('\n');
      let res;
      try { res = await fetcher(new URL('/api2/invoices.json', origin), { method: 'POST', redirect: 'manual', headers: { 'Content-Type': 'application/json', Accept: 'application/json', ...headers }, body: JSON.stringify({ Invoice: invoice }) }); }
      catch (e) { throw Object.assign(new Error('network error'), { code: 'NETWORK' }); }         // UNKNOWN: it may have arrived
      const text = await res.text(); let json = null; try { json = JSON.parse(text); } catch { /* ignore */ }
      if (res.status >= 200 && res.status < 300 && json?.id) return { record_id: String(json.id) };
      if (res.status === 400 || res.status === 401 || res.status === 403 || res.status === 422) throw new EffectRejected('Daftra refused the draft (' + res.status + ')', 'DAFTRA_' + res.status);
      throw Object.assign(new Error('Daftra answered ' + res.status), { code: 'DAFTRA_' + res.status });   // 5xx/other: UNKNOWN
    },
    async lookup(fingerprint) {
      for (let page = 1; page <= maxPages; page++) {
        const res = await fetcher(new URL(`/api2/invoices.json?limit=${pageSize}&page=${page}`, origin), { method: 'GET', redirect: 'manual', headers: { Accept: 'application/json', ...headers } });
        if (res.status !== 200) throw new Error('lookup failed ' + res.status);
        const json = await res.json();
        for (const row of json?.data ?? []) { const inv = row?.Invoice ?? row; if (typeof inv?.notes === 'string' && inv.notes.includes(fingerprint)) return { found: true, result: { record_id: String(inv.id) } }; }
        if (!json?.pagination?.next) break;
      }
      return { found: false };
    },
  };
}
