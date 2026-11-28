// BASHT HQ at-most-once external effects (review point 3): crash after send, duplicate retry, concurrent duplicates.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, readdir, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createMemoryEffectLedger, createFileEffectLedger, executeEffect, reconcileEffect, recoverInFlight, effectKey, payloadDigest, fingerprintOf, effectIdOf,
  EffectRejected, createDaftraDraftTarget as createTarget, reconcileLookup } from '../lib/hq-effects.mjs';

// these tests model a list endpoint the owner has verified (drafts + notes); hq-effects-reconcile tests cover listVerified=false
const createDaftraDraftTarget = (o) => createTarget({ listVerified: true, ...o });
const daftraTime = (ms) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ');

// Mock Daftra: drafts carry `notes` and a `created` time (newest first); it can "crash after send" (record the draft, then fail to answer).
export function mockDaftra({ now = Date.now } = {}) {
  const invoices = []; let mode = 'ok'; let nextId = 9000;
  const fetch = async (url, init = {}) => {
    const u = new URL(url);
    if (init.method === 'POST' && u.pathname === '/api2/invoices.json') {
      if (mode === 'reject') return new Response(JSON.stringify({ message: 'invalid client' }), { status: 422 });
      if (mode === 'down') throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } });
      const inv = JSON.parse(init.body).Invoice; const id = nextId++; invoices.push({ ...inv, id, created: daftraTime(now()) });
      if (mode === 'crash_after_send') throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } });   // created, but no answer
      if (mode === 'hang_after_send') return new Promise(() => {});
      if (mode === 'error500_after_send') return new Response('{}', { status: 500 });
      return new Response(JSON.stringify({ code: 202, result: 'successful', id }), { status: 202 });
    }
    if ((init.method ?? 'GET') === 'GET' && u.pathname === '/api2/invoices.json') {
      if (mode === 'lookup_down') return new Response('{}', { status: 503 });
      const limit = Number(u.searchParams.get('limit')); const page = Number(u.searchParams.get('page'));
      const rows = invoices.slice().reverse().slice((page - 1) * limit, page * limit).map((r) => ({ notes: null, ...r }));
      return new Response(JSON.stringify({ code: 200, data: rows.map((r) => ({ Invoice: r })), pagination: { next: page * limit < invoices.length ? 'n' : null } }), { status: 200 });
    }
    return new Response('{}', { status: 404 });
  };
  const seed = (n, { at = now(), notes = 'other draft' } = {}) => { for (let i = 0; i < n; i++) invoices.push({ id: nextId++, client_id: 1, notes, created: daftraTime(at) }); };
  return { invoices, fetch, seed, set mode(m) { mode = m; }, get mode() { return mode; } };
}

const base = { agentId: 'mizan', taskId: 'task-1', step: 'create_draft', payload: { Invoice: { client_id: 4, notes: 'March fuel' } } };

for (const [name, make] of [['memory', async () => ({ ledger: createMemoryEffectLedger(), done: async () => {} })],
  ['file', async () => { const d = await mkdtemp(join(tmpdir(), 'hq-eff-')); return { ledger: createFileEffectLedger(join(d, 'effects')), dir: join(d, 'effects'), done: () => rm(d, { recursive: true, force: true }) }; }]]) {

  test(`[${name}] happy path: one effect, fingerprint in Daftra notes; a duplicate request is a replay, not a second effect`, async () => {
    const { ledger, done } = await make(); const d = mockDaftra();
    const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch });
    const r1 = await executeEffect({ ledger, ...base, perform: target.perform, lookup: target.lookup });
    assert.equal(r1.status, 'confirmed'); assert.equal(r1.result.record_id, '9000');
    assert.equal(d.invoices.length, 1); assert.ok(d.invoices[0].notes.endsWith(fingerprintOf(r1.effectId))); assert.equal(d.invoices[0].draft, 1);
    const r2 = await executeEffect({ ledger, ...base, perform: target.perform, lookup: target.lookup });
    assert.equal(r2.status, 'confirmed'); assert.equal(r2.replay, true); assert.equal(d.invoices.length, 1);
    const other = await executeEffect({ ledger, ...base, payload: { Invoice: { client_id: 5 } }, perform: target.perform, lookup: target.lookup });
    assert.equal(other.status, 'confirmed'); assert.equal(d.invoices.length, 2, 'a different payload is a different effect');
    await done();
  });

  test(`[${name}] concurrent duplicate requests produce exactly one external effect`, async () => {
    const { ledger, done } = await make(); const d = mockDaftra();
    const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch });
    let performs = 0;
    const perform = async (a) => { performs++; await new Promise((r) => setTimeout(r, 20)); return target.perform(a); };
    const results = await Promise.all(Array.from({ length: 25 }, () => executeEffect({ ledger, ...base, perform, lookup: target.lookup })));
    assert.equal(performs, 1); assert.equal(d.invoices.length, 1);
    assert.equal(results.filter((r) => r.status === 'confirmed' && !r.replay).length, 1);
    assert.ok(results.every((r) => ['confirmed', 'in_progress'].includes(r.status)));
    await done();
  });

  test(`[${name}] crash after send => effect_unknown; NEVER auto-retried; reconcile finds the fingerprint => confirmed`, async () => {
    const { ledger, done } = await make(); const d = mockDaftra();
    const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch });
    d.mode = 'crash_after_send';
    const r1 = await executeEffect({ ledger, ...base, perform: target.perform, lookup: target.lookup });
    assert.equal(r1.status, 'effect_unknown'); assert.equal(d.invoices.length, 1, 'the draft WAS created');
    d.mode = 'ok';
    for (let i = 0; i < 3; i++) assert.equal((await executeEffect({ ledger, ...base, perform: target.perform, lookup: target.lookup })).status, 'effect_unknown');
    assert.equal(d.invoices.length, 1, 'no retry while unknown');
    const rec = await reconcileEffect({ ledger, key: r1.key, lookup: target.lookup, minAgeMs: 0 });
    assert.equal(rec.status, 'confirmed'); assert.equal(rec.record.result.record_id, '9000');
    const after = await executeEffect({ ledger, ...base, perform: target.perform, lookup: target.lookup });
    assert.equal(after.status, 'confirmed'); assert.equal(after.replay, true); assert.equal(d.invoices.length, 1);
    await done();
  });

  test(`[${name}] timeout and 5xx after send are unknown too; lookup failure keeps it unknown`, async () => {
    const { ledger, done } = await make(); const d = mockDaftra();
    const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch });
    d.mode = 'hang_after_send';
    const r1 = await executeEffect({ ledger, ...base, perform: target.perform, lookup: target.lookup, timeoutMs: 30 });
    assert.equal(r1.status, 'effect_unknown');
    d.mode = 'lookup_down';
    assert.equal((await reconcileEffect({ ledger, key: r1.key, lookup: target.lookup, minAgeMs: 0 })).status, 'unknown');
    d.mode = 'error500_after_send';
    const r2 = await executeEffect({ ledger, ...base, step: 'other', perform: target.perform, lookup: target.lookup });
    assert.equal(r2.status, 'effect_unknown');
    await done();
  });

  test(`[${name}] request never arrived => reconcile not_found => explicit retry allowed (target re-checked first), exactly one effect`, async () => {
    const { ledger, done } = await make(); const d = mockDaftra();
    const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch });
    d.mode = 'down';
    const r1 = await executeEffect({ ledger, ...base, perform: target.perform, lookup: target.lookup });
    assert.equal(r1.status, 'effect_unknown'); assert.equal(d.invoices.length, 0);
    d.mode = 'ok';
    assert.equal((await reconcileEffect({ ledger, key: r1.key, lookup: target.lookup, minAgeMs: 0 })).status, 'not_found');
    const [a, b] = await Promise.all([executeEffect({ ledger, ...base, perform: target.perform, lookup: target.lookup }), executeEffect({ ledger, ...base, perform: target.perform, lookup: target.lookup })]);
    assert.equal(d.invoices.length, 1, 'two concurrent retries, one effect');
    assert.ok([a, b].some((r) => r.status === 'confirmed' && r.attempt === 2));
    await done();
  });

  test(`[${name}] definite rejection (422) => failed; a retry re-checks the fingerprint, then sends once`, async () => {
    const { ledger, done } = await make(); const d = mockDaftra();
    const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch });
    d.mode = 'reject';
    const r1 = await executeEffect({ ledger, ...base, perform: target.perform, lookup: target.lookup });
    assert.equal(r1.status, 'failed'); assert.equal(r1.code, 'DAFTRA_422');
    d.mode = 'ok';
    let lookups = 0; const lookup = async (fp, o) => { lookups++; return target.lookup(fp, o); };
    const r2 = await executeEffect({ ledger, ...base, perform: target.perform, lookup });
    assert.equal(r2.status, 'confirmed'); assert.equal(r2.attempt, 2); assert.equal(lookups, 1); assert.equal(d.invoices.length, 1);
    const noLookup = await executeEffect({ ledger, ...base, step: 's2', perform: async () => { throw new EffectRejected('no'); } });
    assert.equal(noLookup.status, 'failed');
    assert.equal((await executeEffect({ ledger, ...base, step: 's2', perform: async () => ({}) })).status, 'effect_unknown', 'no lookup => a retry is not allowed to send');
    await done();
  });
}

test('[file] process crash after persisting in_flight: a fresh process recovers it as unknown, never as "not sent"', async () => {
  const d0 = await mkdtemp(join(tmpdir(), 'hq-eff-crash-')); const dir = join(d0, 'effects');
  const daftra = mockDaftra(); const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: daftra.fetch });
  const ledgerA = createFileEffectLedger(dir);
  // simulate the process dying while the request is in flight: perform never settles, we abandon the promise
  let sent; const sentP = new Promise((r) => { sent = r; });
  void executeEffect({ ledger: ledgerA, ...base, perform: async (a) => { await target.perform(a); sent(); return new Promise(() => {}); }, lookup: target.lookup, timeoutMs: 1e9 });
  await sentP;
  const files = (await readdir(dir)).filter((n) => n.endsWith('.json'));
  assert.equal(files.length, 1); assert.equal(JSON.parse(await readFile(join(dir, files[0]), 'utf8')).state, 'in_flight');
  const ledgerB = createFileEffectLedger(dir);                                   // "restarted" process
  assert.equal((await executeEffect({ ledger: ledgerB, ...base, perform: target.perform, lookup: target.lookup })).status, 'in_progress');
  const recovered = await recoverInFlight(ledgerB);
  assert.equal(recovered.length, 1); assert.equal(recovered[0].state, 'unknown');
  assert.equal((await executeEffect({ ledger: ledgerB, ...base, perform: target.perform, lookup: target.lookup })).status, 'effect_unknown');
  assert.equal((await reconcileEffect({ ledger: ledgerB, key: recovered[0].key, lookup: target.lookup, minAgeMs: 0 })).status, 'confirmed');
  assert.equal(daftra.invoices.length, 1);
  await rm(d0, { recursive: true, force: true });
});

test('[file] two ledger instances (two processes) racing on the same directory still produce one effect', async () => {
  const d0 = await mkdtemp(join(tmpdir(), 'hq-eff-race-')); const dir = join(d0, 'effects');
  const daftra = mockDaftra(); const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: daftra.fetch });
  const ls = [createFileEffectLedger(dir), createFileEffectLedger(dir), createFileEffectLedger(dir)];
  await Promise.all(Array.from({ length: 15 }, (_, i) => executeEffect({ ledger: ls[i % 3], ...base, perform: target.perform, lookup: target.lookup })));
  assert.equal(daftra.invoices.length, 1);
  await writeFile(join(dir, 'garbage.json'), 'x'); assert.equal((await ls[0].list()).length, 1);
  await rm(d0, { recursive: true, force: true });
});

test('keys, ids and the reconcile grace period', async () => {
  const pd = payloadDigest({ b: 1, a: 2 });
  assert.equal(pd, payloadDigest({ a: 2, b: 1 }), 'digest is key-order independent');
  const k = effectKey({ agentId: 'mizan', taskId: 't', step: 's', payloadDigest: pd });
  assert.match(k, /^[0-9a-f]{64}$/); assert.equal(effectIdOf(k), 'eff_' + k.slice(0, 32));
  assert.notEqual(k, effectKey({ agentId: 'miyar', taskId: 't', step: 's', payloadDigest: pd }));
  assert.throws(() => effectKey({ agentId: 'a|b', taskId: 't', step: 's', payloadDigest: pd }));
  const ledger = createMemoryEffectLedger(); const clock = { t: 1_000_000 };
  const r = await executeEffect({ ledger, ...base, perform: async () => { throw new Error('boom'); }, now: () => clock.t });
  const miss = async () => ({ found: false, exhaustive: true });
  assert.equal((await reconcileEffect({ ledger, key: r.key, lookup: miss, now: () => clock.t })).status, 'unknown', 'default grace period (2 min) applies');
  const early = await reconcileEffect({ ledger, key: r.key, lookup: miss, minAgeMs: 60_000, now: () => clock.t });
  assert.equal(early.status, 'unknown');
  clock.t += 61_000;
  assert.equal((await reconcileEffect({ ledger, key: r.key, lookup: async () => ({ found: false }), minAgeMs: 60_000, now: () => clock.t })).status, 'unknown', 'a non-exhaustive miss never concludes not_found');
  assert.equal((await reconcileEffect({ ledger, key: r.key, lookup: async () => ({ found: false, undetermined: true, reason: 'x' }), minAgeMs: 60_000, now: () => clock.t })).status, 'undetermined');
  assert.equal((await reconcileEffect({ ledger, key: r.key, lookup: miss, minAgeMs: 60_000, now: () => clock.t })).status, 'not_found');
});

// ---- R4 H5: the reconciler never concludes not_found from a partial scan ----------------------------------------------------
test('H5: >150 newer documents since the send: the scan pages past them to the window start (found / exhaustive not_found)', async () => {
  const clock = { t: Date.UTC(2026, 10, 20, 9) };
  const d = mockDaftra({ now: () => clock.t });
  d.seed(40, { at: clock.t - 3 * 86400_000 });                                   // older than the window (3 days before)
  const ledger = createMemoryEffectLedger();
  const target = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch });
  d.mode = 'crash_after_send';
  const r1 = await executeEffect({ ledger, ...base, perform: target.perform, lookup: target.lookup, now: () => clock.t });
  assert.equal(r1.status, 'effect_unknown');
  clock.t += 3600_000; d.seed(180, { at: clock.t });                             // a busy tenant: 180 drafts created after ours
  let pages = 0; const counting = async (u, i) => { if ((i?.method ?? 'GET') === 'GET') pages++; return d.fetch(u, i); };
  const t2 = createDaftraDraftTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: counting });
  const R4_OLD_LIMIT = createTarget({ baseUrl: 'https://nepras.daftra.com', fetcher: d.fetch, maxPages: 3, listVerified: true });
  assert.equal((await R4_OLD_LIMIT.lookup(fingerprintOf(r1.effectId), { since: clock.t - 3600_000 })).undetermined, true, 'the R2 limit (3 x 50) is now undetermined, not not_found');
  const rec = await reconcileEffect({ ledger, key: r1.key, lookup: t2.lookup, now: () => clock.t });
  assert.equal(rec.status, 'confirmed', 'found on page 4'); assert.ok(pages >= 4);
  // the same tenant, a request that never arrived: every row since (send - margin) is scanned, then not_found
  d.mode = 'down';
  const r2 = await executeEffect({ ledger, ...base, step: 'other', perform: target.perform, lookup: target.lookup, now: () => clock.t });
  clock.t += 10 * 60_000; d.mode = 'ok'; d.seed(30, { at: clock.t });
  pages = 0;
  const miss = await t2.lookup(fingerprintOf(r2.effectId), { since: clock.t - 10 * 60_000 });
  assert.equal(miss.found, false); assert.equal(miss.exhaustive, true); assert.ok(miss.scanned > 200, 'scanned ' + miss.scanned); assert.ok(pages >= 5);
  assert.equal((await reconcileEffect({ ledger, key: r2.key, lookup: t2.lookup, now: () => clock.t })).status, 'not_found');
  assert.equal(d.invoices.length, 40 + 1 + 180 + 30);
});

test('H5: anything that prevents proving absence is `undetermined` (owner must decide), never not_found', async () => {
  const clock = { t: Date.UTC(2026, 10, 20, 9) };
  const fp = fingerprintOf('eff_' + 'a'.repeat(32));
  const listing = (rows, next = null) => async () => new Response(JSON.stringify({ data: rows.map((r) => ({ Invoice: r })), pagination: { next } }), { status: 200 });
  const at = (h) => daftraTime(clock.t + h * 3600_000);
  const cases = [
    ['no send time', createTarget({ baseUrl: 'https://x.daftra.com', fetcher: listing([]), listVerified: true }), undefined],
    ['notes missing from the list', createTarget({ baseUrl: 'https://x.daftra.com', fetcher: listing([{ id: 1, created: at(1) }]), listVerified: true }), clock.t],
    ['no creation time', createTarget({ baseUrl: 'https://x.daftra.com', fetcher: listing([{ id: 1, notes: '' }]), listVerified: true }), clock.t],
    ['not newest first', createTarget({ baseUrl: 'https://x.daftra.com', fetcher: listing([{ id: 1, notes: '', created: at(-1) }, { id: 2, notes: '', created: at(5) }]), listVerified: true }), clock.t],
    ['page cap before the window start', createTarget({ baseUrl: 'https://x.daftra.com', fetcher: listing([{ id: 1, notes: '', created: at(2) }], 'n'), maxPages: 4, listVerified: true }), clock.t],
    ['list endpoint not verified (default)', createTarget({ baseUrl: 'https://x.daftra.com', fetcher: listing([{ id: 1, notes: '', created: at(-48) }]) }), clock.t],
  ];
  for (const [name, target, since] of cases) {
    const r = await target.lookup(fp, { since });
    assert.equal(r.found, false, name); assert.equal(r.undetermined, true, name); assert.ok(!r.exhaustive, name);
    const body = await reconcileLookup({ tenantId: 'nebras', effectId: 'eff', lookup: target.lookup, since });
    assert.equal(body.undetermined, true, name); assert.equal(body.result, undefined, 'no reconcile body to submit: ' + name);
  }
  const ok = createTarget({ baseUrl: 'https://x.daftra.com', fetcher: listing([{ id: 2, notes: null, created: at(1) }, { id: 1, notes: '', created: at(-48) }]), listVerified: true });
  assert.deepEqual(await reconcileLookup({ tenantId: 'nebras', effectId: 'eff', lookup: ok.lookup, since: clock.t }), { tenant_id: 'nebras', effect_id: 'eff', result: 'not_found' });
});
// The control-plane-backed executor (executeEffectViaControlPlane) is covered by hq-cp-contract.test.mjs.
