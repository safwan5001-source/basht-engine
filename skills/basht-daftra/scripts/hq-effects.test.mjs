// BASHT HQ at-most-once external effects (review point 3): crash after send, duplicate retry, concurrent duplicates.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, readdir, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createMemoryEffectLedger, createFileEffectLedger, createControlPlaneEffectLedger, executeEffect, reconcileEffect, recoverInFlight, effectKey, payloadDigest, fingerprintOf, effectIdOf,
  EffectRejected, createDaftraDraftTarget } from './hq-effects.mjs';

// Mock Daftra: drafts carry `notes`; it can "crash after send" (record the draft, then fail to answer).
function mockDaftra() {
  const invoices = []; let mode = 'ok'; let nextId = 9000;
  const fetch = async (url, init = {}) => {
    const u = new URL(url);
    if (init.method === 'POST' && u.pathname === '/api2/invoices.json') {
      if (mode === 'reject') return new Response(JSON.stringify({ message: 'invalid client' }), { status: 422 });
      if (mode === 'down') throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } });
      const inv = JSON.parse(init.body).Invoice; const id = nextId++; invoices.push({ ...inv, id });
      if (mode === 'crash_after_send') throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } });   // created, but no answer
      if (mode === 'hang_after_send') return new Promise(() => {});
      if (mode === 'error500_after_send') return new Response('{}', { status: 500 });
      return new Response(JSON.stringify({ code: 202, result: 'successful', id }), { status: 202 });
    }
    if ((init.method ?? 'GET') === 'GET' && u.pathname === '/api2/invoices.json') {
      if (mode === 'lookup_down') return new Response('{}', { status: 503 });
      const limit = Number(u.searchParams.get('limit')); const page = Number(u.searchParams.get('page'));
      const rows = invoices.slice().reverse().slice((page - 1) * limit, page * limit);
      return new Response(JSON.stringify({ code: 200, data: rows.map((r) => ({ Invoice: r })), pagination: { next: page * limit < invoices.length ? 'n' : null } }), { status: 200 });
    }
    return new Response('{}', { status: 404 });
  };
  return { invoices, fetch, set mode(m) { mode = m; }, get mode() { return mode; } };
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
    const rec = await reconcileEffect({ ledger, key: r1.key, lookup: target.lookup });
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
    assert.equal((await reconcileEffect({ ledger, key: r1.key, lookup: target.lookup })).status, 'unknown');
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
    assert.equal((await reconcileEffect({ ledger, key: r1.key, lookup: target.lookup })).status, 'not_found');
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
    let lookups = 0; const lookup = async (fp) => { lookups++; return target.lookup(fp); };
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
  assert.equal((await reconcileEffect({ ledger: ledgerB, key: recovered[0].key, lookup: target.lookup })).status, 'confirmed');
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
  const early = await reconcileEffect({ ledger, key: r.key, lookup: async () => ({ found: false }), minAgeMs: 60_000, now: () => clock.t });
  assert.equal(early.status, 'unknown');
  clock.t += 61_000;
  assert.equal((await reconcileEffect({ ledger, key: r.key, lookup: async () => ({ found: false }), minAgeMs: 60_000, now: () => clock.t })).status, 'not_found');
});

test('control-plane effects adapter speaks the assumed endpoints and maps 409 to a conflict', async () => {
  const calls = [];
  const client = { async request(m, p, b) { calls.push([m, p]); if (p.endsWith('/transition')) throw Object.assign(new Error('state changed'), { status: 409, code: 'EFFECT_CONFLICT' }); if (m === 'GET' && p.startsWith('/v1/hq/effects/')) throw Object.assign(new Error('nf'), { status: 404 }); return { created: true, record: b.record }; } };
  const l = createControlPlaneEffectLedger({ client });
  assert.equal((await l.reserve({ key: 'k' })).created, true);
  assert.equal(await l.get('k'), null);
  await assert.rejects(l.transition('k', ['reserved'], { state: 'in_flight' }), (e) => e.code === 'EFFECT_CONFLICT');
  assert.deepEqual(calls.map((c) => c[0] + ' ' + c[1]), ['POST /v1/hq/effects/reserve', 'GET /v1/hq/effects/k', 'POST /v1/hq/effects/k/transition']);
});
