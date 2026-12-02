// BASHT HQ — at-most-once for the REAL Daftra proposal-execute path (R4 H4). INERT unless the HQ router is constructed
// (BROKER_HQ_ENABLED=1); the broker service calls guardExecution() around executeProposal() on the operator's approve.
//
// What it adds to the existing operator-console protocol (proposal claim + request-hash ledger + AMBIGUOUS/resolve):
//   1. Effect class = (tenant, task, action class). The action class is derived from the authenticated proposal TYPE
//      (`daftra.<type>`, i.e. from the broker route), never from model text. While another proposal of the same class is
//      SUBMITTING or AMBIGUOUS (sent, outcome not recorded / not known), a NEW execution is refused whatever its payload or step
//      (EFFECT_UNRESOLVED); the operator resolves the earlier one in the console first. This closes R4 P2 for every proposal,
//      including main's legacy ones (no task: the class is (tenant, -, type)).
//   2. Proposals created by an ATTESTED, session-bound agent carry an HMAC'd HQ context (agent, gateway, host session, bound
//      tenant/task) written by the broker at propose time. Their execution is recorded in the CONTROL-PLANE effects ledger by the
//      BROKER principal (R1.2 §7.5): reserve(action = class, payload_digest = request hash) -> in_flight (the send permission) ->
//      executeProposal -> confirm | fail (definite: Daftra refused, or the request provably never left) | unknown. The agent never
//      records an outcome; `unknown`/`failed` leave only through the owner's reconcile, `retry` only from not_found.
//   3. Kill switch / oversight holds are checked before the send (attested: live preflight; legacy: agent:main + tenant scope when
//      BROKER_HQ_LEGACY_HOLDS=enforce). Control-plane failure => the execution is refused (fail closed: writes need the owner's
//      TOTP approval anyway, so nothing silent is lost).
import { createHmac, timingSafeEqual } from 'node:crypto';
import { mkdirSync, lstatSync } from 'node:fs';
import { readFile, writeFile, rename } from 'node:fs/promises';
import { join } from 'node:path';
import { businessOf } from './hq-fingerprint.mjs';

const PROPOSAL_ID = /^prop_[0-9a-f]{16}$/;
const UNRESOLVED_STATUS = new Set(['SUBMITTING', 'AMBIGUOUS']);
export const actionClassOf = (type) => 'daftra.' + String(type).replace(/[^a-z0-9_]/g, '_');
export const EXECUTE_STEP = 'daftra.execute';

export class ExecutionRefused extends Error {
  constructor(status, code, message, extra = {}) { super(message); this.name = 'ExecutionRefused'; this.status = status; this.code = code; Object.assign(this, extra); }
}

/** HMAC'd HQ context of a proposal, on the broker volume (<stateDir>/hq/proposals/<id>.json). A missing file = a legacy proposal. */
export function createProposalContextStore({ dir, key }) {
  if (!dir || !key) return null;
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (lstatSync(dir).isSymbolicLink()) throw new Error('HQ proposal context directory is a symlink');
  const mac = (o) => createHmac('sha256', key).update('hq-proposal-context-v1\n' + JSON.stringify(o)).digest('hex');
  const file = (id) => { if (!PROPOSAL_ID.test(id)) throw new Error('bad proposal id'); return join(dir, id + '.json'); };
  async function write(id, ctx) {
    const body = { v: 1, proposal_id: id, ...ctx };
    const tmp = file(id) + '.tmp-' + process.pid;
    await writeFile(tmp, JSON.stringify({ ...body, mac: mac(body) }), { mode: 0o600, flag: 'w' });
    await rename(tmp, file(id));
  }
  return {
    write,
    async read(id) {
      let raw; try { raw = JSON.parse(await readFile(file(id), 'utf8')); } catch (e) { if (e.code === 'ENOENT') return null; throw Object.assign(new Error('HQ proposal context unreadable'), { code: 'HQ_CONTEXT_TAMPERED' }); }
      const { mac: m, ...body } = raw ?? {};
      const want = Buffer.from(mac(body)); const got = Buffer.from(String(m ?? ''));
      if (want.length !== got.length || !timingSafeEqual(want, got) || body.proposal_id !== id) throw Object.assign(new Error('HQ proposal context failed authentication'), { code: 'HQ_CONTEXT_TAMPERED' });
      return body;
    },
    async update(id, patch) { const cur = await this.read(id); if (!cur) return null; const { v, proposal_id, ...rest } = cur; await write(id, { ...rest, ...patch }); return { ...cur, ...patch }; },
  };
}

/**
 * createExecutionGuard({ cp, tenantId, contexts, preflight, legacyHolds, audit })
 * guard({ proposal, execute, siblings }) -> the executeProposal() result (plus result.hq_effect for CP-tracked ones)
 *   siblings(): [{ id, type, status }] of the other proposals of this broker (the service's index); `type: null` = unreadable
 *   (blocks every class while SUBMITTING / AMBIGUOUS: fail closed)
 * Throws ExecutionRefused before anything is sent.
 */
export function createExecutionGuard({ cp, tenantId, contexts, preflight, legacyHolds = 'enforce', fingerprints = 'enforce', audit = () => {}, leaseSeconds = 600 }) {
  const dupRefusal = (e, cls) => new ExecutionRefused(409, 'DUPLICATE_BUSINESS_OPERATION', 'BASHT HQ: the same business operation (' + cls + ', same counterparty, date and amounts) is already '
    + (e.extra?.blocking_state ?? 'registered') + ' in the control plane' + (e.extra?.blocking_task_id ? ' for task ' + e.extra.blocking_task_id : (e.extra?.blocking_source === 'legacy' ? ' (a BASHT console proposal)' : ''))
    + '. Nothing was sent. If it really is a separate document, the owner authorises exactly this request in the BASHT app (business fingerprint ' + (e.extra?.fingerprint ?? '?') + '), then approves again.', { blocking: e.extra?.blocking_fingerprint_id });
  const refuseCp = (e, what) => new ExecutionRefused(503, e?.code === 'CP_NOT_CONFIGURED' ? 'CP_NOT_CONFIGURED' : 'CP_UNAVAILABLE',
    'BASHT HQ: the control plane could not be reached (' + what + '): nothing was sent. Financial writes are refused while the control plane is unavailable (fail closed); retry later, or the owner may set BROKER_HQ_LEGACY_HOLDS=off for legacy proposals.');

  async function contextOf(proposal) {
    let ctx = null;
    try { ctx = contexts ? await contexts.read(proposal.id) : null; }
    catch (e) { throw new ExecutionRefused(409, e.code ?? 'HQ_CONTEXT_TAMPERED', 'BASHT HQ: the proposal\'s HQ context failed its integrity check: nothing was sent.'); }
    return ctx;
  }

  async function controls(ctx) {
    if (!ctx) {
      if (legacyHolds === 'off') return;
      let denial;
      try { denial = await preflight.legacyControls({ agentId: 'main', tenantId }); } catch (e) { throw refuseCp(e, 'kill switch / oversight hold check'); }
      if (denial) { audit(denial.code === 'OVERSIGHT_HOLD' ? 'hq_oversight_hold_block' : 'hq_kill_switch_block', { agent: 'main', path: 'execute', legacy: true, reasons: denial.reasons }); throw new ExecutionRefused(423, denial.code, 'BASHT HQ: ' + denial.reason + ' — nothing was sent. The owner lifts it in the app.'); }
      return;
    }
    let denial;
    try { denial = await preflight.live({ agentId: ctx.agent, sessionKey: ctx.agent === 'main' ? undefined : ctx.session, tenantId: ctx.tenant ?? tenantId, taskId: ctx.task ?? undefined }); }
    catch (e) { throw refuseCp(e, 'preflight'); }
    if (denial) { audit(denial.code === 'OVERSIGHT_HOLD' ? 'hq_oversight_hold_block' : 'hq_preflight_block', { agent: ctx.agent, path: 'execute', code: denial.code, reasons: denial.reasons }); throw new ExecutionRefused(423, denial.code, 'BASHT HQ: ' + denial.reason + ' — nothing was sent.'); }
  }

  async function guard({ proposal, execute, siblings = async () => [] }) {
    const ctx = await contextOf(proposal);
    const cls = actionClassOf(proposal.type);
    const taskOf = async (id) => { try { return (await contexts?.read(id))?.task ?? null; } catch { return 'unreadable'; } };
    // (1) class rule over the broker's own proposals: SUBMITTING / AMBIGUOUS of the same (tenant, task, type) blocks
    const mine = ctx?.task ?? null;
    // An unresolved sibling whose TYPE is unknown (its proposal file could not be read / authenticated: the service reports
    // `type: null`) may be of this very class, so it BLOCKS (fail closed) before the type comparison; the operator repairs or
    // resolves it first. Its task is unknowable too, so it blocks every task.
    for (const s of await siblings()) {
      if (s.id === proposal.id || !UNRESOLVED_STATUS.has(s.status)) continue;
      const unknownType = typeof s.type !== 'string' || s.type === '';
      if (!unknownType && s.type !== proposal.type) continue;
      const theirs = unknownType ? 'unreadable' : await taskOf(s.id);
      if (theirs === mine || theirs === 'unreadable') {
        audit('hq_effect_unresolved_block', { id: proposal.id, blocking: s.id, class: cls, legacy: !ctx, ...(unknownType ? { unreadable: true } : {}) });
        throw new ExecutionRefused(409, 'EFFECT_UNRESOLVED', unknownType
          ? `BASHT HQ: proposal ${s.id} is ${s.status === 'AMBIGUOUS' ? 'ambiguous' : 'still being sent'} and its file could not be read, so it may be of the same kind (${cls}); repair it or record its outcome (Resolve) before executing another one. Nothing was sent.`
          : `BASHT HQ: proposal ${s.id} of the same kind (${cls}) is ${s.status === 'AMBIGUOUS' ? 'ambiguous' : 'still being sent'}; record its outcome (Resolve) before executing another one. Nothing was sent.`, { blocking: s.id });
      }
    }
    // (3) kill switch / holds
    await controls(ctx);
    // P2 item 6: legacy proposals (main's console path, and attested main without a task) register the business operation in the
    // CP's tenant-wide fingerprint ledger before the send and record the outcome after it (business/fingerprints/reserve + resolve)
    const business = fingerprints === 'enforce' ? businessOf(proposal) : null;
    if (!ctx?.task) {
      if (!business || !cp || (!ctx && legacyHolds === 'off')) return execute();
      return legacyFingerprinted({ proposal, execute, business, cls, agent: ctx?.agent ?? 'main' });
    }
    // (2) control-plane effects ledger for session-bound agent proposals
    if (!cp) return execute();
    const agent = ctx.agent; const sk = agent === 'main' ? undefined : ctx.session;
    const ref = { session_key: sk, tenant_id: ctx.tenant ?? tenantId };
    let r;
    try { r = await cp.reserveEffect(agent, { ...ref, task_id: ctx.task, step: EXECUTE_STEP, action: cls, payload_digest: proposal.request_hash, lease_seconds: leaseSeconds, ...(business ? { business } : {}) }); }
    catch (e) {
      if (e?.status === 409 && e.code === 'duplicate_business_operation') { audit('hq_duplicate_business_operation', { id: proposal.id, agent, class: cls, path: 'execute', blocking_state: e.extra?.blocking_state ?? null }); throw dupRefusal(e, cls); }
      if (e?.status === 409 && e.code === 'effect_unresolved') throw new ExecutionRefused(409, 'EFFECT_UNRESOLVED', 'BASHT HQ: another effect of this task and kind is unresolved in the control plane; the owner must reconcile it first. Nothing was sent.', { blocking: e.extra?.blocking_effect_id });
      if (e?.status === 423) throw new ExecutionRefused(423, 'EFFECT_PAUSED', 'BASHT HQ: the control plane paused this effect (' + (e.reasons ?? []).join(', ') + '). Nothing was sent.');
      if (e?.status >= 400 && e?.status < 500) throw new ExecutionRefused(409, 'HQ_' + String(e.code ?? 'refused').toUpperCase(), 'BASHT HQ: the control plane refused the effect (' + (e.code ?? e.status) + '). Nothing was sent.');
      throw refuseCp(e, 'effect reservation');
    }
    let eff = r.effect;
    if (!r.execute) {
      if (eff.state === 'confirmed') throw new ExecutionRefused(409, 'ALREADY_EXECUTED', 'BASHT HQ: this exact effect is already confirmed (record ' + eff.effect_ref + '). Nothing was sent.');
      if (eff.state === 'pending' || eff.state === 'in_flight') throw new ExecutionRefused(409, 'EFFECT_IN_PROGRESS', 'BASHT HQ: this exact effect is already in progress. Nothing was sent.');
      if (eff.state !== 'not_found') throw new ExecutionRefused(409, 'REQUIRES_OWNER_RECONCILE', 'BASHT HQ: this effect is ' + eff.state + '; the owner must reconcile it in the app before any retry. Nothing was sent.', { effect_id: eff.effect_id });
      try { eff = (await cp.retryEffect(agent, { ...ref, effect_id: eff.effect_id })).effect; }
      catch (e) { if (e?.status >= 400 && e?.status < 500) throw new ExecutionRefused(409, 'REQUIRES_OWNER_RECONCILE', 'BASHT HQ: the retry was refused (' + (e.code ?? e.status) + '). Nothing was sent.'); throw refuseCp(e, 'retry'); }
    }
    await contexts.update(proposal.id, { effect_id: eff.effect_id }).catch(() => {});
    try { eff = await cp.markEffectInFlight(agent, { ...ref, effect_id: eff.effect_id }); }
    catch (e) {
      if (e?.status === 423) throw new ExecutionRefused(423, 'EFFECT_PAUSED', 'BASHT HQ: the control plane paused this effect (' + (e.reasons ?? []).join(', ') + '). Nothing was sent.');
      if (e?.status === 409) throw new ExecutionRefused(409, 'EFFECT_IN_PROGRESS', 'BASHT HQ: another caller holds the send permission for this effect. Nothing was sent.');
      throw refuseCp(e, 'send permission');
    }
    const record = async (kind, body) => {
      try { await (kind === 'confirm' ? cp.confirmEffect : kind === 'fail' ? cp.failEffect : cp.markEffectUnknown)(agent, { ...ref, effect_id: eff.effect_id, ...body }); return true; }
      catch (e) { audit('hq_effect_outcome_unrecorded', { id: proposal.id, effect: eff.effect_id, kind, code: e?.code ?? 'error' }); return false; }
    };
    let result;
    try { result = await execute(); }
    catch (e) {
      // executeProposal throws only BEFORE the request leaves (WriteRefused): a definite "never sent"
      if (e?.name === 'WriteRefused') { await record('fail', { error: ('not_sent:' + (e.code ?? 'refused')).slice(0, 200) }); throw e; }
      await record('unknown', { error: ('execute_error:' + (e?.code ?? e?.name ?? 'error')).slice(0, 200) });
      throw e;
    }
    let state;
    if (result?.ok === true && result.record_id) state = (await record('confirm', { effect_ref: String(result.record_id).slice(0, 200) })) ? 'confirmed' : 'unrecorded';
    else if (result?.status === 'rejected') state = (await record('fail', { error: 'daftra_rejected:' + (result.http_status ?? 'body') })) ? 'failed' : 'unrecorded';
    else state = (await record('unknown', { error: 'daftra_' + String(result?.status ?? 'unknown').slice(0, 40) })) ? 'unknown' : 'unrecorded';
    audit('hq_effect_recorded', { id: proposal.id, effect: eff.effect_id, state, class: cls, agent });
    return { ...result, hq_effect: { effect_id: eff.effect_id, state } };
  }

  async function legacyFingerprinted({ proposal, execute, business, cls, agent }) {
    const ref = { tenant_id: tenantId ?? undefined };
    let fp;
    try { fp = (await cp.businessReserve(agent, { ...ref, business, proposal_ref: proposal.id, action: cls, payload_digest: proposal.request_hash }))?.fingerprint; }
    catch (e) {
      if (e?.status === 409 && e.code === 'duplicate_business_operation') { audit('hq_duplicate_business_operation', { id: proposal.id, agent, class: cls, path: 'execute', legacy: true, blocking_state: e.extra?.blocking_state ?? null }); throw dupRefusal(e, cls); }
      if (e?.status >= 400 && e?.status < 500) throw new ExecutionRefused(409, 'HQ_' + String(e.code ?? 'refused').toUpperCase(), 'BASHT HQ: the control plane refused to register this operation (' + (e.code ?? e.status) + '). Nothing was sent.');
      throw refuseCp(e, 'duplicate check');
    }
    const fid = fp?.fingerprint_id;
    const resolve = async (outcome, effect_ref) => {
      if (!fid) return false;
      try { await cp.businessResolve(agent, { ...ref, fingerprint_id: fid, outcome, ...(effect_ref ? { effect_ref } : {}) }); return true; }
      catch (e) { audit('hq_fingerprint_outcome_unrecorded', { id: proposal.id, fingerprint: fid, outcome, code: e?.code ?? 'error' }); return false; }
    };
    let result;
    try { result = await execute(); }
    catch (e) { await resolve(e?.name === 'WriteRefused' ? 'failed' : 'unknown'); throw e; }
    if (result?.ok === true && result.record_id) await resolve('confirmed', String(result.record_id).slice(0, 200));
    else if (result?.status === 'rejected') await resolve('failed');
    else await resolve('unknown');
    audit('hq_fingerprint_recorded', { id: proposal.id, fingerprint: fid ?? null, class: cls, agent, legacy: true });
    return { ...result, hq_fingerprint: fid ?? null };
  }

  return { guard, contextOf, actionClassOf };
}
