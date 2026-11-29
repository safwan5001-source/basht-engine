// BASHT HQ — cross-task duplicate prevention for Daftra proposals (P2 item 6, engine side). INERT unless the HQ router is constructed.
//
// The broker already refuses an identical request (request hash), detects duplicates that are ALREADY in Daftra (remote scan in
// daftra-proposal.mjs) and serialises executions of one (tenant, task, type) (hq-execution.mjs). What it could not see: the SAME
// business effect proposed twice before either reaches Daftra — two tasks, two agents (mizan and main), or a task retried with a
// slightly different payload (other notes, other draft flag, another idempotency key). A BUSINESS FINGERPRINT identifies the effect
// by what it means to the business (counterparty, document date, amounts, lines), not by its bytes, and the control plane keeps the
// one register across tasks and agents of a tenant.
//
// Spec `basht-bfp-v1` (computed here from the AUTHENTICATED proposal the broker built — never from model text):
//   fingerprint = sha256hex("basht-bfp-v1\n" + tenant_id + "\n" + action_class + "\n" + canonical(key))
//   action_class = "daftra." + proposal type (the same class as the effects ledger, hq-execution.mjs)
//   canonical(v) = JSON with sorted keys, no whitespace, strings NFKC + trimmed + inner whitespace collapsed + lower-cased,
//                  decimals as canonical decimal strings ("100.50" -> "100.5", "7.000" -> "7"), absent values as null
//   key by type (only the fields that make two documents "the same business event"; notes, draft/offline flags, unique_id,
//   transaction ids, treasury and payment-method labels are deliberately NOT part of it):
//     sales_invoice | estimate   { party:"client:<id>", date, currency, lines:[[item, product_id, qty, unit_price, discount]] sorted }
//     purchase_invoice           { party:"supplier:<id>", date, currency, lines:[...] sorted }
//     expense                    { date, amount, category, supplier, vendor }
//     invoice_payment            { invoice:<id>, date, amount }
//     client_payment             { party:"client:<id>", date, amount }
//     client_create | supplier_create   { email } if present, else { business_name, first_name, last_name, phone }
//     product_create             { barcode } if present, else { product_code } if present, else { name }
//     category_create            { name, parent }
//     *_update                   no fingerprint (an update targets one record; the stale-edit check covers it)
//   A document without a date uses "created:<UTC day of the proposal>" (Daftra would date it that day).
// Vectors are pinned in broker/hq/test/hq-p2-integration.test.mjs. If the control plane documents another canonicalisation, this file
// is the single place to change (the CP stores and compares the hex value only).
import { createHash } from 'node:crypto';

export const FINGERPRINT_SPEC = 'basht-bfp-v1';
const sha = (s) => createHash('sha256').update(s, 'utf8').digest('hex');

export const normText = (v) => (v === undefined || v === null || v === '' ? null : String(v).normalize('NFKC').trim().replace(/\s+/g, ' ').toLowerCase());
/** Canonical decimal string, or null. "100.50" -> "100.5"; "007" -> "7"; "-0.0" -> "0". Non-numeric text is kept as text. */
export function normDecimal(v) {
  if (v === undefined || v === null || v === '') return null;
  const s = String(v).trim();
  const m = /^([+-]?)(\d*)(?:\.(\d*))?$/.exec(s);
  if (!m || (m[2] === '' && (m[3] ?? '') === '')) return normText(s);
  const int = m[2].replace(/^0+(?=\d)/, '') || '0';
  const frac = (m[3] ?? '').replace(/0+$/, '');
  const out = frac ? `${int}.${frac}` : int;
  return out === '0' ? '0' : (m[1] === '-' ? '-' : '') + out;
}
const normId = (v) => (v === undefined || v === null || v === '' ? null : String(v).trim());

function canonical(v) {
  if (v === null || v === undefined) return 'null';
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  if (typeof v === 'number') { if (!Number.isSafeInteger(v)) throw new Error('fingerprint keys carry integers or decimal strings only'); return String(v); }
  return JSON.stringify(String(v));
}

const lines = (rows) => (Array.isArray(rows) ? rows : []).map((l) => [normText(l.item ?? l.description), normId(l.product_id), normDecimal(l.quantity), normDecimal(l.unit_price), normDecimal(l.discount)])
  .sort((a, b) => (canonical(a) < canonical(b) ? -1 : canonical(a) > canonical(b) ? 1 : 0));
const dayOf = (date, createdAt) => normText(date) ?? ('created:' + String(createdAt ?? '').slice(0, 10));

/** The business key of a proposal, or null when the type has no fingerprint. `proposal` = { type, request: { body }, created_at }. */
export function businessKey(proposal) {
  const { type } = proposal ?? {}; const body = proposal?.request?.body ?? {}; const at = proposal?.created_at;
  switch (type) {
    case 'sales_invoice': case 'estimate': {
      const inv = body.Invoice ?? {};
      return { party: 'client:' + normId(inv.client_id), date: dayOf(inv.date, at), currency: normText(inv.currency_code), lines: lines(body.InvoiceItem) };
    }
    case 'purchase_invoice': {
      const po = body.PurchaseOrder ?? {};
      return { party: 'supplier:' + normId(po.supplier_id), date: dayOf(po.date, at), currency: normText(po.currency_code), lines: lines(body.PurchaseOrderItem) };
    }
    case 'expense': {
      const e = body.Expense ?? {};
      return { date: dayOf(e.date, at), amount: normDecimal(e.amount), category: normId(e.expense_category_id), supplier: normId(e.supplier_id), vendor: normText(e.vendor) };
    }
    case 'invoice_payment': { const p = body.InvoicePayment ?? {}; return { invoice: normId(p.invoice_id), date: dayOf(p.date, at), amount: normDecimal(p.amount) }; }
    case 'client_payment': { const p = body.ClientPayment ?? {}; return { party: 'client:' + normId(p.client_id), date: dayOf(p.date, at), amount: normDecimal(p.amount) }; }
    case 'client_create': case 'supplier_create': {
      const c = body.Client ?? body.Supplier ?? {};
      return normText(c.email) ? { email: normText(c.email) } : { business_name: normText(c.business_name), first_name: normText(c.first_name), last_name: normText(c.last_name), phone: normText(c.phone1) };
    }
    case 'product_create': {
      const p = body.Product ?? {};
      if (normText(p.barcode)) return { barcode: normText(p.barcode) };
      if (normText(p.product_code)) return { product_code: normText(p.product_code) };
      return { name: normText(p.name) };
    }
    case 'category_create': { const c = body.Category ?? {}; return { name: normText(c.name), parent: normId(c.parent_id) ?? '0' }; }
    default: return null;
  }
}

export const actionClassOf = (type) => 'daftra.' + String(type).replace(/[^a-z0-9_]/g, '_');

/** { fingerprint, action, spec } or null (no fingerprint for this type). */
export function fingerprintOf(proposal, tenantId) {
  const key = businessKey(proposal);
  if (!key) return null;
  const action = actionClassOf(proposal.type);
  return { fingerprint: sha(FINGERPRINT_SPEC + '\n' + String(tenantId ?? '') + '\n' + action + '\n' + canonical(key)), action, spec: FINGERPRINT_SPEC };
}
export const _internals = { canonical, lines };
