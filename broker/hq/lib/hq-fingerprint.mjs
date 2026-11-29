// BASHT HQ — cross-task duplicate prevention for Daftra proposals (P2 item 6, engine side). INERT unless the HQ router is constructed.
//
// The broker already refuses an identical request (request hash), detects duplicates that are ALREADY in Daftra (remote scan in
// daftra-proposal.mjs) and serialises executions of one (tenant, task, type) (hq-execution.mjs). What it could not see: the SAME
// business operation proposed twice before either reaches Daftra — two tasks, two agents (mizan and main's legacy skill), or a task
// retried with a slightly different payload (other notes, other draft flag, another idempotency key).
//
// Contract (control plane P2 Track C, services/api/app/hq/business.py, HQ track 0005): the CONTROL PLANE computes the fingerprint
// from a BUSINESS DESCRIPTION the broker sends; the broker never sends a fingerprint. This module builds that description from the
// AUTHENTICATED proposal the broker itself built (never from model text):
//   kind invoice | estimate   { kind, counterparty: {id: "client:<id>" | "supplier:<id>"}, date, currency, total, lines: [{item_id |
//                               description, quantity, unit_price, discount}] }        (purchase invoices are kind invoice, supplier party)
//   kind payment              { kind, target: {id: "invoice:<id>" | "client:<id>"}, target_type, amount, date }
//   kind generic              { kind, payload: { type: "<proposal type>", ...business fields } } — expenses and party / catalog
//                               creates (the CP drops id / notes / *_id keys from generic payloads, so the payload uses plain names)
//   *_update                  no description (an update targets one record; the stale-edit check covers it)
// Where it is used (hq-broker-router.mjs / hq-execution.mjs):
//   propose time   POST /business/fingerprints/check (dry run) for attested AND legacy proposals: a live duplicate refuses the
//                  proposal early (DUPLICATE_BUSINESS_OPERATION) unless the request names an owner override (x-basht-hq-override);
//   execute time   attested + bound: the description rides on POST /effects/reserve (the CP refuses 409 duplicate_business_operation
//                  and consumes a matching single-use owner override in the same transaction); legacy (main's console approvals):
//                  POST /business/fingerprints/reserve before the send, /business/fingerprints/resolve after it.
export const DAFTRA_KIND = Object.freeze({ sales_invoice: 'invoice', estimate: 'estimate', purchase_invoice: 'invoice', invoice_payment: 'payment', client_payment: 'payment',
  expense: 'generic', client_create: 'generic', supplier_create: 'generic', product_create: 'generic', category_create: 'generic' });
export const actionClassOf = (type) => 'daftra.' + String(type).replace(/[^a-z0-9_]/g, '_');
const id = (v) => (v === undefined || v === null || v === '' ? undefined : String(v).trim());
const txt = (v) => (typeof v === 'string' && v.trim() ? v.trim() : undefined);
const dayOf = (date, createdAt) => txt(date) ?? String(createdAt ?? '').slice(0, 10);
const clean = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
const lines = (rows) => (Array.isArray(rows) ? rows : []).map((l) => clean({
  ...(id(l.product_id) ? { item_id: id(l.product_id) } : { description: txt(l.item ?? l.description) ?? '' }),
  quantity: l.quantity ?? 1, unit_price: l.unit_price ?? 0, discount: l.discount ?? 0,
}));

/** The control plane's business description of a proposal, or null when the type has none. `proposal` = the stored proposal. */
export function businessOf(proposal) {
  const { type } = proposal ?? {}; const body = proposal?.request?.body ?? {}; const at = proposal?.created_at;
  const total = proposal?.totals?.total;
  switch (type) {
    case 'sales_invoice': case 'estimate': {
      const inv = body.Invoice ?? {};
      return clean({ kind: DAFTRA_KIND[type], counterparty: { id: 'client:' + id(inv.client_id) }, date: dayOf(inv.date, at), currency: txt(inv.currency_code), total: total ?? '0', lines: lines(body.InvoiceItem) });
    }
    case 'purchase_invoice': {
      const po = body.PurchaseOrder ?? {};
      return clean({ kind: 'invoice', counterparty: { id: 'supplier:' + id(po.supplier_id) }, date: dayOf(po.date, at), currency: txt(po.currency_code), total: total ?? '0', lines: lines(body.PurchaseOrderItem) });
    }
    case 'invoice_payment': { const p = body.InvoicePayment ?? {}; return { kind: 'payment', target: { id: 'invoice:' + id(p.invoice_id) }, target_type: 'invoice', amount: p.amount, date: dayOf(p.date, at) }; }
    case 'client_payment': { const p = body.ClientPayment ?? {}; return { kind: 'payment', target: { id: 'client:' + id(p.client_id) }, target_type: 'client', amount: p.amount, date: dayOf(p.date, at) }; }
    case 'expense': {
      const e = body.Expense ?? {};
      return { kind: 'generic', payload: clean({ type, date: dayOf(e.date, at), amount: e.amount, category: id(e.expense_category_id), supplier: id(e.supplier_id), vendor: txt(e.vendor) }) };
    }
    case 'client_create': case 'supplier_create': {
      const c = body.Client ?? body.Supplier ?? {};
      return { kind: 'generic', payload: txt(c.email) ? { type, email: txt(c.email) } : clean({ type, business_name: txt(c.business_name), first_name: txt(c.first_name), last_name: txt(c.last_name), phone: txt(c.phone1) }) };
    }
    case 'product_create': {
      const p = body.Product ?? {};
      return { kind: 'generic', payload: txt(p.barcode) ? { type, barcode: txt(p.barcode) } : txt(p.product_code) ? { type, product_code: txt(p.product_code) } : { type, name: txt(p.name) ?? '' } };
    }
    case 'category_create': { const c = body.Category ?? {}; return { kind: 'generic', payload: { type, name: txt(c.name) ?? '', parent: id(c.parent_id) ?? '0' } }; }
    default: return null;
  }
}
