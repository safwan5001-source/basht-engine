import { createHash } from 'node:crypto';
// basht-hq — hq__compute: PURE deterministic decimal arithmetic (no network, no clock, no randomness, NO FLOATING POINT).
//
// Why it exists: a model that adds money in its head makes errors (R2 acceptance tests: a hand-summed list was off by 1,000 SAR).
// Every number is a decimal STRING; it is parsed into a BigInt scaled integer (value = n / 10^s) and every operation is exact integer
// arithmetic. The only inexact step is an explicit rounding to `dp` decimal places, and it is always HALF-UP ON THE MAGNITUDE (half
// away from zero: 2.5 -> 3, -2.5 -> -3; the same as Python's Decimal ROUND_HALF_UP and the usual invoice rule).
//
// "No floating point" means: no number VALUE is ever a float. Scale / dp counters are small JS integers (Math.max, Number.isInteger), harmless.
//
// Inputs are validated before any arithmetic: strings only (a JSON number would already have been through a float), `^-?\d+(\.\d+)?$`
// (no exponent, NaN, Infinity, hex, spaces, thousands separators), at most 20 decimals and 30 integer digits per number AND at most 52
// characters in all (so padding zeros cannot make a number huge), at most 5000 values. A RESULT must fit the same limits (else
// RESULT_OUT_OF_RANGE: give dp, or split), so every result can be fed back into this tool. dp is an integer 0..20. Results are strings.
//
// Audit trail: the result carries input_sha256 = sha256 of canonicalInput(args) (sorted keys, the validated strings exactly as given)
// and result_sha256 = sha256 of the result string, so a recorded call can be re-run and compared. The hashes are UNKEYED consistency checks:
// they are not bound to an agent, task or time (the gateway's own audit export carries those).
//
//   op          fields                         result                                          dp
//   sum         values[1..5000]                sum                                             optional
//   avg         values[1..5000]                sum / count                                     REQUIRED
//   min / max   values[1..5000]                the smallest / largest                          optional
//   sub         a, b                           a - b                                           optional
//   mul         a, b                           a * b                                           optional
//   div         a, b                           a / b                                           REQUIRED (b = 0 -> DIVISION_BY_ZERO)
//   round       value                          value rounded half-up to dp                    REQUIRED
//   pct         value, rate_pct                value * rate_pct / 100                          optional
//   gross_up    value (= net), rate_pct        net / (1 - rate_pct/100)  (0 <= rate_pct < 100) REQUIRED
//   vat_inclusive  value (= VAT-exclusive), rate_pct   value * (1 + rate_pct/100)  (rate >= 0) optional
//   vat_exclusive  value (= VAT-inclusive), rate_pct   value / (1 + rate_pct/100)  (rate >= 0) REQUIRED
// With dp the result is shown with exactly dp decimals ("10.50"); without it, in its shortest exact form ("0.3", "-12", "0").

export const MAX_VALUES = 5000;
export const MAX_DECIMALS = 20;
export const MAX_INT_DIGITS = 30;
export const MAX_RAW_CHARS = MAX_INT_DIGITS + MAX_DECIMALS + 2;      // '-' + 30 digits + '.' + 20 decimals: also bounds leading zeros
export const OPS = Object.freeze(['sum', 'avg', 'min', 'max', 'sub', 'mul', 'div', 'round', 'pct', 'gross_up', 'vat_inclusive', 'vat_exclusive']);
export const NUMBER_PATTERN = '^-?\\d+(\\.\\d+)?$';

const NUM_RE = /^-?\d+(\.\d+)?$/;
// which fields an op takes (everything else is refused: a stray field is a sign the model misunderstood the call)
const SHAPE = {
  sum: { list: true, dp: 'optional' }, avg: { list: true, dp: 'required' }, min: { list: true, dp: 'optional' }, max: { list: true, dp: 'optional' },
  sub: { fields: ['a', 'b'], dp: 'optional' }, mul: { fields: ['a', 'b'], dp: 'optional' }, div: { fields: ['a', 'b'], dp: 'required' },
  round: { fields: ['value'], dp: 'required' }, pct: { fields: ['value', 'rate_pct'], dp: 'optional' },
  gross_up: { fields: ['value', 'rate_pct'], dp: 'required' }, vat_inclusive: { fields: ['value', 'rate_pct'], dp: 'optional' }, vat_exclusive: { fields: ['value', 'rate_pct'], dp: 'required' },
};
const ALL_FIELDS = new Set(['op', 'dp', 'values', 'a', 'b', 'value', 'rate_pct']);

export class ComputeError extends Error {
  constructor(code, message) { super(message); this.name = 'ComputeError'; this.code = code; }
}
const fail = (code, message) => { throw new ComputeError(code, message); };

const pow10 = (k) => 10n ** BigInt(k);
const abs = (x) => (x < 0n ? -x : x);

/** "-12.340" -> { n: -12340n, s: 3 }  (value = n / 10^s). Throws BAD_NUMBER. */
export function parseDecimal(raw, what = 'number') {
  if (typeof raw !== 'string') fail('BAD_NUMBER', `${what} must be a string such as "123.45" (never a JSON number)`);
  if (raw.length > MAX_RAW_CHARS) fail('BAD_NUMBER', `${what} is longer than ${MAX_RAW_CHARS} characters (at most ${MAX_INT_DIGITS} integer digits and ${MAX_DECIMALS} decimals, no padding zeros)`);   // before any regex / BigInt work
  if (!NUM_RE.test(raw)) fail('BAD_NUMBER', `${what} must match ${NUMBER_PATTERN}: digits only, optional leading minus, optional decimals (no exponent, spaces, commas or NaN)`);
  const neg = raw.startsWith('-'); const body = neg ? raw.slice(1) : raw;
  const dot = body.indexOf('.'); const ip = dot < 0 ? body : body.slice(0, dot); const fp = dot < 0 ? '' : body.slice(dot + 1);
  if (fp.length > MAX_DECIMALS) fail('BAD_NUMBER', `${what} has more than ${MAX_DECIMALS} decimals`);
  if (ip.replace(/^0+(?=\d)/, '').length > MAX_INT_DIGITS) fail('BAD_NUMBER', `${what} has more than ${MAX_INT_DIGITS} integer digits`);
  const n = BigInt(ip + fp); return { n: neg ? -n : n, s: fp.length };
}

/** Division of two integers rounded half away from zero (exact: remainder compared with the divisor). */
function divRound(num, den) {
  if (den === 0n) fail('DIVISION_BY_ZERO', 'division by zero');
  const neg = (num < 0n) !== (den < 0n); const N = abs(num); const D = abs(den);
  let q = N / D; const r = N % D;
  if (2n * r >= D) q += 1n;
  return neg ? -q : q;
}
/** Re-scale { n, s } to scale t (t >= s pads zeros, t < s rounds half-up on the magnitude). */
function rescale({ n, s }, t) { return t >= s ? { n: n * pow10(t - s), s: t } : { n: divRound(n, pow10(s - t)), s: t }; }
const align = (x, y) => { const s = Math.max(x.s, y.s); return [rescale(x, s).n, rescale(y, s).n, s]; };

/** Shows { n, s }: with dp exactly dp decimals (rounded half-up), without it the shortest exact form. Never "-0". */
export function formatDecimal(x, dp) {
  let { n, s } = x;
  if (dp !== undefined) ({ n, s } = rescale(x, dp));
  else while (s > 0 && n % 10n === 0n) { n /= 10n; s -= 1; }
  const neg = n < 0n; let digits = abs(n).toString();
  if (s > 0) { digits = digits.padStart(s + 1, '0'); digits = digits.slice(0, digits.length - s) + '.' + digits.slice(digits.length - s); }
  return (neg ? '-' : '') + digits;
}
const decimalsOf = (str) => { const i = str.indexOf('.'); return i < 0 ? 0 : str.length - i - 1; };

/** Validates the request shape and returns { op, dp, operands } where operands are the parsed numbers in canonical field order. */
function validate(args) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) fail('BAD_REQUEST', 'arguments must be an object');
  for (const k of Object.keys(args)) if (!ALL_FIELDS.has(k)) fail('BAD_REQUEST', `unknown field "${k}"`);
  const op = args.op;
  if (typeof op !== 'string' || !Object.hasOwn(SHAPE, op)) fail('BAD_OP', `op must be one of ${OPS.join(', ')}`);
  const shape = SHAPE[op];
  const allowed = new Set(['op', 'dp', ...(shape.list ? ['values'] : shape.fields)]);
  for (const k of Object.keys(args)) if (args[k] !== undefined && !allowed.has(k)) fail('BAD_REQUEST', `field "${k}" does not apply to ${op}`);
  let dp;
  if (args.dp !== undefined) {
    if (!Number.isInteger(args.dp) || args.dp < 0 || args.dp > MAX_DECIMALS) fail('BAD_DP', `dp must be an integer 0..${MAX_DECIMALS}`);
    dp = args.dp;
  } else if (shape.dp === 'required') fail('BAD_DP', `${op} needs dp (the number of decimal places of the result)`);
  let raw;
  if (shape.list) {
    if (!Array.isArray(args.values) || args.values.length < 1) fail('BAD_REQUEST', 'values must be a non-empty array of number strings');
    if (args.values.length > MAX_VALUES) fail('BAD_REQUEST', `at most ${MAX_VALUES} values`);
    raw = Array.from(args.values);                               // a sparse array becomes real holes -> BAD_NUMBER, never NaN arithmetic
  } else {
    raw = shape.fields.map((f) => { if (args[f] === undefined) fail('BAD_REQUEST', `${op} needs "${f}"`); return args[f]; });
  }
  const nums = raw.map((v, i) => parseDecimal(v, shape.list ? `values[${i}]` : shape.fields[i]));
  return { op, dp, nums };
}

/** The exact, order-stable text that input_sha256 covers: sorted keys, the validated strings as given. */
export function canonicalInput(args) {
  const o = {}; for (const k of Object.keys(args).sort()) if (args[k] !== undefined) o[k] = args[k];
  return JSON.stringify(o);
}
export const sha256 = (s) => createHash('sha256').update(s, 'utf8').digest('hex');

/** compute(args) -> { op, inputs_count, result, dp, input_sha256, result_sha256 }; throws ComputeError. */
export function compute(args) {
  const { op, dp, nums } = validate(args);
  const rate = () => { const r = nums[1]; if (r.n < 0n) fail('RATE_OUT_OF_RANGE', 'rate_pct must not be negative for this operation'); return r; };
  let x;                                                           // { n, s }: exact until formatted
  switch (op) {
    case 'sum': case 'avg': {
      const s = Math.max(...nums.map((v) => v.s)); let t = 0n;
      for (const v of nums) t += v.n * pow10(s - v.s);
      x = op === 'sum' ? { n: t, s } : { n: divRound(t * pow10(dp), BigInt(nums.length) * pow10(s)), s: dp };
      break;
    }
    case 'min': case 'max': {
      const s = Math.max(...nums.map((v) => v.s)); let best = null;
      for (const v of nums) { const n = v.n * pow10(s - v.s); if (best === null || (op === 'min' ? n < best : n > best)) best = n; }
      x = { n: best, s };
      break;
    }
    case 'sub': { const [a, b, s] = align(nums[0], nums[1]); x = { n: a - b, s }; break; }
    case 'mul': x = { n: nums[0].n * nums[1].n, s: nums[0].s + nums[1].s }; break;
    case 'div': {
      const [a, b] = nums;                                        // a.n/10^a.s / (b.n/10^b.s) at dp decimals
      if (b.n === 0n) fail('DIVISION_BY_ZERO', 'division by zero');
      x = { n: divRound(a.n * pow10(b.s + dp), b.n * pow10(a.s)), s: dp };
      break;
    }
    case 'round': x = nums[0]; break;
    case 'pct': x = { n: nums[0].n * nums[1].n, s: nums[0].s + nums[1].s + 2 }; break;
    case 'gross_up': {                                            // v * 100 / (100 - r)  with r = rn/10^rs
      const [v] = nums; const r = rate(); const den = 100n * pow10(r.s) - r.n;
      if (den <= 0n) fail('RATE_OUT_OF_RANGE', 'rate_pct must be below 100 for gross_up');
      x = { n: divRound(v.n * 100n * pow10(r.s + dp), den * pow10(v.s)), s: dp };
      break;
    }
    case 'vat_inclusive': { const [v] = nums; const r = rate(); x = { n: v.n * (100n * pow10(r.s) + r.n), s: v.s + r.s + 2 }; break; }
    case 'vat_exclusive': {                                       // v * 100 / (100 + r)
      const [v] = nums; const r = rate(); const den = 100n * pow10(r.s) + r.n;
      x = { n: divRound(v.n * 100n * pow10(r.s + dp), den * pow10(v.s)), s: dp };
      break;
    }
    default: fail('BAD_OP', 'unsupported op');
  }
  const result = formatDecimal(x, dp);
  // a result is only useful if it can be fed back into this tool: it must fit the INPUT limits (30 integer digits, 20 decimals)
  const [ip, fp = ''] = result.replace(/^-/, '').split('.');
  if (ip.length > MAX_INT_DIGITS) fail('RESULT_OUT_OF_RANGE', `the result has more than ${MAX_INT_DIGITS} integer digits: split the calculation`);
  if (fp.length > MAX_DECIMALS) fail('RESULT_OUT_OF_RANGE', `the result has more than ${MAX_DECIMALS} decimals: give dp (0..${MAX_DECIMALS}) to round it`);
  return { op, inputs_count: nums.length, result, dp: decimalsOf(result), input_sha256: sha256(canonicalInput(args)), result_sha256: sha256(result) };
}
