// hq__compute (lib/compute.mjs): exact decimal arithmetic on string numbers with BigInt scaled integers — no floating point, ever.
// The property-style tests compare 10,000 seeded random calls against an INDEPENDENT reference written here with BigInt rationals
// (numerator / denominator, gcd-reduced, rounded with a different formula and formatted by a different routine than the library's).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { compute, ComputeError, canonicalInput, parseDecimal, formatDecimal, OPS, MAX_VALUES, MAX_DECIMALS, MAX_INT_DIGITS, MAX_RAW_CHARS } from '../lib/compute.mjs';

const run = (args) => compute(args).result;
const show1 = (x) => { try { return String(JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? v + 'n' : v)) ?? x).slice(0, 80); } catch { return String(x); } };
const refuses = (args, code) => assert.throws(() => compute(args), (e) => e instanceof ComputeError && e.code === code, `${show1(args)} -> ${code}`);
const sha = (s) => createHash('sha256').update(s, 'utf8').digest('hex');

// ---- worked examples ---------------------------------------------------------------------------------------------------------------
test('the classic float traps are exact', () => {
  assert.equal(0.1 + 0.2 === 0.3, false, 'sanity: plain JS floats fail here');
  assert.equal(run({ op: 'sum', values: ['0.1', '0.2'] }), '0.3');
  assert.equal(run({ op: 'sum', values: Array(1000).fill('0.1') }), '100');
  assert.equal(run({ op: 'sum', values: ['0.1', '0.2'], dp: 2 }), '0.30');
  assert.equal(run({ op: 'sub', a: '0.3', b: '0.1' }), '0.2');
  assert.equal(run({ op: 'mul', a: '1.1', b: '1.1' }), '1.21');
  assert.equal(run({ op: 'round', value: '1.005', dp: 2 }), '1.01', 'Math.round(1.005*100)/100 is 1');
  assert.equal(run({ op: 'round', value: '2.675', dp: 2 }), '2.68');
  assert.equal(run({ op: 'pct', value: '1234.50', rate_pct: '15' }), '185.175');
  assert.equal(run({ op: 'pct', value: '1234.50', rate_pct: '15', dp: 2 }), '185.18');
});

test('an invoice-sized list: no 1,000 SAR slip (the R2 acceptance finding)', () => {
  const lines = ['12500.00', '8750.50', '3200.25', '41000.00', '980.75', '15999.99', '7250.10', '23000.00', '1500.40', '640.00'];
  assert.equal(run({ op: 'sum', values: lines }), '114821.99');
  assert.equal(run({ op: 'sum', values: lines, dp: 2 }), '114821.99');
  assert.equal(run({ op: 'avg', values: lines, dp: 2 }), '11482.20');
  assert.equal(run({ op: 'vat_inclusive', value: '114821.99', rate_pct: '15', dp: 2 }), '132045.29');
  assert.equal(run({ op: 'vat_exclusive', value: '132045.29', rate_pct: '15', dp: 2 }), '114821.99');
});

test('rounding is half-up on the magnitude (half away from zero)', () => {
  const r = (v, dp) => run({ op: 'round', value: v, dp });
  assert.equal(r('2.5', 0), '3'); assert.equal(r('-2.5', 0), '-3'); assert.equal(r('2.4999999999', 0), '2'); assert.equal(r('0.5', 0), '1'); assert.equal(r('-0.5', 0), '-1');
  assert.equal(r('2.345', 2), '2.35'); assert.equal(r('-2.345', 2), '-2.35'); assert.equal(r('0.005', 2), '0.01'); assert.equal(r('-0.004', 2), '0.00', 'no negative zero');
  assert.equal(r('1.5', 3), '1.500', 'padding to dp'); assert.equal(r('7', 2), '7.00'); assert.equal(r('123456789.987654321', 4), '123456789.9877');
  assert.equal(run({ op: 'div', a: '1', b: '8', dp: 2 }), '0.13'); assert.equal(run({ op: 'div', a: '-1', b: '8', dp: 2 }), '-0.13');
  assert.equal(run({ op: 'div', a: '1', b: '-8', dp: 2 }), '-0.13'); assert.equal(run({ op: 'div', a: '-1', b: '-8', dp: 2 }), '0.13');
  assert.equal(run({ op: 'div', a: '10', b: '3', dp: 2 }), '3.33'); assert.equal(run({ op: 'div', a: '2', b: '3', dp: 2 }), '0.67'); assert.equal(run({ op: 'div', a: '-2', b: '3', dp: 2 }), '-0.67');
  assert.equal(run({ op: 'div', a: '1', b: '3', dp: 20 }), '0.33333333333333333333');
});

test('negative numbers, zero, and mixed scales', () => {
  assert.equal(run({ op: 'sum', values: ['-1.5', '1.5'] }), '0', 'zero is "0", never "-0"');
  assert.equal(run({ op: 'sum', values: ['-1.5', '1.5'], dp: 2 }), '0.00');
  assert.equal(run({ op: 'sum', values: ['-0.1', '-0.2', '-0.3'] }), '-0.6');
  assert.equal(run({ op: 'sub', a: '1', b: '1.5' }), '-0.5'); assert.equal(run({ op: 'sub', a: '-1', b: '-1' }), '0');
  assert.equal(run({ op: 'mul', a: '-2.5', b: '4' }), '-10'); assert.equal(run({ op: 'mul', a: '-0', b: '5' }), '0'); assert.equal(run({ op: 'mul', a: '-1.5', b: '-1.5' }), '2.25');
  assert.equal(run({ op: 'min', values: ['1.10', '1.1', '-0.5', '3'] }), '-0.5'); assert.equal(run({ op: 'max', values: ['1.10', '1.1', '-0.5', '3'] }), '3');
  assert.equal(run({ op: 'max', values: ['-3', '-1.25', '-2'] }), '-1.25'); assert.equal(run({ op: 'min', values: ['7.50'] }), '7.5'); assert.equal(run({ op: 'max', values: ['7.50'], dp: 2 }), '7.50');
  assert.equal(run({ op: 'avg', values: ['1', '2'], dp: 1 }), '1.5'); assert.equal(run({ op: 'avg', values: ['-1', '-2'], dp: 0 }), '-2', '-1.5 rounds away from zero');
  assert.equal(run({ op: 'avg', values: ['10', '20', '25'], dp: 2 }), '18.33');
  assert.equal(run({ op: 'sum', values: ['007', '000.50'] }), '7.5', 'leading zeros are accepted and normalised');
  assert.equal(run({ op: 'sum', values: ['12345678901234567890123456789.12345678901234567890', '0.00000000000000000001'] }), '12345678901234567890123456789.12345678901234567891');
});

test('percentages, gross-up and VAT conversions', () => {
  assert.equal(run({ op: 'pct', value: '200', rate_pct: '-5' }), '-10'); assert.equal(run({ op: 'pct', value: '0', rate_pct: '15' }), '0');
  assert.equal(run({ op: 'gross_up', value: '100', rate_pct: '20', dp: 2 }), '125.00', 'net 100 with a 20 % deduction-on-gross = 125');
  assert.equal(run({ op: 'gross_up', value: '85', rate_pct: '15', dp: 2 }), '100.00'); assert.equal(run({ op: 'gross_up', value: '100', rate_pct: '0', dp: 2 }), '100.00');
  assert.equal(run({ op: 'vat_inclusive', value: '100', rate_pct: '15' }), '115'); assert.equal(run({ op: 'vat_inclusive', value: '99.99', rate_pct: '15', dp: 2 }), '114.99');
  assert.equal(run({ op: 'vat_exclusive', value: '115', rate_pct: '15', dp: 2 }), '100.00'); assert.equal(run({ op: 'vat_exclusive', value: '100', rate_pct: '15', dp: 2 }), '86.96');
  assert.equal(run({ op: 'vat_exclusive', value: '100', rate_pct: '0', dp: 2 }), '100.00'); assert.equal(run({ op: 'vat_inclusive', value: '-100', rate_pct: '15' }), '-115');
  assert.equal(run({ op: 'vat_inclusive', value: '100', rate_pct: '7.5' }), '107.5');
  refuses({ op: 'gross_up', value: '100', rate_pct: '100', dp: 2 }, 'RATE_OUT_OF_RANGE'); refuses({ op: 'gross_up', value: '100', rate_pct: '120', dp: 2 }, 'RATE_OUT_OF_RANGE');
  refuses({ op: 'gross_up', value: '100', rate_pct: '-1', dp: 2 }, 'RATE_OUT_OF_RANGE'); refuses({ op: 'vat_exclusive', value: '100', rate_pct: '-15', dp: 2 }, 'RATE_OUT_OF_RANGE');
  refuses({ op: 'vat_inclusive', value: '100', rate_pct: '-15' }, 'RATE_OUT_OF_RANGE');
});

test('division by zero is a structured error, never Infinity or NaN', () => {
  for (const b of ['0', '0.00', '-0', '0.000000000000']) refuses({ op: 'div', a: '1', b, dp: 2 }, 'DIVISION_BY_ZERO');
  refuses({ op: 'div', a: '0', b: '0', dp: 2 }, 'DIVISION_BY_ZERO');
  assert.equal(run({ op: 'div', a: '0', b: '5', dp: 2 }), '0.00');
});

// ---- validation: nothing but plain decimal strings gets in ------------------------------------------------------------------------
test('inputs: strings matching ^-?\\d+(\\.\\d+)?$ only; no exponent, NaN, Infinity, hex, spaces, separators, JSON numbers', () => {
  for (const bad of ['1e5', '1E5', '1e-5', '-1e3', 'NaN', 'nan', 'Infinity', '-Infinity', 'inf', '0x10', '0b1', ' 1', '1 ', '1 000', '1,000', '1,5', '+1', '.5', '5.', '-.5', '1.2.3', '--1', '1-', '', '-', '.', '١٢٣', '１２３', '1\n', '\t1', 'null', 'undefined', '1_000', '１.５']) refuses({ op: 'sum', values: [bad] }, 'BAD_NUMBER');
  for (const bad of [5, 1.5, NaN, Infinity, null, undefined, true, {}, [], ['1'], 10n, Symbol.iterator]) refuses({ op: 'sum', values: [bad] }, 'BAD_NUMBER');
  refuses({ op: 'sub', a: 1, b: '1' }, 'BAD_NUMBER'); refuses({ op: 'round', value: 1.5, dp: 0 }, 'BAD_NUMBER'); refuses({ op: 'pct', value: '1', rate_pct: 15 }, 'BAD_NUMBER');
});

test('limits: 20 decimals, 30 integer digits, 5000 values, dp 0..20 integer', () => {
  const dec = (n) => '0.' + '1'.repeat(n);
  assert.equal(run({ op: 'sum', values: [dec(MAX_DECIMALS)] }), dec(MAX_DECIMALS)); refuses({ op: 'sum', values: [dec(MAX_DECIMALS + 1)] }, 'BAD_NUMBER');
  const int = (n) => '9'.repeat(n);
  assert.equal(run({ op: 'sum', values: [int(MAX_INT_DIGITS)] }), int(MAX_INT_DIGITS)); refuses({ op: 'sum', values: [int(MAX_INT_DIGITS + 1)] }, 'BAD_NUMBER');
  assert.equal(run({ op: 'sum', values: ['0'.repeat(22) + '9'.repeat(MAX_INT_DIGITS)] }), '9'.repeat(MAX_INT_DIGITS), 'padding zeros fit while the whole string stays <= 52 characters');
  refuses({ op: 'sum', values: ['0'.repeat(23) + '9'.repeat(MAX_INT_DIGITS)] }, 'BAD_NUMBER');   // 53 characters
  refuses({ op: 'sum', values: ['0'.repeat(500) + '5'] }, 'BAD_NUMBER'); refuses({ op: 'sum', values: ['0'.repeat(1e6) + '1'] }, 'BAD_NUMBER'); refuses({ op: 'sum', values: ['-' + '0'.repeat(60)] }, 'BAD_NUMBER');
  assert.equal(MAX_RAW_CHARS, 52); assert.equal(('-' + '9'.repeat(MAX_INT_DIGITS) + '.' + '9'.repeat(MAX_DECIMALS)).length, MAX_RAW_CHARS, 'the longest honest number');
  const t0 = Date.now(); assert.throws(() => compute({ op: 'sum', values: Array(MAX_VALUES).fill('0'.repeat(200_000) + '1') }), (e) => e.code === 'BAD_NUMBER'); assert.ok(Date.now() - t0 < 500, 'rejected on length, before any regex or BigInt work');
  // sparse arrays / holes never reach the arithmetic
  refuses({ op: 'sum', values: new Array(3) }, 'BAD_NUMBER'); refuses({ op: 'sum', values: [, '1'] }, 'BAD_NUMBER');
  assert.equal(run({ op: 'sum', values: Array(MAX_VALUES).fill('1.5') }), '7500'); refuses({ op: 'sum', values: Array(MAX_VALUES + 1).fill('1') }, 'BAD_REQUEST');
  refuses({ op: 'sum', values: [] }, 'BAD_REQUEST'); refuses({ op: 'sum' }, 'BAD_REQUEST'); refuses({ op: 'sum', values: '1,2' }, 'BAD_REQUEST'); refuses({ op: 'sum', values: { length: 1, 0: '1' } }, 'BAD_REQUEST');
  assert.equal(run({ op: 'round', value: '1', dp: 20 }), '1.' + '0'.repeat(20));
  for (const dp of [-1, 21, 1.5, '2', null, NaN, Infinity, 2n]) refuses({ op: 'round', value: '1', dp }, 'BAD_DP');
  refuses({ op: 'sum', values: ['1'], dp: 21 }, 'BAD_DP');
  for (const op of ['avg', 'div', 'round', 'gross_up', 'vat_exclusive']) refuses(shapeFor(op), 'BAD_DP');
});
function shapeFor(op) {   // a valid call of `op` without dp
  return { avg: { op, values: ['1', '2'] }, div: { op, a: '1', b: '3' }, round: { op, value: '1.5' }, gross_up: { op, value: '10', rate_pct: '15' }, vat_exclusive: { op, value: '10', rate_pct: '15' } }[op];
}

test('the call shape is strict: unknown ops / fields, fields of another op, missing operands, non-objects', () => {
  for (const op of ['', 'SUM', 'Sum', 'add', 'eval', 'toString', '__proto__', 'constructor', 'hasOwnProperty', undefined, null, 5, ['sum']]) refuses({ op, values: ['1'] }, 'BAD_OP');
  refuses({ op: 'sum', values: ['1'], a: '2' }, 'BAD_REQUEST'); refuses({ op: 'sub', a: '1', b: '2', values: ['1'] }, 'BAD_REQUEST'); refuses({ op: 'round', value: '1', dp: 2, rate_pct: '5' }, 'BAD_REQUEST');
  refuses({ op: 'sum', values: ['1'], extra: 'x' }, 'BAD_REQUEST'); refuses({ op: 'sum', values: ['1'], __proto__x: 1 }, 'BAD_REQUEST'); refuses({ op: 'sub', a: '1' }, 'BAD_REQUEST'); refuses({ op: 'pct', value: '1' }, 'BAD_REQUEST');
  refuses({ op: 'sum', values: ['1'], tenant_id: 'alpha' }, 'BAD_REQUEST');   // host-injected ids are stripped by the TOOL, not here: the pure function is strict
  for (const bad of [null, undefined, 'sum', 5, [], [['sum']]]) refuses(bad, 'BAD_REQUEST');
  assert.deepEqual([...OPS].sort(), ['avg', 'div', 'gross_up', 'max', 'min', 'mul', 'pct', 'round', 'sub', 'sum', 'vat_exclusive', 'vat_inclusive']);
});

// ---- audit trail ----------------------------------------------------------------------------------------------------------------------
test('result shape and audit hashes can be recomputed from the recorded call', () => {
  const args = { op: 'sum', values: ['0.1', '0.2', '-0.05'], dp: 2 };
  const r = compute(args);
  assert.deepEqual(Object.keys(r).sort(), ['dp', 'input_sha256', 'inputs_count', 'op', 'result', 'result_sha256']);
  assert.equal(r.op, 'sum'); assert.equal(r.inputs_count, 3); assert.equal(r.result, '0.25'); assert.equal(r.dp, 2); assert.equal(typeof r.result, 'string');
  assert.equal(r.input_sha256, sha('{"dp":2,"op":"sum","values":["0.1","0.2","-0.05"]}'), 'sorted keys, the validated strings as given');
  assert.equal(r.result_sha256, sha('0.25')); assert.equal(r.input_sha256, sha(canonicalInput(args)));
  assert.equal(compute({ values: ['0.1', '0.2', '-0.05'], dp: 2, op: 'sum' }).input_sha256, r.input_sha256, 'key order does not matter');
  assert.notEqual(compute({ op: 'sum', values: ['0.1', '0.2', '-0.06'], dp: 2 }).input_sha256, r.input_sha256, 'one digit changes the hash');
  assert.notEqual(compute({ op: 'sum', values: ['0.1', '0.2', '-0.05'] }).input_sha256, r.input_sha256, 'dp is covered');
  assert.deepEqual(compute(args), compute(structuredClone(args)), 'deterministic');
  assert.equal(compute({ op: 'sum', values: ['5'] }).dp, 0); assert.equal(compute({ op: 'div', a: '1', b: '3', dp: 4 }).dp, 4); assert.equal(compute({ op: 'sum', values: ['1.50'] }).dp, 1);
  assert.equal(compute({ op: 'mul', a: '1', b: '1' }).inputs_count, 2); assert.equal(compute({ op: 'round', value: '1', dp: 0 }).inputs_count, 1);
});

test('the library never touches floating point, the clock or randomness (source scan)', () => {
  const src = readFileSync(fileURLToPath(new URL('../lib/compute.mjs', import.meta.url)), 'utf8').replace(/^\s*\/\/.*$/gm, '');
  for (const bad of [/parseFloat/, /parseInt/, /\bNumber\s*\(/, /toFixed/, /toPrecision/, /Math\.(round|floor|ceil|trunc|pow|random|abs)/, /Date\./, /\bfetch\b/, /node:(net|http|https|dns|child_process|fs)/, /process\./, /\+\s*['"]?\d+\.\d+/])
    assert.doesNotMatch(src, bad, String(bad));
  assert.equal(Object.hasOwn(compute({ op: 'sum', values: ['1'] }), 'then'), false);
});

test('parse / format helpers', () => {
  assert.deepEqual(parseDecimal('-12.340'), { n: -12340n, s: 3 }); assert.deepEqual(parseDecimal('0'), { n: 0n, s: 0 }); assert.deepEqual(parseDecimal('-0.0'), { n: 0n, s: 1 });
  assert.equal(formatDecimal({ n: -5n, s: 3 }), '-0.005'); assert.equal(formatDecimal({ n: 1200n, s: 2 }), '12'); assert.equal(formatDecimal({ n: 0n, s: 4 }), '0');
  assert.equal(formatDecimal({ n: 1999n, s: 3 }, 1), '2.0'); assert.equal(formatDecimal({ n: -1n, s: 3 }, 2), '0.00');
});

// ---- property-style tests ----------------------------------------------------------------------------------------------------------
// seeded PRNG (mulberry32): the suite is deterministic and a failure is reproducible
function rng(seed) { let a = seed >>> 0; return () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
const R = rng(20261202);
const ri = (lo, hi) => lo + Math.floor(R() * (hi - lo + 1));
function randNum({ maxInt = 12, maxDec = 8 } = {}) {
  const neg = R() < 0.4; const il = ri(1, maxInt); let ip = ''; for (let i = 0; i < il; i++) ip += String(ri(0, 9));
  if (R() < 0.3) ip = String(ri(0, 9));
  const dl = R() < 0.25 ? 0 : ri(1, maxDec); let fp = ''; for (let i = 0; i < dl; i++) fp += R() < 0.2 ? '0' : R() < 0.15 ? '5' : String(ri(0, 9));
  return (neg ? '-' : '') + ip + (dl ? '.' + fp : '');
}

// reference: BigInt RATIONALS (num/den), independent of the library's scaled-integer code, rounding formula and formatter
const gcd = (a, b) => { a = a < 0n ? -a : a; b = b < 0n ? -b : b; while (b) [a, b] = [b, a % b]; return a; };
const Q = (num, den = 1n) => { if (den < 0n) { num = -num; den = -den; } const g = gcd(num, den) || 1n; return { num: num / g, den: den / g }; };
const qAdd = (x, y) => Q(x.num * y.den + y.num * x.den, x.den * y.den);
const qSub = (x, y) => Q(x.num * y.den - y.num * x.den, x.den * y.den);
const qMul = (x, y) => Q(x.num * y.num, x.den * y.den);
const qDiv = (x, y) => Q(x.num * y.den, x.den * y.num);
const qCmp = (x, y) => { const d = x.num * y.den - y.num * x.den; return d < 0n ? -1 : d > 0n ? 1 : 0; };
function qOf(str) {
  const m = /^(-?)(\d+)(?:\.(\d+))?$/.exec(str); const frac = m[3] ?? ''; const n = BigInt(m[2] + frac);
  return Q(m[1] ? -n : n, 10n ** BigInt(frac.length));
}
// round to dp decimals, half away from zero: floor((2*|p|*10^dp + q) / (2*q)) on the magnitude
function qRound(x, dp) {
  const p = x.num < 0n ? -x.num : x.num; const scaled = (2n * p * 10n ** BigInt(dp) + x.den) / (2n * x.den);
  return x.num < 0n ? -scaled : scaled;                                                              // integer = value * 10^dp
}
function showFixed(intScaled, dp) {                                                                   // integer scaled by 10^dp -> "-12.30"
  const neg = intScaled < 0n; const mag = neg ? -intScaled : intScaled; const base = 10n ** BigInt(dp);
  const whole = (mag / base).toString(); const frac = (mag % base).toString().padStart(dp, '0');
  return (neg && mag !== 0n ? '-' : '') + whole + (dp ? '.' + frac : '');
}
function showExact(x) {                                                                               // shortest exact decimal of a finite-decimal rational
  for (let k = 0; k <= 200; k++) if ((x.num * 10n ** BigInt(k)) % x.den === 0n) return showFixed((x.num * 10n ** BigInt(k)) / x.den, k);
  throw new Error('not a finite decimal: ' + x.num + '/' + x.den);
}
const show = (x, dp) => (dp === undefined ? showExact(x) : showFixed(qRound(x, dp), dp));
const H = qOf('100');
function reference(c) {
  const dp = c.dp;
  switch (c.op) {
    case 'sum': return show(c.values.map(qOf).reduce(qAdd), dp);
    case 'avg': return show(qDiv(c.values.map(qOf).reduce(qAdd), Q(BigInt(c.values.length))), dp);
    case 'min': return show(c.values.map(qOf).reduce((m, x) => (qCmp(x, m) < 0 ? x : m)), dp);
    case 'max': return show(c.values.map(qOf).reduce((m, x) => (qCmp(x, m) > 0 ? x : m)), dp);
    case 'sub': return show(qSub(qOf(c.a), qOf(c.b)), dp);
    case 'mul': return show(qMul(qOf(c.a), qOf(c.b)), dp);
    case 'div': return show(qDiv(qOf(c.a), qOf(c.b)), dp);
    case 'round': return show(qOf(c.value), dp);
    case 'pct': return show(qDiv(qMul(qOf(c.value), qOf(c.rate_pct)), H), dp);
    case 'gross_up': return show(qDiv(qOf(c.value), qSub(Q(1n), qDiv(qOf(c.rate_pct), H))), dp);
    case 'vat_inclusive': return show(qMul(qOf(c.value), qAdd(Q(1n), qDiv(qOf(c.rate_pct), H))), dp);
    case 'vat_exclusive': return show(qDiv(qOf(c.value), qAdd(Q(1n), qDiv(qOf(c.rate_pct), H))), dp);
  }
}
function randCall() {
  const op = OPS[ri(0, OPS.length - 1)]; const needsDp = ['avg', 'div', 'round', 'gross_up', 'vat_exclusive'].includes(op);
  const c = { op }; if (needsDp || R() < 0.5) c.dp = R() < 0.1 ? ri(0, MAX_DECIMALS) : ri(0, 6);
  const rate = () => { const r = String(ri(0, 99)) + (R() < 0.5 ? '.' + String(ri(0, 99)).padStart(2, '0') : ''); return r; };
  if (['sum', 'avg', 'min', 'max'].includes(op)) c.values = Array.from({ length: R() < 0.05 ? ri(100, 400) : ri(1, 12) }, () => randNum());
  else if (['sub', 'mul', 'div'].includes(op)) { c.a = randNum(); c.b = randNum(); while (op === 'div' && qOf(c.b).num === 0n) c.b = randNum(); }
  else { c.value = randNum(); if (op !== 'round') c.rate_pct = op === 'pct' && R() < 0.3 ? '-' + rate() : rate(); }
  return c;
}

test('10,000 seeded random calls are identical to the independent BigInt-rational reference', () => {
  const seen = new Set();
  for (let i = 0; i < 10_000; i++) {
    const c = randCall(); seen.add(c.op);
    const got = compute(c); const want = reference(c);
    assert.equal(got.result, want, `#${i} ${JSON.stringify(c)}`);
    assert.equal(got.result_sha256, sha(want)); assert.doesNotThrow(() => parseDecimal(got.result), 'a result is always a valid input'); assert.match(got.result, /^-?\d+(\.\d+)?$/); assert.doesNotMatch(got.result, /^-0(\.0+)?$/, 'no negative zero');
    if (c.dp !== undefined) assert.equal(got.dp, c.dp);
  }
  assert.deepEqual([...seen].sort(), [...OPS].sort(), 'every op was exercised');
});

test('properties: order does not matter for sums, sub undoes sum, round is idempotent, VAT round trip, division bound', () => {
  for (let i = 0; i < 1500; i++) {
    const values = Array.from({ length: ri(2, 40) }, () => randNum({ maxDec: 6 }));
    const total = run({ op: 'sum', values });
    const shuffled = values.map((v) => [R(), v]).sort((a, b) => a[0] - b[0]).map((x) => x[1]);
    assert.equal(run({ op: 'sum', values: shuffled }), total, 'permutation invariant');
    assert.equal(run({ op: 'sum', values: [total, ...values.map((v) => run({ op: 'mul', a: v, b: '-1' }))] }), '0', 'sum - each value = 0');
    const [a, b] = [values[0], values[1]];
    assert.equal(run({ op: 'sub', a: run({ op: 'sum', values: [a, b] }), b }), run({ op: 'sum', values: [a] }), '(a + b) - b = a');
    assert.equal(run({ op: 'sum', values: [run({ op: 'sum', values: values.slice(0, 1) }), run({ op: 'sum', values: values.slice(1) })] }), total, 'associative');
    const dp = ri(0, 5); const once = run({ op: 'round', value: a, dp });
    assert.equal(run({ op: 'round', value: once, dp }), once, 'idempotent'); assert.equal(run({ op: 'round', value: a, dp: 12 }), run({ op: 'round', value: run({ op: 'round', value: a, dp: 12 }), dp: 12 }));
    const mn = run({ op: 'min', values }); const mx = run({ op: 'max', values });
    assert.equal(run({ op: 'sub', a: mx, b: mn }).startsWith('-'), false, 'max >= min');
    assert.ok(values.some((v) => run({ op: 'sum', values: [v] }) === mn) && values.some((v) => run({ op: 'sum', values: [v] }) === mx), 'min and max are members');
  }
  for (let i = 0; i < 1500; i++) {   // vat_exclusive(vat_inclusive(x)) == round(x) when the inclusive amount keeps enough decimals
    const x = randNum({ maxInt: 10, maxDec: 4 }); const rate = String(ri(0, 40));
    const inc = run({ op: 'vat_inclusive', value: x, rate_pct: rate });
    assert.equal(run({ op: 'vat_exclusive', value: inc, rate_pct: rate, dp: 4 }), run({ op: 'round', value: x, dp: 4 }), `x=${x} rate=${rate}`);
  }
  for (let i = 0; i < 1500; i++) {   // |a - round(a/b) * b| <= |b| * 0.5 * 10^-dp   (the quotient is the nearest at dp)
    const a = randNum({ maxInt: 8, maxDec: 4 }); let b = randNum({ maxInt: 5, maxDec: 3 }); if (qOf(b).num === 0n) b = '7';
    const dp = ri(0, 4); const q = run({ op: 'div', a, b, dp });
    const err = qSub(qOf(a), qMul(qOf(q), qOf(b))); const bound = qMul(Q(qOf(b).num < 0n ? -qOf(b).num : qOf(b).num, qOf(b).den), Q(1n, 2n * 10n ** BigInt(dp)));
    assert.ok(qCmp(Q(err.num < 0n ? -err.num : err.num, err.den), bound) <= 0, `a=${a} b=${b} dp=${dp} q=${q}`);
  }
});

test('every result fits the input limits (so it can be fed back), else RESULT_OUT_OF_RANGE', () => {
  const dec20 = '0.' + '1'.repeat(20);
  refuses({ op: 'mul', a: dec20, b: dec20 }, 'RESULT_OUT_OF_RANGE');                                   // 40 decimals without dp
  assert.equal(run({ op: 'mul', a: dec20, b: dec20, dp: 20 }), '0.01234567901234567901', 'dp makes it fit'); assert.equal(run({ op: 'mul', a: '1.5', b: '2' }), '3');
  refuses({ op: 'pct', value: dec20, rate_pct: dec20 }, 'RESULT_OUT_OF_RANGE'); refuses({ op: 'vat_inclusive', value: dec20, rate_pct: '15.5' }, 'RESULT_OUT_OF_RANGE');
  assert.equal(compute({ op: 'vat_inclusive', value: dec20, rate_pct: '15.5', dp: 20 }).dp, 20);
  const big = '9'.repeat(MAX_INT_DIGITS);
  refuses({ op: 'sum', values: Array(5000).fill(big) }, 'RESULT_OUT_OF_RANGE');                      // 34 integer digits
  refuses({ op: 'mul', a: big, b: big, dp: 2 }, 'RESULT_OUT_OF_RANGE'); refuses({ op: 'div', a: big, b: '0.00000000000000000001', dp: 20 }, 'RESULT_OUT_OF_RANGE');
  refuses({ op: 'sum', values: [big, '1'] }, 'RESULT_OUT_OF_RANGE'); assert.equal(run({ op: 'sub', a: big, b: '1' }), '9'.repeat(MAX_INT_DIGITS - 1) + '8', 'one below the limit still works');
});

test('large inputs stay fast (5,000 values x 20 decimals)', () => {
  const t0 = Date.now();
  const values = Array.from({ length: MAX_VALUES }, (_, i) => String(i * 7919) + '.' + String(i).padStart(20, '0').slice(-20));
  const r = compute({ op: 'sum', values, dp: 20 });
  assert.equal(r.inputs_count, MAX_VALUES); assert.match(r.result, /^\d+\.\d{20}$/);
  const big = '9'.repeat(MAX_INT_DIGITS) + '.' + '9'.repeat(MAX_DECIMALS);
  assert.equal(run({ op: 'div', a: big, b: '3', dp: 20 }).length > 40, true);
  assert.ok(Date.now() - t0 < 2000, 'bounded work');
});
