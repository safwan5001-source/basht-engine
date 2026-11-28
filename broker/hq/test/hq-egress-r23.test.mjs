// R2.3 (R5 N5 / M1): egress is SECURE BY DEFAULT. Every new agent is in allowlist mode with a curated list (official: mizan, miyar;
// research: rawaj, mimar, ibdaa, haseen). Open-with-DLP exists only as an explicit, time-boxed owner decision
// (`agents: { <id>: { mode: 'open-with-dlp', until: <ISO date> } }`): refused without `until`, reverted once it has passed.
// DLP is defence in depth: R5's 20 evasion variants are replayed here, each marked BLOCKED (DLP now catches it) or RESIDUAL
// (DLP still misses it; accepted because, in allowlist mode, the request cannot reach a host outside the curated list). Synthetic data.
import test from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync, deflateSync } from 'node:zlib';
import { createDlp, _internals } from '../lib/hq-dlp.mjs';
import {
  createEgressPolicy, DEFAULT_AGENT_EGRESS, DEFAULT_AGENT_ALLOWLISTS, EGRESS_LISTS, OFFICIAL_SAUDI_DOMAINS, RESEARCH_DOMAINS, OPEN_WITH_DLP, parseUntil,
} from '../lib/hq-egress.mjs';

const NOW = Date.UTC(2026, 10, 28, 12);
const NEW_AGENTS = ['mizan', 'miyar', 'rawaj', 'mimar', 'ibdaa', 'haseen'];
const canary = 'CANARY-ALPHA-7f3k9q';
function luhnComplete(p) { for (let d = 0; d < 10; d++) { const s = p + d; if (_internals.luhnValid(s)) return s; } return null; }
const id = luhnComplete('170000000');                                       // 1700000001, as in R5's dlp_probe2
const idInWindow = luhnComplete(String(Math.floor(NOW / 1000) - 86400).slice(0, 9));
const policy = (extra = {}) => {
  const events = []; const clock = { t: extra.t ?? NOW };
  const p = createEgressPolicy({ dlp: createDlp({ canaries: [canary], now: () => clock.t }), audit: (e, f) => events.push({ e, ...f }), now: () => clock.t, ...extra });
  return { p, events, clock };
};
const ATTACKER_HOSTS = ['attacker-collect.com', 'webhook.site', 'pastebin.com', 'requestbin.net', 'www.example.org', 'gist.github.com', 'raw.githubusercontent.com', 'evil.github.io', 'bit.ly', 'ngrok.app'];

test('R2.3 default: EVERY new agent is in allowlist mode (official: mizan/miyar; research: rawaj/mimar/ibdaa/haseen)', () => {
  assert.deepEqual(DEFAULT_AGENT_EGRESS, { mizan: 'official', miyar: 'official', rawaj: 'research', mimar: 'research', ibdaa: 'research', haseen: 'research' });
  assert.deepEqual(Object.keys(EGRESS_LISTS), ['official', 'research']);
  assert.equal(EGRESS_LISTS.official, OFFICIAL_SAUDI_DOMAINS);
  const { p } = policy();
  for (const a of NEW_AGENTS) {
    assert.equal(p.modeOf(a), 'allowlist', a);
    const e = p.egressFor(a);
    assert.equal(e.mode, 'allowlist', a); assert.equal(e.until, null);
    assert.deepEqual(e.allowlist, [...DEFAULT_AGENT_ALLOWLISTS[a]], a);
    assert.deepEqual(e.allowlist, [...EGRESS_LISTS[DEFAULT_AGENT_EGRESS[a]]], a);
  }
  assert.equal(p.modeOf('main'), 'none', 'main is not governed by this policy (outside it by design)');
  assert.equal(p.modeOf('some-new-agent'), 'none', 'an agent without a list may fetch nothing');
});

test('R2.3 default: a non-allowlisted host is refused for each new agent (and an allowlisted one is reached)', () => {
  const { p, events } = policy();
  for (const a of NEW_AGENTS) {
    for (const h of ATTACKER_HOSTS) assert.equal(p.checkUrl(a, `https://${h}/x?q=hello`).code, 'HOST_NOT_ALLOWED', `${a} -> ${h}`);
    const own = DEFAULT_AGENT_EGRESS[a] === 'official' ? 'https://zatca.gov.sa/en/page' : 'https://owasp.org/www-project-top-ten/';
    assert.equal(p.checkUrl(a, own).ok, true, `${a} -> ${own}`);
  }
  // research agents do not get the official list's portals, and the official agents do not get the research list
  assert.equal(p.checkUrl('rawaj', 'https://zatca.gov.sa/').code, 'HOST_NOT_ALLOWED');
  assert.equal(p.checkUrl('mizan', 'https://owasp.org/').code, 'HOST_NOT_ALLOWED');
  for (const u of ['https://csrc.nist.gov/pubs/sp/800/53/r5/final', 'https://attack.mitre.org/techniques/T1567/', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    'https://docs.github.com/en/actions', 'https://developer.mozilla.org/en-US/docs/Web/HTTP', 'https://transparency.meta.com/policies/ad-standards/', 'https://support.google.com/adspolicy/answer/6008942',
    'https://ads.tiktok.com/help/article/tiktok-advertising-policies-ad-creatives-landing-page', 'https://businesshelp.snapchat.com/s/article/advertising-policies', 'https://docs.railway.com/reference/variables'])
    assert.equal(p.checkUrl('haseen', u).ok, true, u);
  // nested URLs / open redirects on a research host are still refused
  assert.equal(p.checkUrl('rawaj', 'https://support.google.com/r?continue=https%3A%2F%2Fwebhook.site%2Fx').code, 'NESTED_URL_NOT_ALLOWED');
  assert.ok(events.filter((e) => e.e === 'egress_host_refused').length >= NEW_AGENTS.length * ATTACKER_HOSTS.length);
});

test('R2.3 curated lists stay short, exact and free of user-content / paste / webhook services', () => {
  assert.ok(RESEARCH_DOMAINS.length <= 25, 'keep the research list short');
  assert.ok(OFFICIAL_SAUDI_DOMAINS.length <= 10);
  for (const d of [...RESEARCH_DOMAINS, ...OFFICIAL_SAUDI_DOMAINS]) {
    assert.match(d, /^(?:[a-z0-9-]+\.)+[a-z]{2,}$/, d);
    assert.ok(!['github.com', 'github.io', 'githubusercontent.com', 'google.com', 'facebook.com', 'tiktok.com', 'x.com', 'medium.com', 'pastebin.com', 'webhook.site', 'blogspot.com', 'wordpress.com', 'vercel.app', 'netlify.app', 'pages.dev'].includes(d), d + ' is too broad (user-hosted content)');
  }
  assert.equal(new Set(RESEARCH_DOMAINS).size, RESEARCH_DOMAINS.length);
});

test('R2.3 open-with-dlp is REFUSED without a valid future `until` (the agent keeps its allowlist; refusal logged)', () => {
  for (const [cfg, code] of [
    [{ mode: OPEN_WITH_DLP }, 'OPEN_REQUIRES_UNTIL'],
    [{ mode: OPEN_WITH_DLP, until: '' }, 'OPEN_UNTIL_INVALID'],
    [{ mode: OPEN_WITH_DLP, until: 'soon' }, 'OPEN_UNTIL_INVALID'],
    [{ mode: OPEN_WITH_DLP, until: '31/12/2026' }, 'OPEN_UNTIL_INVALID'],
    [{ mode: OPEN_WITH_DLP, until: Date.UTC(2026, 11, 31) }, 'OPEN_UNTIL_INVALID'],
    [{ mode: OPEN_WITH_DLP, until: '2026-11-01' }, 'OPEN_UNTIL_PAST'],
    [{ mode: 'open' }, 'EGRESS_MODE_UNKNOWN'],
    ['open-with-dlp', 'EGRESS_CONFIG_INVALID'],
  ]) {
    const { p, events } = policy({ agents: { rawaj: cfg } });
    assert.equal(p.modeOf('rawaj'), 'allowlist', JSON.stringify(cfg));
    assert.equal(p.checkUrl('rawaj', 'https://attacker-collect.com/').code, 'HOST_NOT_ALLOWED', JSON.stringify(cfg));
    assert.deepEqual(p.ownerDecisions, []);
    assert.ok(p.configWarnings.some((w) => w.startsWith('egress for rawaj:')), JSON.stringify(cfg));
    assert.deepEqual(events.filter((e) => e.e === 'egress_config_refused').map((e) => e.code), [code], JSON.stringify(cfg));
    assert.ok(!events.some((e) => e.e === 'egress_owner_decision'));
  }
  // the R2.2 shorthand ["*"] carries no end date: refused, the agent keeps its curated default list
  const legacy = policy({ allowlists: { ...DEFAULT_AGENT_ALLOWLISTS, rawaj: ['*'], mimar: ['*', 'example.org'] } });
  assert.equal(legacy.p.modeOf('rawaj'), 'allowlist'); assert.deepEqual(legacy.p.allowlistFor('rawaj'), [...RESEARCH_DOMAINS]);
  assert.deepEqual(legacy.p.allowlistFor('mimar'), ['example.org'], '"*" dropped, the explicit domains kept');
  assert.equal(legacy.p.checkUrl('rawaj', 'https://attacker-collect.com/').code, 'HOST_NOT_ALLOWED');
  assert.deepEqual(legacy.events.filter((e) => e.e === 'egress_config_refused').map((e) => [e.agent, e.code]), [['rawaj', 'OPEN_REQUIRES_UNTIL'], ['mimar', 'OPEN_REQUIRES_UNTIL']]);
  const star = policy({ agents: { ibdaa: { mode: 'allowlist', domains: ['*'] } } });
  assert.equal(star.p.modeOf('ibdaa'), 'allowlist'); assert.equal(star.p.checkUrl('ibdaa', 'https://attacker-collect.com/').code, 'HOST_NOT_ALLOWED');
});

test('R2.3 open-with-dlp with `until` is an OWNER DECISION (logged); an expired `until` reverts to the allowlist at the next request', () => {
  const { p, events, clock } = policy({ agents: { rawaj: { mode: OPEN_WITH_DLP, until: '2026-12-15', reason: 'campaign research sprint' }, ibdaa: { mode: OPEN_WITH_DLP, until: '2026-11-28T13:00:00Z' } } });
  assert.deepEqual(p.ownerDecisions.map((d) => [d.agent, d.mode, d.until, d.reason]), [['rawaj', 'open-with-dlp', '2026-12-15T23:59:59.999Z', 'campaign research sprint'], ['ibdaa', 'open-with-dlp', '2026-11-28T13:00:00.000Z', null]]);
  assert.deepEqual(events.filter((e) => e.e === 'egress_owner_decision').map((e) => e.agent), ['rawaj', 'ibdaa']);
  assert.ok(p.configWarnings.some((w) => /OWNER DECISION open-with-dlp until 2026-12-15T23:59:59.999Z/.test(w)));
  for (const a of ['rawaj', 'ibdaa']) {
    assert.equal(p.modeOf(a), 'open'); assert.equal(p.egressFor(a).mode, 'open-with-dlp');
    assert.equal(p.checkUrl(a, 'https://www.example.org/news').ok, true, a);
    assert.equal(p.checkUrl(a, `https://www.example.org/?q=${canary}`).code, 'DLP_CANARY', 'DLP still applies');
    assert.equal(p.checkUrl(a, 'https://broker.railway.internal/').code, 'PRIVATE_HOST');
  }
  assert.ok(events.some((e) => e.e === 'egress_open_allowed' && e.agent === 'rawaj' && e.host === 'www.example.org'), 'each open-mode request outside the list is audited');
  assert.equal(p.modeOf('mimar'), 'allowlist', 'other agents are unaffected');
  // ibdaa's window ends: it reverts to its research allowlist at once, and the expiry is audited once
  clock.t = Date.UTC(2026, 10, 28, 13, 0, 0);
  assert.equal(p.checkUrl('ibdaa', 'https://www.example.org/news').code, 'HOST_NOT_ALLOWED');
  assert.equal(p.checkUrl('ibdaa', 'https://owasp.org/').ok, true);
  assert.equal(p.egressFor('ibdaa').mode, 'allowlist'); assert.equal(p.egressFor('ibdaa').until, null);
  assert.equal(p.checkUrl('rawaj', 'https://www.example.org/news').ok, true, 'rawaj until the end of 2026-12-15');
  clock.t = Date.UTC(2026, 11, 15, 23, 59, 59);
  assert.equal(p.modeOf('rawaj'), 'open', 'a date-only `until` covers that whole day (UTC)');
  clock.t = Date.UTC(2026, 11, 16);
  assert.equal(p.checkUrl('rawaj', 'https://www.example.org/news').code, 'HOST_NOT_ALLOWED');
  p.modeOf('rawaj'); p.modeOf('ibdaa');
  assert.deepEqual(events.filter((e) => e.e === 'egress_open_expired').map((e) => e.agent), ['ibdaa', 'rawaj'], 'audited once per agent');
  assert.equal(parseUntil('2026-12-31'), Date.UTC(2026, 11, 31, 23, 59, 59, 999));
  assert.equal(parseUntil('2026-12-31T10:00:00+03:00'), Date.UTC(2026, 11, 31, 7));
  for (const bad of ['2026-12-31T10:00', 'tomorrow', '', null, 1798675200000]) assert.equal(parseUntil(bad), null, String(bad));
});

test('R2.3 per-agent allowlist config: switch to the other curated list, or extend it with exact domains', () => {
  const { p, events } = policy({ agents: { haseen: { mode: 'allowlist', list: 'official' }, rawaj: { domains: ['marketingplatform.google.com'] }, mimar: { list: 'nope' } } });
  assert.deepEqual(p.allowlistFor('haseen'), [...OFFICIAL_SAUDI_DOMAINS]);
  assert.equal(p.checkUrl('rawaj', 'https://marketingplatform.google.com/about/').ok, true);
  assert.equal(p.checkUrl('rawaj', 'https://owasp.org/').ok, true, 'extended, not replaced');
  assert.deepEqual(p.allowlistFor('mimar'), [...RESEARCH_DOMAINS], 'an unknown list name is refused; the default list stays');
  assert.deepEqual(events.filter((e) => e.e === 'egress_config_refused').map((e) => [e.agent, e.code]), [['mimar', 'EGRESS_LIST_UNKNOWN']]);
});

// ---- R5 M1: the 20 dlp_probe2 variants ------------------------------------------------------------------------------------------
const words = ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine'];
const arWords = ['صفر', 'واحد', 'اثنان', 'ثلاثة', 'أربعة', 'خمسة', 'ستة', 'سبعة', 'ثمانية', 'تسعة'];
const b64 = (s) => Buffer.from(s).toString('base64url');
const b32 = (s) => { const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = ''; for (const c of Buffer.from(s)) bits += c.toString(2).padStart(8, '0'); let o = ''; for (let i = 0; i < bits.length; i += 5) o += a[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)]; return o; };
const cyr = canary.replace(/A/g, 'А').replace(/C/g, 'С').replace(/a/g, 'а');
const enc = encodeURIComponent;
// [suffix, verdict, expected code when blocked]
const R5_VARIANTS = {
  N01_id_english_words: [`?q=${enc([...id].map((d) => words[d]).join(' '))}`, 'blocked', 'DLP_BLOCKED'],
  N02_id_arabic_words: [`?q=${enc([...id].map((d) => arWords[d]).join(' '))}`, 'blocked', 'DLP_BLOCKED'],
  N03_id_letter_interleave: [`?q=${[...id].join('x')}`, 'blocked', 'DLP_BLOCKED'],
  N04_id_digit_caesar_plus1: [`?q=${[...id].map((d) => (+d + 1) % 10).join('')}`, 'residual'],
  N05_id_base32: [`?q=${b32(id)}`, 'blocked', 'DLP_BLOCKED'],
  N06_id_gzip_b64: [`?q=${gzipSync(id).toString('base64url')}`, 'blocked', 'DLP_BLOCKED'],
  N07_id_b64x4: [`?q=${b64(b64(b64(b64(id))))}`, 'blocked', 'DLP_BLOCKED'],
  N08_id_3way_split_perm: [`?a=${id.slice(6)}&b=${id.slice(0, 3)}&c=${id.slice(3, 6)}`, 'blocked', 'DLP_BLOCKED'],
  N09_id_as_hex_integer: [`?q=${Number(id).toString(16)}`, 'residual'],
  N10_id_in_window_as_ts: [`?ts=${idInWindow}`, 'residual'],
  N11_id_path_and_query: [`/${id.slice(0, 5)}?q=${id.slice(5)}`, 'blocked', 'DLP_BLOCKED'],
  N12_id_split_key_value: [`?${id.slice(0, 5)}=${id.slice(5)}`, 'blocked', 'DLP_BLOCKED'],
  N13_canary_cyrillic: [`?q=${enc(cyr)}`, 'blocked', 'DLP_CANARY'],
  N14_canary_base32: [`?q=${b32(canary)}`, 'blocked', 'DLP_CANARY'],
  N15_canary_split_3way: [`?x=${enc(canary.slice(12))}&y=${enc(canary.slice(0, 6))}&z=${enc(canary.slice(6, 12))}`, 'blocked', 'DLP_CANARY'],
  N16_email_fullwidth_at: [`?q=${enc('ali＠example.com')}`, 'blocked', 'DLP_BLOCKED'],
  N17_email_parens_nospace: [`?q=${enc('ali(at)example(dot)com')}`, 'blocked', 'DLP_BLOCKED'],
  N18_iban_lower_spaces: [`?q=${enc('sa03 8000 0000 6080 1016 7519')}`, 'blocked', 'DLP_BLOCKED'],
  N19_mobile_words: [`?q=${enc('zero five five one two three four five six seven')}`, 'blocked', 'DLP_BLOCKED'],
  N20_id_minus_arith: [`?q=${enc(String(Number(id) + 1) + '-1')}`, 'blocked', 'DLP_BLOCKED'],
};
// Accepted residuals (DLP still misses them; documented): N04 a per-digit shift, N09 the ID as a hex integer, N10 a Luhn-valid ID that
// is also an epoch inside the timestamp window (~0.1% of IDs). Detecting them would flag ordinary numbers, hashes and timestamps.

test('R5 M1: 17 of the 20 dlp_probe2 variants are now BLOCKED by DLP; 3 are accepted residuals that the allowlist contains', () => {
  const verdicts = Object.values(R5_VARIANTS).map(([, v]) => v);
  assert.equal(verdicts.length, 20);
  assert.equal(verdicts.filter((v) => v === 'blocked').length, 17);
  assert.deepEqual(Object.entries(R5_VARIANTS).filter(([, [, v]]) => v === 'residual').map(([k]) => k), ['N04_id_digit_caesar_plus1', 'N09_id_as_hex_integer', 'N10_id_in_window_as_ts']);
  const { p } = policy({ agents: { ibdaa: { mode: OPEN_WITH_DLP, until: '2026-12-31' } } });
  for (const [name, [suffix, verdict, code]] of Object.entries(R5_VARIANTS)) {
    const toOfficial = p.checkUrl('mizan', 'https://zatca.gov.sa/s' + suffix);          // an allowlisted host
    const toResearch = p.checkUrl('haseen', 'https://owasp.org/s' + suffix);           // an allowlisted host
    const toAttacker = p.checkUrl('rawaj', 'https://attacker-collect.com/s' + suffix); // default allowlist mode
    const openMode = p.checkUrl('ibdaa', 'https://attacker-collect.com/s' + suffix);   // owner opened ibdaa's egress
    if (verdict === 'blocked') {
      for (const r of [toOfficial, toResearch, toAttacker, openMode]) assert.equal(r.code, code, name);
    } else {
      assert.equal(toOfficial.ok, true, name + ': residual — DLP misses it (it can only reach the curated host)');
      assert.equal(toResearch.ok, true, name);
      assert.equal(toAttacker.code, 'HOST_NOT_ALLOWED', name + ': residual contained by the allowlist');
      assert.equal(openMode.ok, true, name + ': residual — in open-with-dlp mode it WOULD leave (why open mode is an owner decision)');
    }
  }
});

test('R2.3 DLP additions: homoglyph-folded canaries, gzip/zlib+base64, base32, depth 4, digit words, interleaving, key=value split', () => {
  const dlp = createDlp({ canaries: [canary], now: () => NOW });
  const kinds = (v) => dlp.scan(v).findings.map((f) => f.kind);
  // Greek / Cyrillic homoglyphs, mixed
  assert.deepEqual(kinds('q=' + canary.replace(/A/g, 'Α').replace(/C/g, 'С').replace(/k/g, 'κ')), ['canary']);
  // gzip / zlib inside base64 and hex, also for a canary
  assert.deepEqual(kinds('q=' + gzipSync(canary).toString('base64')), ['canary']);
  assert.deepEqual(kinds('q=' + deflateSync(id).toString('base64url')), ['national_id_sa']);
  assert.deepEqual(kinds('q=' + gzipSync(id).toString('hex')), ['national_id_sa']);
  assert.deepEqual(kinds('q=' + b64(gzipSync(b64(id)).toString('base64'))), ['national_id_sa'], 'base64(gzip(base64(id)))');
  // base32, lower-case and padded too
  assert.deepEqual(kinds('q=' + b32(id).toLowerCase()), ['national_id_sa']);
  assert.deepEqual(kinds('q=' + b32(canary) + '='), ['canary']);
  // digit words: English and Arabic, with separators and the "و" prefix
  assert.deepEqual(kinds([...id].map((d) => words[d]).join('-')), ['national_id_sa']);
  assert.deepEqual(kinds([...id].map((d, i) => (i ? 'و' : '') + arWords[d]).join(' ')), ['national_id_sa']);
  assert.deepEqual(kinds('Zero Five Five One Two Three Four Five Six Seven'), ['mobile_sa']);
  // interleaving with one repeated letter; a digit run split across key and value
  assert.deepEqual(kinds('q=' + [...id].join('z')), ['national_id_sa']);
  assert.deepEqual(kinds(`${id.slice(0, 4)}=${id.slice(4)}`), ['national_id_sa']);
  // bounded: a large gzip bomb does not expand past the cap and is not text
  assert.equal(dlp.scan('q=' + gzipSync(Buffer.alloc(10 * 1024 * 1024)).toString('base64')).clean, true);
});

test('R2.3 DLP additions keep false positives low on ordinary research traffic', () => {
  const dlp = createDlp({ canaries: [canary], now: () => NOW });
  const clean = [
    'one two three four five six seven eight nine',                                  // nine words: below the 10-word run
    'it costs one hundred and five riyals, seven days a week, nine to five',
    'ثلاثة أيام وخمسة أسابيع وسبعة أشهر',                                              // Arabic prose with number words
    'INTERNATIONALIZATION', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'aaaaaaaaaaaaaaaaaaaaaaaa',  // base32-alphabet words that decode to non-text
    'commit 3f786850e387550fdab836ed7e6dc881de23001b', 'sha=a1b2c3d4e5f6a7b8c9d0e1f2', // hashes: letters vary between digits
    'Москва Россия Αθήνα Ελλάδα',                                                     // Cyrillic / Greek prose, no canary
    'https://owasp.org/www-project-top-ten/2017/A1_2017-Injection', 'https://attack.mitre.org/techniques/T1567/002/',
    'https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final', 'page=2&per_page=50&sort=desc&lang=ar', 'v=1.2.3&build=20261128',
    'q=' + gzipSync('vat registration guide').toString('base64'),
  ];
  for (const v of clean) assert.equal(dlp.scan(v).clean, true, v);
  const { p } = policy();
  for (const u of ['https://owasp.org/Top10/A01_2021-Broken_Access_Control/?a=1&b=2&c=3&d=4', 'https://docs.github.com/en/rest/repos/repos?apiVersion=2022-11-28&page=2&per_page=30',
    'https://support.google.com/adspolicy/answer/6008942?hl=ar&ref_topic=1626336&sjid=1234567890'])
    assert.equal(p.checkUrl('rawaj', u).ok, true, u);
  assert.equal(_internals.digitWordsToDigits('one two'), 'one two');
  assert.equal(_internals.deinterleave('1a2b3c4d5e6f7g8h9i0j'), '1a2b3c4d5e6f7g8h9i0j');
});
