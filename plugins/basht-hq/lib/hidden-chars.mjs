// basht-hq — hidden-character rule for PURE libraries (evidence-gate.mjs). Behaviour mirrors cp-tools.mjs (the rule the control plane also applies):
// every control character, U+2028/2029, every Default_Ignorable / Cf / unassigned (Cn) code point is hidden; ZWNJ / ZWJ are honest typography ONLY between two
// letters of a joining script. cp-tools.mjs keeps its own copy (it is the reviewed, production-bound file); the gate test asserts the two agree behaviourally.
export const HIDDEN = new RegExp('[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F\\u007F-\\u009F\\u2028\\u2029]|[\\p{Default_Ignorable_Code_Point}\\p{Cf}\\p{Cn}]', 'gu');
export const HAS_HIDDEN = new RegExp(HIDDEN.source, 'u');
export const IGNORABLE = /[\p{Default_Ignorable_Code_Point}\p{Cf}\p{Cn}]/gu;
const ZWNJ = String.fromCharCode(0x200C), ZWJ = String.fromCharCode(0x200D);
const JOINING_LETTER = new RegExp('^(?=\\p{L})[\\p{Script=Arabic}\\p{Script=Syriac}\\p{Script=Nko}\\p{Script=Mongolian}\\p{Script=Devanagari}\\p{Script=Bengali}\\p{Script=Gurmukhi}\\p{Script=Gujarati}\\p{Script=Oriya}\\p{Script=Tamil}\\p{Script=Telugu}\\p{Script=Kannada}\\p{Script=Malayalam}\\p{Script=Sinhala}]', 'u');
function joinerOk(t, i) {
  const p = [...t.slice(Math.max(0, i - 2), i)].pop(); const n = i + 1 < t.length ? String.fromCodePoint(t.codePointAt(i + 1)) : '';
  return Boolean(p && n && JOINING_LETTER.test(p) && JOINING_LETTER.test(n));
}
/** What the DLP must also see: NFKC, then every ignorable / format / unassigned character gone (ZWJ, ZWNJ, LRM, RLM, SHY, U+061C included). */
export const skeleton = (text) => String(text).normalize('NFKC').replace(IGNORABLE, '');
/** true when the text holds a hidden / direction-control / control / unassigned character (ZWNJ / ZWJ excepted between joining-script letters). */
export const hasHidden = (text) => { const t = String(text); for (const m of t.matchAll(HIDDEN)) { if ((m[0] === ZWNJ || m[0] === ZWJ) && joinerOk(t, m.index)) continue; return true; } return false; };
