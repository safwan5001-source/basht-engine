// basht-hq — the ONE hidden-character definition (factored out of cp-tools.mjs unchanged so pure libraries such as evidence-gate.mjs can share it).
// Invisible, direction-forcing and control characters. ONE definition for text coming IN (knowledge, audit, task titles) and text going OUT
// (proposals, findings, reasons): every control character, U+2028/2029, and every Unicode Default_Ignorable_Code_Point or Cf (format)
// character EXCEPT ZWNJ / ZWJ (U+200C / U+200D: real Arabic / Persian typography). That covers zero-width and soft hyphen, LRM / RLM,
// U+061C, bidi overrides / embeddings / isolates, word joiner, BOM, tag characters, variation selectors, Hangul fillers, CGJ, ...
// ZWNJ / ZWJ stay in text, but the DLP skeleton (here) drops them, so they cannot hide protected data.
export const HIDDEN = new RegExp('[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F\\u007F-\\u009F\\u2028\\u2029]|(?![\\u200C\\u200D])[\\p{Default_Ignorable_Code_Point}\\p{Cf}]', 'gu');
export const HAS_HIDDEN = new RegExp(HIDDEN.source, 'u');
export const IGNORABLE = /[\p{Default_Ignorable_Code_Point}\p{Cf}]/gu;
/** What the DLP must also see: NFKC, then every ignorable / format character gone (ZWJ, ZWNJ, LRM, RLM, SHY, U+061C included). */
export const skeleton = (text) => String(text).normalize('NFKC').replace(IGNORABLE, '');
/** true when the text holds a hidden / direction-control / control character (ZWNJ / ZWJ excepted). Stateless (no g flag). */
export const hasHidden = (text) => HAS_HIDDEN.test(String(text));
