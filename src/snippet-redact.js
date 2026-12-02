// BASHT B6: redaction of search snippets before they leave the engine. Pure string functions, no I/O, no logging.
// Used by POST /app/v1/threads/search (src/app-bridge-threads.js) AFTER the existing cleanSnippet (media lines, attachment markers,
// leading absolute paths); exported so the API side can apply the very same rules as its second line of defence.
//
//   absolute container paths   /data/…  /app/…  /tmp/…  (and the other usual roots)            -> "…"
//   secret-looking material    Bearer/Basic tokens, sk-/ghp_/github_pat_/xox*/AKIA/AIza/JWT keys,
//                              NAME=value where NAME contains KEY/TOKEN/SECRET/PASSWORD, "api_key": "…",
//                              URLs carrying user:pass@, 32+ character base64 / 24+ character hex runs           -> "•••"
// A snippet whose only content was redacted material has no letter or digit left: `hasContent()` is false and the caller drops it.

const PATH_MARK = "…";
const SECRET_MARK = "•••";
/** The longest text looked at (the gateway's snippet is a window anyway); redaction cost is bounded by this, and every pattern below
 * is linear or bounded in it (no nested unbounded quantifiers). */
export const MAX_REDACT_CHARS = 4096;
const PATH_ROOTS = "data|app|tmp|home|root|var|etc|opt|usr|mnt|srv|proc|run|workspace|openclaw";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// zero-width / bidi control characters that can hide a pattern (ZWNJ/ZWJ/LRM/RLM U+200C-U+200F stay: they occur in Arabic and Persian text)
const INVISIBLE_RE = /[­​⁠-⁤‪-‮⁦-⁩﻿]/g;

// scheme://user:pass@host -> scheme://•••@host (every repetition bounded)
const URL_CREDS_RE = /\b([a-z][a-z0-9+.-]{1,15}:\/\/)[^\s/@:"'<>]{1,128}:[^\s/@"'<>]{0,128}@/gi;
// well-known key shapes
const KEY_SHAPES = [
  /\bsk-[A-Za-z0-9_-]{8,}/g,                       // sk-…, sk-ant-…, sk-proj-…
  /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}/g, // Stripe
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,                 // GitHub tokens
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bglpat-[A-Za-z0-9_-]{16,}/g,
  /\bxox[abeoprs]-[A-Za-z0-9-]{8,}/g,              // Slack
  /\bnpm_[A-Za-z0-9]{30,}/g,
  /\bhf_[A-Za-z0-9]{30,}/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,                // AWS access key id
  /\bAIza[0-9A-Za-z_-]{30,}/g,                     // Google API key
  /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/g, // JWT
  /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]{0,30}PRIVATE KEY-----|$)/g,
];

// ---- NAME=value / NAME: value, found token by token (a global match over short word tokens is linear; no regex ever starts at every
// character of a long run) ----
const TOKEN_RE = /[\p{L}\p{N}_.-]{1,64}/gu;
const SEP_EQ_RE = /\s{0,8}=\s{0,8}/y;
const SEP_ANY_RE = /\s{0,8}[=:]\s{0,8}/y;
const VALUE_RE = /"[^"]{0,512}"|'[^']{0,512}'|[^\s,;&"'<>]{1,512}/y;
const DIGEST_VALUE_RE = /[^\r\n]{1,512}/y;
const SCHEME_RE = /(?:Token|Bearer|Basic|Digest|Negotiate|ApiKey)\s{1,8}(?=\S)/iy;
// "=": the name only has to CONTAIN one of these (OPENAI_API_KEY, db_password, clientSecret); ":" needs the sensitive word to END the name
const EQ_NAME_RE = /key|token|secret|passw(?:or)?d|pwd|credential|authorization|^auth$|[_.-]auth$|السر|المرور|مفتاح|المفتاح|رمز|الرمز|توكن/i;
const COLON_NAME_RE = /(?:^|[_.-])(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|authorization|auth|credentials?)$|^(?:السر|المرور|مفتاح|المفتاح|رمز|الرمز|توكن)$/i;
const AUTHORIZATION_RE = /^authorization$/i;
// two-word names: "api key: x", "private key = x"
const TWO_WORD_RE = /\b((?:api|private|secret|access)\s{1,3}key\s{0,3}[:=]\s{0,3})("[^"]{0,512}"|'[^']{0,512}'|[^\s,;&"'<>]{1,512})/gi;
// "name": "value" JSON pairs (bounded)
const JSON_PAIR_RE = /("([A-Za-z0-9_.-]{1,64})"\s{0,3}:\s{0,3})("[^"]{0,512}"|'[^']{0,512}')/g;

function redactAssignments(text) {
  let out = ""; let last = 0;
  for (const m of text.matchAll(TOKEN_RE)) {
    const name = m[0]; const end = m.index + name.length;
    if (m.index < last || (!EQ_NAME_RE.test(name) && !COLON_NAME_RE.test(name))) continue;
    SEP_ANY_RE.lastIndex = end;
    const sep = SEP_ANY_RE.exec(text);
    if (!sep) continue;
    const isColon = sep[0].includes(":");
    if (isColon ? !COLON_NAME_RE.test(name) : !EQ_NAME_RE.test(name)) continue;
    let at = end + sep[0].length;
    let scheme = "";
    if (AUTHORIZATION_RE.test(name)) { SCHEME_RE.lastIndex = at; const sm = SCHEME_RE.exec(text); if (sm) { scheme = sm[0]; at += scheme.length; } }
    const rest = /^digest/i.test(scheme) ? DIGEST_VALUE_RE : VALUE_RE; // Digest parameters run to the end of the line
    rest.lastIndex = at;
    const v = rest.exec(text);
    if (!v) continue;
    out += text.slice(last, at) + SECRET_MARK;
    last = at + v[0].length;
  }
  return out + text.slice(last);
}

// Authorization schemes with the credential in the same line, outside a NAME: ("Bearer abc…"); only something that LOOKS like a credential counts
const AUTH_RE = /\b(Bearer|Basic)(\s{1,8})([A-Za-z0-9._~+\/=-]{8,512})/gi;
// file:///data/x and absolute paths under the usual container roots after ANY character that is not a letter, digit, "/", "." or "-"
// (or the start): "path:/data/x", "a>/app/x", "x|/root/y", "،/data/x", a zero-width space before it
const FILE_URL_RE = /\bfile:\/\/\/[^\s"'<>)\]}]{0,512}/gi;
const PATH_RE = new RegExp(`(?<![\\p{L}\\p{N}/.\\-])\\/(?:${PATH_ROOTS})\\/[^\\s"'\`<>)\\]},;]{0,512}`, "giu");
const HOME_PATH_RE = /(?<![\p{L}\p{N}/.\-])~\/[^\s"'`<>)\]},;]{1,512}/gu;
// long runs: hex (24+, so a tail cut by the gateway's window is hidden too), or base64/base64url of 32+ with at least one digit and one letter
const LONG_RUN_RE = /[A-Za-z0-9+\/_-]{24,}={0,2}/g;
const HEX_RE = /^[0-9a-fA-F]+$/;

const looksLikeCredential = (t) => t.length >= 24 || /[0-9]/.test(t) || /[._~+\/=-]/.test(t) || (/[a-z]/.test(t) && /[A-Z]/.test(t));

/** Redacts container paths and secret-looking material from one text (at most MAX_REDACT_CHARS of it). Idempotent. Never throws. */
export function redactSnippet(input) {
  let t = String(input ?? "").slice(0, MAX_REDACT_CHARS);
  try {
    t = t.replace(INVISIBLE_RE, "").replace(/／/g, "/");
    t = t.replace(URL_CREDS_RE, `$1${SECRET_MARK}@`);
    for (const re of KEY_SHAPES) t = t.replace(re, SECRET_MARK);
    t = t.replace(JSON_PAIR_RE, (m, head, name, val) => (EQ_NAME_RE.test(name) ? `${head}"${SECRET_MARK}"` : m));
    t = redactAssignments(t);
    t = t.replace(TWO_WORD_RE, (_m, head) => `${head}${SECRET_MARK}`);
    t = t.replace(AUTH_RE, (m, scheme, ws, tok) => (looksLikeCredential(tok) ? `${scheme}${ws}${SECRET_MARK}` : m));
    t = t.replace(FILE_URL_RE, PATH_MARK);
    t = t.replace(PATH_RE, PATH_MARK);
    t = t.replace(HOME_PATH_RE, PATH_MARK);
    t = t.replace(LONG_RUN_RE, (run) => {
      if (UUID_RE.test(run)) return run;
      const core = run.replace(/=+$/, "");
      if (HEX_RE.test(core)) return SECRET_MARK; // 24+ hex characters
      return core.length >= 32 && /[0-9]/.test(core) && /[A-Za-z]/.test(core) ? SECRET_MARK : run;
    });
  } catch { return ""; } // a pattern that cannot run fails closed: nothing is shown
  return t;
}

/** Does the text still say something? (a snippet reduced to "…" / "•••" / punctuation is not worth a result). */
export const hasContent = (t) => /[\p{L}\p{N}]/u.test(String(t ?? "").replace(/[…•]/g, ""));

/**
 * The snippet this route may return: redact the raw text FIRST (a secret that cleanSnippet's 300-character cut would split could
 * otherwise survive as a short fragment), run the existing cleanSnippet, redact again (idempotent), and return "" when nothing
 * worth showing is left.
 */
export function safeSearchSnippet(raw, cleanSnippet) {
  const first = redactSnippet(raw);
  const cleaned = typeof cleanSnippet === "function" ? cleanSnippet(first) : first;
  const out = redactSnippet(cleaned).trim();
  return hasContent(out) ? out : "";
}
