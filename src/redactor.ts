/**
 * Strictly O(N) fail-closed secret redactor, key masker, and ECMA-48 ANSI/control
 * scrubber for `@paymos/sequelize`.
 *
 * Security invariants:
 * - Strictly linear-time O(N) scanners with zero catastrophic regex backtracking.
 * - Monotonic `nextOscTerm` / `nextStTerm` watermarks guarantee O(N) performance on
 *   adversarial 7-bit and 8-bit C1 CSI, OSC, DCS/SOS/PM/APC, nF ESC, and 2-byte ESC floods.
 * - Four control-stripped views on every escape-decoded pass:
 *   1. ANSI-only stripped (preserving C0/newlines for control-bearing explicit secrets)
 *   2. Full control stripped (ANSI + C0/DEL/C1 + lone surrogates)
 *   3. Bare-control view (strips CSI/nF/2-byte ESC/control-string introducers & ST
 *      WITHOUT swallowing terminated OSC/DCS/SOS/PM/APC bodies)
 *   4. Single-char control view (strips only lone C0/DEL/C1 + surrogates, catching
 *      bare ESC spliced directly before ASCII letters such as `s\x1bk_test_*`)
 * - Stripped-span gap `origStarts[i] > origEnds[i - 1]` detects combined prefix-gluing
 *   + mid-token splices without false positives on `task_live_1`, `orders_live_1`,
 *   or `inv_orders_live_1`.
 * - Quote-parity tracking WITHOUT requiring an outer quote (catches both
 *   `log: a=\"Basic realm=\"ok\"` and `log: a=\\\"Basic realm=\\\"ok\\\"`), independent
 *   `openDquote` / `openSquote`, plural possessive (`users'`) exemption, odd/even
 *   backslash run depths (`\"` vs `\\\"` vs `\\\\\\\"`), raw-only newline reset, and
 *   `isRFC9110ChallengeParamAt` restricted strictly to `basic`/`bearer` (never `hmac`/`token`,
 *   strict RFC 9110 `tchar` validation for unquoted values).
 * - O(N) Aho-Corasick explicit secret matcher with `\r\n`/`\r` -> `\n`, `\n` -> `\r\n`,
 *   1-space/2-space, JSON-escaped, `\/`, percent-encoded, and control-scrubbed variants.
 * - Fails closed to `"[REDACTED]"` on deeply nested escape evasion (> 6 passes) or any
 *   residual sensitive span detected on post-check.
 */

export const REDACTED = "[REDACTED]" as const;
export const MIN_EXPLICIT_SECRET_LENGTH = 6;
export const MAX_DECODE_PASSES = 6;

export const CREDENTIAL_PREFIXES: readonly string[] = Object.freeze([
  "pk_live_",
  "pk_test_",
  "rk_live_",
  "rk_test_",
  "sk_live_",
  "sk_test_",
  "rs_live_",
  "rs_test_",
  "whsec_",
  "wgt_",
]);

const SHORT_ANCHORED_PREFIXES: readonly string[] = Object.freeze([
  "pk_",
  "rk_",
  "sk_",
  "rs_",
  "whsec_",
  "wgt_",
]);

export const CHALLENGE_PARAM_NAMES: ReadonlySet<string> = new Set([
  "realm",
  "charset",
  "error",
  "error_description",
  "error_uri",
  "scope",
]);

const MAX_CHALLENGE_PARAM_LEN = 17; // "error_description".length
const MAX_CHALLENGE_VALUE_LEN = 128;
const MAX_CONTROL_STRING_LEN = 4_096;
const MAX_ESC_NF_INTERMEDIATES = 16;
const REDACTED_UPPER = REDACTED.toUpperCase();

const CREDENTIAL_DELIMITERS = new Set([
  '"',
  "'",
  "`",
  "<",
  ">",
  ",",
  ";",
  "(",
  ")",
  "[",
  "]",
  "{",
  "}",
  "\\",
  "&",
]);

const AUTH_SEPARATORS = new Set([" ", "\t", "\n", "\r", "\x0b", "\x0c", "+"]);
const V1_WHITESPACE = new Set([" ", "\t", "\n", "\r", "\x0b", "\x0c"]);

const AUTH_PROSE_STOPWORDS = new Set([
  "authentication",
  "authorization",
  "basic",
  "bearer",
  "credentials",
  "credential",
  "token",
  "tokens",
  "header",
  "headers",
  "scheme",
  "signature",
  "signing",
  "secret",
  "verification",
  "digest",
  "validation",
  "setup",
  "mode",
  "access",
  "auth",
  "request",
  "payload",
  "mismatch",
  "missing",
  "invalid",
  "required",
  "failed",
  "error",
  "paymos",
  "expired",
  "revoked",
  "refreshed",
  "format",
  "type",
  "prefix",
  "length",
  "status",
]);

const CHALLENGE_VALUE_BAD_START = new Set([
  " ",
  "\t",
  "\n",
  "\r",
  ",",
  ";",
  ":",
  "}",
  "]",
  ")",
  '"',
  "'",
  "\\",
  "<",
  ">",
  "&",
]);

const CHALLENGE_AFTER_CLOSE_OK = new Set([
  " ",
  "\t",
  "\n",
  "\r",
  ",",
  ";",
  ")",
  "]",
  "}",
  '"',
  "'",
  "<",
]);

const AFTER_STRING_CLOSING_CHARS = new Set([
  " ",
  "\t",
  "\n",
  "\r",
  ",",
  ";",
  ":",
  ")",
  "]",
  "}",
  ">",
]);

const JSON_CONTROL_ESCAPES: Readonly<Record<string, string>> = Object.freeze({
  n: "\n",
  r: "\r",
  t: "\t",
  b: "\b",
  f: "\f",
});

interface MappedView {
  readonly text: string;
  readonly origStarts: readonly number[];
  readonly origEnds: readonly number[];
}

interface Span {
  readonly start: number;
  readonly end: number;
}

/**
 * Strictly O(N) monotonic watermark scanner for bounded OSC (BEL / 7-bit ST / C1 ST)
 * and DCS/SOS/PM/APC (7-bit ST / C1 ST) control strings.
 * Every input index is visited at most once even under repeated introducer floods.
 */
class MonotonicTermScanner {
  private readonly allowBel: boolean;
  private foundStart = -1;
  private foundEnd = -1;
  private abortAt = -1;
  private scannedUntil = 0;

  constructor(allowBel: boolean) {
    this.allowBel = allowBel;
  }

  findEnd(text: string, contentStart: number): number {
    const len = text.length;
    if (this.foundStart >= contentStart) {
      return this.foundStart - contentStart <= MAX_CONTROL_STRING_LEN ? this.foundEnd : -1;
    }
    if (contentStart < this.abortAt) {
      return -1;
    }

    const limit = Math.min(len, contentStart + MAX_CONTROL_STRING_LEN);
    let j = Math.max(contentStart, this.scannedUntil);
    while (j < limit) {
      const code = text.charCodeAt(j);
      if (code === 0x9c || (this.allowBel && code === 0x07)) {
        this.foundStart = j;
        this.foundEnd = j + 1;
        this.scannedUntil = this.foundEnd;
        return this.foundEnd;
      }
      if (code === 0x1b) {
        if (j + 1 < len && text.charCodeAt(j + 1) === 0x5c) {
          this.foundStart = j;
          this.foundEnd = j + 2;
          this.scannedUntil = this.foundEnd;
          return this.foundEnd;
        }
        this.abortAt = j;
        this.scannedUntil = j + 1;
        return -1;
      }
      if (
        code === 0x0a ||
        code === 0x0d ||
        code === 0x9b ||
        isC1ControlStringIntroducer(code)
      ) {
        this.abortAt = j;
        this.scannedUntil = j + 1;
        return -1;
      }
      j += 1;
    }

    if (j === len) {
      this.abortAt = len;
      this.scannedUntil = len;
    } else {
      this.scannedUntil = j;
    }
    return -1;
  }
}

function isHexCode(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

function hexValue(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  return -1;
}

function isAsciiUpper(code: number): boolean {
  return code >= 0x41 && code <= 0x5a;
}

function isAsciiLower(code: number): boolean {
  return code >= 0x61 && code <= 0x7a;
}

function isAsciiDigit(code: number): boolean {
  return code >= 0x30 && code <= 0x39;
}

function isAsciiAlpha(code: number): boolean {
  return isAsciiUpper(code) || isAsciiLower(code);
}

function isAsciiAlnum(code: number): boolean {
  return isAsciiAlpha(code) || isAsciiDigit(code);
}

function isAsciiSpace(code: number): boolean {
  return (
    code === 0x20 ||
    code === 0x09 ||
    code === 0x0a ||
    code === 0x0b ||
    code === 0x0c ||
    code === 0x0d
  );
}

/** Strict RFC 9110 §5.6.2 `tchar` check for unquoted token values. */
function isRfc9110Tchar(code: number): boolean {
  if (isAsciiAlnum(code)) return true;
  switch (code) {
    case 0x21: // !
    case 0x23: // #
    case 0x24: // $
    case 0x25: // %
    case 0x26: // &
    case 0x27: // '
    case 0x2a: // *
    case 0x2b: // +
    case 0x2d: // -
    case 0x2e: // .
    case 0x5e: // ^
    case 0x5f: // _
    case 0x60: // `
    case 0x7c: // |
    case 0x7e: // ~
      return true;
    default:
      return false;
  }
}

/** Locale-independent ASCII lowercasing. */
export function toAsciiLowerCase(input: string): string {
  if (typeof input !== "string" || input.length === 0) return "";
  let out = "";
  let last = 0;
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code >= 0x41 && code <= 0x5a) {
      if (i > last) out += input.slice(last, i);
      out += String.fromCharCode(code + 0x20);
      last = i + 1;
    }
  }
  if (last === 0) return input;
  if (last < input.length) out += input.slice(last);
  return out;
}

function startsWithAsciiCi(text: string, offset: number, targetLower: string): boolean {
  const tLen = targetLower.length;
  if (offset < 0 || offset + tLen > text.length) return false;
  for (let k = 0; k < tLen; k += 1) {
    let c = text.charCodeAt(offset + k);
    if (c >= 0x41 && c <= 0x5a) c += 0x20;
    if (c !== targetLower.charCodeAt(k)) return false;
  }
  return true;
}

function isDisallowedControlCode(code: number): boolean {
  return (
    code <= 0x1f ||
    (code >= 0x7f && code <= 0x9f) ||
    code === 0x2028 ||
    code === 0x2029
  );
}

function isLoneSurrogateAt(text: string, index: number): boolean {
  const code = text.charCodeAt(index);
  if (code >= 0xd800 && code <= 0xdbff) {
    if (index + 1 >= text.length) return true;
    const next = text.charCodeAt(index + 1);
    return next < 0xdc00 || next > 0xdfff;
  }
  if (code >= 0xdc00 && code <= 0xdfff) {
    if (index === 0) return true;
    const prev = text.charCodeAt(index - 1);
    return prev < 0xd800 || prev > 0xdbff;
  }
  return false;
}

/** Returns `true` if `value` contains any unpaired UTF-16 surrogate code unit. */
export function containsLoneSurrogate(value: unknown): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= value.length) return true;
      const next = value.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/** Returns `true` iff `value` is a string with no lone UTF-16 surrogates. */
export function isWellFormedUtf8String(value: unknown): value is string {
  return typeof value === "string" && !containsLoneSurrogate(value);
}

/** Returns `true` if `value` contains C0 controls, DEL, C1 controls, or U+2028/U+2029. */
export function containsControlChar(value: unknown): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  for (let i = 0; i < value.length; i += 1) {
    if (isDisallowedControlCode(value.charCodeAt(i))) return true;
  }
  return false;
}

/** Returns `true` if `value` contains whitespace or any disallowed control character. */
export function containsWhitespaceOrControl(value: unknown): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (isDisallowedControlCode(code) || code === 0x20 || /\s/.test(value[i]!)) {
      return true;
    }
  }
  return false;
}

/**
 * Returns `true` if `value` contains a separator-anchored Paymos credential prefix
 * (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`), while allowing benign identifiers
 * like `task_live_1`, `orders_live_1`, and `inv_orders_live_1`.
 */
export function containsAnchoredSecretPrefix(value: unknown): boolean {
  if (typeof value !== "string" || value.length < 4) return false;
  for (let i = 0; i < value.length; i += 1) {
    if (i > 0 && isAsciiAlnum(value.charCodeAt(i - 1))) continue;
    const c0 = value[i]!;
    if (
      c0 !== "p" &&
      c0 !== "P" &&
      c0 !== "r" &&
      c0 !== "R" &&
      c0 !== "s" &&
      c0 !== "S" &&
      c0 !== "w" &&
      c0 !== "W"
    ) {
      continue;
    }
    for (const pref of SHORT_ANCHORED_PREFIXES) {
      if (startsWithAsciiCi(value, i, pref)) return true;
    }
  }
  return false;
}

/** Returns a log-safe masked representation of a Paymos key (e.g. `pk_test_****`). */
export function maskKey(key: string | null | undefined): string {
  if (typeof key !== "string" || key.trim() === "") return "(not configured)";
  if (containsControlChar(key) || containsLoneSurrogate(key)) return "(invalid)";
  const scrubbed = scrubControlChars(key).trim();
  if (scrubbed === "") return "(not configured)";
  for (const prefix of CREDENTIAL_PREFIXES) {
    if (startsWithAsciiCi(scrubbed, 0, prefix)) {
      return `${scrubbed.slice(0, prefix.length)}****`;
    }
  }
  if (scrubbed.length <= 4) return "****";
  let cut = 4;
  const code = scrubbed.charCodeAt(cut - 1);
  if (code >= 0xd800 && code <= 0xdbff) cut -= 1;
  return cut === 0 ? "****" : `${scrubbed.slice(0, cut)}****`;
}

function needsControlScrub(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (isDisallowedControlCode(code)) return true;
    if (code >= 0xd800 && code <= 0xdfff && isLoneSurrogateAt(text, i)) return true;
  }
  return false;
}

function isC1ControlStringIntroducer(code: number): boolean {
  return (
    code === 0x90 || // DCS
    code === 0x98 || // SOS
    code === 0x9d || // OSC
    code === 0x9e || // PM
    code === 0x9f // APC
  );
}

function isAnsiIntroducerCode(code: number): boolean {
  return code === 0x1b || code === 0x9b || isC1ControlStringIntroducer(code);
}

function hasAnsiIntroducer(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    if (isAnsiIntroducerCode(text.charCodeAt(i))) return true;
  }
  return false;
}

function is7BitStControlStringChar(ch: string): boolean {
  return ch === "P" || ch === "X" || ch === "^" || ch === "_";
}

function matchCsiTailEnd(text: string, start: number): number | null {
  const len = text.length;
  let j = start;
  while (j < len) {
    const c = text.charCodeAt(j);
    if (c >= 0x30 && c <= 0x3f) j += 1;
    else break;
  }
  while (j < len) {
    const c = text.charCodeAt(j);
    if (c >= 0x20 && c <= 0x2f) j += 1;
    else break;
  }
  if (j < len) {
    const c = text.charCodeAt(j);
    if (c >= 0x40 && c <= 0x7e) return j + 1;
  }
  return null;
}

function matchEscOrC1SequenceEnd(
  text: string,
  i: number,
  oscScanner: MonotonicTermScanner,
  stScanner: MonotonicTermScanner,
  allowTwoByteEsc = true,
): number | null {
  const len = text.length;
  const code = text.charCodeAt(i);

  if (code === 0x9b) return matchCsiTailEnd(text, i + 1);
  if (code === 0x9d) {
    const end = oscScanner.findEnd(text, i + 1);
    return end >= 0 ? end : null;
  }
  if (isC1ControlStringIntroducer(code)) {
    const end = stScanner.findEnd(text, i + 1);
    return end >= 0 ? end : null;
  }
  if (code !== 0x1b || i + 1 >= len) return null;

  const next = text[i + 1]!;
  const nextCode = text.charCodeAt(i + 1);

  if (next === "[") {
    if (text.startsWith(REDACTED, i + 1)) return null;
    return matchCsiTailEnd(text, i + 2);
  }
  if (next === "]") {
    const end = oscScanner.findEnd(text, i + 2);
    return end >= 0 ? end : null;
  }
  if (is7BitStControlStringChar(next)) {
    const end = stScanner.findEnd(text, i + 2);
    return end >= 0 ? end : null;
  }
  if (next === "\\") {
    return i + 2;
  }
  if (nextCode >= 0x20 && nextCode <= 0x2f) {
    let j = i + 1;
    const limit = Math.min(len, i + 1 + MAX_ESC_NF_INTERMEDIATES);
    while (j < limit) {
      const c = text.charCodeAt(j);
      if (c >= 0x20 && c <= 0x2f) j += 1;
      else break;
    }
    if (j > i + 1 && j < len) {
      const finalCode = text.charCodeAt(j);
      if (finalCode >= 0x30 && finalCode <= 0x7e) return j + 1;
    }
    return null;
  }
  if (allowTwoByteEsc && nextCode >= 0x30 && nextCode <= 0x7e) {
    return i + 2;
  }
  return null;
}

/**
 * Strips 7-bit and 8-bit C1 ANSI CSI, OSC, DCS/SOS/PM/APC, nF ESC, 2-byte ESC,
 * lone UTF-16 surrogates, and C0/DEL/C1 controls in strict O(N) time.
 * Unterminated sequences strip only the introducer so trailing text is never swallowed.
 */
export function scrubControlChars(text: string | null | undefined): string {
  if (typeof text !== "string" || text.length === 0) return "";
  const len = text.length;
  const out: string[] = [];
  const oscScanner = new MonotonicTermScanner(true);
  const stScanner = new MonotonicTermScanner(false);

  let i = 0;
  while (i < len) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdfff && isLoneSurrogateAt(text, i)) {
      i += 1;
      continue;
    }
    if (isAnsiIntroducerCode(code)) {
      const seqEnd = matchEscOrC1SequenceEnd(text, i, oscScanner, stScanner);
      i = seqEnd !== null ? seqEnd : i + 1;
      continue;
    }
    if (
      code === 0x0d ||
      code === 0x0a ||
      code === 0x09 ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      out.push(" ");
    } else if (!isDisallowedControlCode(code)) {
      out.push(text[i]!);
    }
    i += 1;
  }
  return out.join("");
}

/** Strips ANSI/C1 sequences while preserving C0 controls/newlines for control-bearing secrets. */
function buildAnsiOnlyStrippedView(
  view: MappedView,
  allowTwoByteEsc = true,
): MappedView | null {
  const s = view.text;
  const inStarts = view.origStarts;
  const inEnds = view.origEnds;
  const len = s.length;
  const outChars: string[] = [];
  const outStarts: number[] = [];
  const outEnds: number[] = [];
  const oscScanner = new MonotonicTermScanner(true);
  const stScanner = new MonotonicTermScanner(false);

  let i = 0;
  while (i < len) {
    const code = s.charCodeAt(i);
    if (isAnsiIntroducerCode(code)) {
      const seqEnd = matchEscOrC1SequenceEnd(s, i, oscScanner, stScanner, allowTwoByteEsc);
      i = seqEnd !== null ? seqEnd : i + 1;
      continue;
    }
    outChars.push(s[i]!);
    outStarts.push(inStarts[i]!);
    outEnds.push(inEnds[i]!);
    i += 1;
  }
  const text = outChars.join("");
  return text === s ? null : { text, origStarts: outStarts, origEnds: outEnds };
}

/** Strips full ANSI/C1 sequences, C0/DEL/C1 controls, and lone surrogates. */
function buildFullControlStrippedView(
  view: MappedView,
  allowTwoByteEsc = true,
): MappedView | null {
  const s = view.text;
  const inStarts = view.origStarts;
  const inEnds = view.origEnds;
  const len = s.length;
  const outChars: string[] = [];
  const outStarts: number[] = [];
  const outEnds: number[] = [];
  const oscScanner = new MonotonicTermScanner(true);
  const stScanner = new MonotonicTermScanner(false);

  let i = 0;
  while (i < len) {
    const code = s.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdfff && isLoneSurrogateAt(s, i)) {
      i += 1;
      continue;
    }
    if (isAnsiIntroducerCode(code)) {
      const seqEnd = matchEscOrC1SequenceEnd(s, i, oscScanner, stScanner, allowTwoByteEsc);
      i = seqEnd !== null ? seqEnd : i + 1;
      continue;
    }
    if (
      code === 0x0d ||
      code === 0x0a ||
      code === 0x09 ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      outChars.push(" ");
      outStarts.push(inStarts[i]!);
      outEnds.push(inEnds[i]!);
    } else if (!isDisallowedControlCode(code)) {
      outChars.push(s[i]!);
      outStarts.push(inStarts[i]!);
      outEnds.push(inEnds[i]!);
    }
    i += 1;
  }
  const text = outChars.join("");
  return text === s ? null : { text, origStarts: outStarts, origEnds: outEnds };
}

/**
 * Bare-control view: strips CSI (`\x1b[`, `\x9b`), nF ESC, and control-string
 * introducers & ST (`\x1b]`, `\x1bP`, `\x1bX`, `\x1b^`, `\x1b_`, `\x1b\\`, C1 controls)
 * WITHOUT swallowing OSC/DCS/SOS/PM/APC bodies and WITHOUT swallowing 2-byte ESC pairs,
 * so bare `\x1b` spliced before ASCII letters combines cleanly with CSI/nF/OSC/DCS.
 */
function buildBareControlStrippedView(view: MappedView): MappedView | null {
  const s = view.text;
  const inStarts = view.origStarts;
  const inEnds = view.origEnds;
  const len = s.length;
  const outChars: string[] = [];
  const outStarts: number[] = [];
  const outEnds: number[] = [];

  let i = 0;
  while (i < len) {
    const code = s.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdfff && isLoneSurrogateAt(s, i)) {
      i += 1;
      continue;
    }
    if (code === 0x1b) {
      if (i + 1 >= len) {
        i += 1;
        continue;
      }
      const next = s[i + 1]!;
      const nextCode = s.charCodeAt(i + 1);
      if (next === "[") {
        if (s.startsWith(REDACTED, i + 1)) {
          i += 1;
          continue;
        }
        const csiEnd = matchCsiTailEnd(s, i + 2);
        i = csiEnd !== null ? csiEnd : i + 1;
        continue;
      }
      if (next === "]" || next === "\\" || is7BitStControlStringChar(next)) {
        i += 2;
        continue;
      }
      if (nextCode >= 0x20 && nextCode <= 0x2f) {
        let j = i + 1;
        const limit = Math.min(len, i + 1 + MAX_ESC_NF_INTERMEDIATES);
        while (j < limit) {
          const c = s.charCodeAt(j);
          if (c >= 0x20 && c <= 0x2f) j += 1;
          else break;
        }
        if (j > i + 1 && j < len && s.charCodeAt(j) >= 0x30 && s.charCodeAt(j) <= 0x7e) {
          i = j + 1;
          continue;
        }
        i += 1;
        continue;
      }
      // Bare \x1b before ASCII (not CSI / nF / control-string introducer / ST): strip only \x1b.
      i += 1;
      continue;
    }
    if (code === 0x9b) {
      const csiEnd = matchCsiTailEnd(s, i + 1);
      i = csiEnd !== null ? csiEnd : i + 1;
      continue;
    }
    if (
      code === 0x0d ||
      code === 0x0a ||
      code === 0x09 ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      outChars.push(" ");
      outStarts.push(inStarts[i]!);
      outEnds.push(inEnds[i]!);
    } else if (!isDisallowedControlCode(code)) {
      outChars.push(s[i]!);
      outStarts.push(inStarts[i]!);
      outEnds.push(inEnds[i]!);
    }
    i += 1;
  }
  const text = outChars.join("");
  return text === s ? null : { text, origStarts: outStarts, origEnds: outEnds };
}

/**
 * Single-char control view: strips ONLY single C0/DEL/C1 control code units and lone
 * surrogates (catches bare `\x1b` spliced immediately before ASCII letters like `s\x1bk_test_*`).
 */
function buildSingleCharControlStrippedView(view: MappedView): MappedView | null {
  const s = view.text;
  const inStarts = view.origStarts;
  const inEnds = view.origEnds;
  const len = s.length;
  const outChars: string[] = [];
  const outStarts: number[] = [];
  const outEnds: number[] = [];

  for (let i = 0; i < len; i += 1) {
    const code = s.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdfff && isLoneSurrogateAt(s, i)) {
      continue;
    }
    if (
      code === 0x0d ||
      code === 0x0a ||
      code === 0x09 ||
      code === 0x2028 ||
      code === 0x2029
    ) {
      outChars.push(" ");
      outStarts.push(inStarts[i]!);
      outEnds.push(inEnds[i]!);
    } else if (!isDisallowedControlCode(code)) {
      outChars.push(s[i]!);
      outStarts.push(inStarts[i]!);
      outEnds.push(inEnds[i]!);
    }
  }
  const text = outChars.join("");
  return text === s ? null : { text, origStarts: outStarts, origEnds: outEnds };
}

// ---------------------------------------------------------------------------
// Multi-pass O(N) escape decoder with exact original-offset span mapping
// ---------------------------------------------------------------------------

function isValidPercentAt(s: string, i: number): boolean {
  return (
    i + 2 < s.length &&
    s.charCodeAt(i) === 0x25 &&
    isHexCode(s.charCodeAt(i + 1)) &&
    isHexCode(s.charCodeAt(i + 2))
  );
}

function isNHexAt(s: string, start: number, count: number): boolean {
  if (start + count > s.length) return false;
  for (let k = start; k < start + count; k += 1) {
    if (!isHexCode(s.charCodeAt(k))) return false;
  }
  return true;
}

function parseBracedUnicode(s: string, braceIdx: number): { closeBrace: number; cp: number } | null {
  const len = s.length;
  if (braceIdx >= len || s.charCodeAt(braceIdx) !== 0x7b) return null;
  let p = braceIdx + 1;
  let sawZero = false;
  while (p < len && s.charCodeAt(p) === 0x30) {
    sawZero = true;
    p += 1;
  }
  const sigStart = p;
  let sigDigits = 0;
  while (p < len && sigDigits < 6 && isHexCode(s.charCodeAt(p))) {
    p += 1;
    sigDigits += 1;
  }
  if ((!sawZero && sigDigits === 0) || p >= len || s.charCodeAt(p) !== 0x7d) {
    return null;
  }
  const cp = sigDigits === 0 ? 0 : Number.parseInt(s.slice(sigStart, p), 16);
  if (cp > 0x10ffff) return null;
  return { closeBrace: p, cp };
}

function parse8HexUnicode(s: string, start: number): number | null {
  if (!isNHexAt(s, start, 8)) return null;
  const cp = Number.parseInt(s.slice(start, start + 8), 16);
  if (cp > 0x10ffff) return null;
  return cp;
}

function isNonQuoteEscapeTargetAt(s: string, pos: number): boolean {
  if (pos >= s.length) return false;
  const ch = s[pos]!;
  return (
    ch === "/" ||
    Object.prototype.hasOwnProperty.call(JSON_CONTROL_ESCAPES, ch) ||
    ((ch === "x" || ch === "X") && isNHexAt(s, pos + 1, 2)) ||
    (ch === "U" && parse8HexUnicode(s, pos + 1) !== null) ||
    ((ch === "u" || ch === "U") &&
      (isNHexAt(s, pos + 1, 4) || parseBracedUnicode(s, pos + 1) !== null))
  );
}

function hasDecodableEscape(s: string): boolean {
  const len = s.length;
  let i = 0;
  while (i < len) {
    const ch = s[i]!;
    if (ch === "%" && isValidPercentAt(s, i)) return true;
    if (ch === "\\") {
      let runEnd = i + 1;
      while (runEnd < len && s.charCodeAt(runEnd) === 0x5c) runEnd += 1;
      if (runEnd < len) {
        const after = s[runEnd]!;
        if (after === '"' || after === "'") {
          if ((runEnd - i) % 2 === 1) return true;
          i = runEnd + 1;
          continue;
        }
        if (isNonQuoteEscapeTargetAt(s, runEnd)) return true;
      }
      i = runEnd;
      continue;
    }
    i += 1;
  }
  return false;
}

function emitCodePoint(
  cp: number,
  spanStart: number,
  spanEnd: number,
  outChars: string[],
  outStarts: number[],
  outEnds: number[],
): void {
  const emitted =
    cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)
      ? "\ufffd"
      : String.fromCodePoint(cp);
  for (let k = 0; k < emitted.length; k += 1) {
    outChars.push(emitted[k]!);
    outStarts.push(spanStart);
    outEnds.push(spanEnd);
  }
}

function decodeOneMappedPass(view: MappedView): { view: MappedView; changed: boolean } {
  const s = view.text;
  const inStarts = view.origStarts;
  const inEnds = view.origEnds;
  const len = s.length;
  const outChars: string[] = [];
  const outStarts: number[] = [];
  const outEnds: number[] = [];
  let changed = false;
  let i = 0;

  while (i < len) {
    const ch = s[i]!;

    // 1. Contiguous backslash runs (preserving even runs before quotes verbatim)
    if (ch === "\\") {
      let runEnd = i + 1;
      while (runEnd < len && s.charCodeAt(runEnd) === 0x5c) runEnd += 1;
      const runLen = runEnd - i;
      const after = runEnd < len ? s[runEnd]! : "";

      if (after === '"' || after === "'") {
        if (runLen % 2 === 1) {
          const pairs = Math.floor(runLen / 2);
          for (let pairIdx = 0; pairIdx < pairs; pairIdx += 1) {
            const p0 = i + 2 * pairIdx;
            outChars.push("\\");
            outStarts.push(inStarts[p0]!);
            outEnds.push(inEnds[p0 + 1]!);
          }
          outChars.push(after);
          outStarts.push(inStarts[runEnd - 1]!);
          outEnds.push(inEnds[runEnd]!);
          changed = true;
          i = runEnd + 1;
          continue;
        }
        for (let j = i; j < runEnd; j += 1) {
          outChars.push("\\");
          outStarts.push(inStarts[j]!);
          outEnds.push(inEnds[j]!);
        }
        i = runEnd;
        continue;
      }

      if (runLen >= 2) {
        if (isNonQuoteEscapeTargetAt(s, runEnd)) {
          const pairs = Math.floor(runLen / 2);
          for (let pairIdx = 0; pairIdx < pairs; pairIdx += 1) {
            const p0 = i + 2 * pairIdx;
            outChars.push("\\");
            outStarts.push(inStarts[p0]!);
            outEnds.push(inEnds[p0 + 1]!);
          }
          changed = true;
          i = i + 2 * pairs;
          continue;
        }
        for (let j = i; j < runEnd; j += 1) {
          outChars.push("\\");
          outStarts.push(inStarts[j]!);
          outEnds.push(inEnds[j]!);
        }
        i = runEnd;
        continue;
      }
    }

    // 2. Braced Unicode escape \u{000...HEX}
    if (ch === "\\" && i + 1 < len && (s[i + 1] === "u" || s[i + 1] === "U")) {
      const braced = parseBracedUnicode(s, i + 2);
      if (braced !== null) {
        emitCodePoint(
          braced.cp,
          inStarts[i]!,
          inEnds[braced.closeBrace]!,
          outChars,
          outStarts,
          outEnds,
        );
        changed = true;
        i = braced.closeBrace + 1;
        continue;
      }
    }

    // 3a. 8-hex Unicode escape \UXXXXXXXX (decoded BEFORE 4-hex \uXXXX)
    if (ch === "\\" && i + 1 < len && s[i + 1] === "U") {
      const cp8 = parse8HexUnicode(s, i + 2);
      if (cp8 !== null) {
        emitCodePoint(cp8, inStarts[i]!, inEnds[i + 9]!, outChars, outStarts, outEnds);
        changed = true;
        i += 10;
        continue;
      }
    }

    // 3b. 4-hex Unicode escape \uXXXX (with surrogate pair combining)
    if (
      ch === "\\" &&
      i + 1 < len &&
      (s[i + 1] === "u" || s[i + 1] === "U") &&
      isNHexAt(s, i + 2, 4)
    ) {
      const codeUnit = Number.parseInt(s.slice(i + 2, i + 6), 16);
      if (
        codeUnit >= 0xd800 &&
        codeUnit <= 0xdbff &&
        i + 11 < len &&
        s[i + 6] === "\\" &&
        (s[i + 7] === "u" || s[i + 7] === "U") &&
        isNHexAt(s, i + 8, 4)
      ) {
        const lowUnit = Number.parseInt(s.slice(i + 8, i + 12), 16);
        if (lowUnit >= 0xdc00 && lowUnit <= 0xdfff) {
          const combined = 0x10000 + ((codeUnit - 0xd800) << 10) + (lowUnit - 0xdc00);
          emitCodePoint(combined, inStarts[i]!, inEnds[i + 11]!, outChars, outStarts, outEnds);
          changed = true;
          i += 12;
          continue;
        }
      }
      emitCodePoint(codeUnit, inStarts[i]!, inEnds[i + 5]!, outChars, outStarts, outEnds);
      changed = true;
      i += 6;
      continue;
    }

    // 4. 2-hex escape \xXX
    if (
      ch === "\\" &&
      i + 1 < len &&
      (s[i + 1] === "x" || s[i + 1] === "X") &&
      isNHexAt(s, i + 2, 2)
    ) {
      const cp = Number.parseInt(s.slice(i + 2, i + 4), 16);
      outChars.push(String.fromCharCode(cp));
      outStarts.push(inStarts[i]!);
      outEnds.push(inEnds[i + 3]!);
      changed = true;
      i += 4;
      continue;
    }

    // 5. JSON escaped slash \/, escaped quotes, and single-char control escapes
    if (ch === "\\" && i + 1 < len) {
      const nxt = s[i + 1]!;
      if (nxt === "/" || nxt === '"' || nxt === "'") {
        outChars.push(nxt);
        outStarts.push(inStarts[i]!);
        outEnds.push(inEnds[i + 1]!);
        changed = true;
        i += 2;
        continue;
      }
      if (Object.prototype.hasOwnProperty.call(JSON_CONTROL_ESCAPES, nxt)) {
        outChars.push(JSON_CONTROL_ESCAPES[nxt]!);
        outStarts.push(inStarts[i]!);
        outEnds.push(inEnds[i + 1]!);
        changed = true;
        i += 2;
        continue;
      }
    }

    // 6. Percent-encoding %XX (single ASCII byte or contiguous UTF-8 byte run)
    if (ch === "%" && isValidPercentAt(s, i)) {
      const byteVal = (hexValue(s.charCodeAt(i + 1)) << 4) | hexValue(s.charCodeAt(i + 2));
      if (byteVal < 0x80) {
        outChars.push(String.fromCharCode(byteVal));
        outStarts.push(inStarts[i]!);
        outEnds.push(inEnds[i + 2]!);
        changed = true;
        i += 3;
      } else {
        const runStart = i;
        const bytes: number[] = [];
        while (i < len && isValidPercentAt(s, i)) {
          const b = (hexValue(s.charCodeAt(i + 1)) << 4) | hexValue(s.charCodeAt(i + 2));
          if (b < 0x80) break;
          bytes.push(b);
          i += 3;
        }
        const decodedRun = new TextDecoder("utf-8", { fatal: false }).decode(
          Uint8Array.from(bytes),
        );
        const spanStart = inStarts[runStart]!;
        const spanEnd = inEnds[i - 1]!;
        for (let k = 0; k < decodedRun.length; k += 1) {
          outChars.push(decodedRun[k]!);
          outStarts.push(spanStart);
          outEnds.push(spanEnd);
        }
        changed = true;
      }
      continue;
    }

    outChars.push(ch);
    outStarts.push(inStarts[i]!);
    outEnds.push(inEnds[i]!);
    i += 1;
  }

  return {
    view: { text: outChars.join(""), origStarts: outStarts, origEnds: outEnds },
    changed,
  };
}

function appendBoundedDecodeChain(
  startView: MappedView,
  outViews: MappedView[],
  seenTexts: Set<string>,
): boolean {
  if (!startView.text.includes("\\") && !startView.text.includes("%")) {
    return false;
  }
  let current = startView;
  for (let pass = 0; pass < MAX_DECODE_PASSES; pass += 1) {
    if (!hasDecodableEscape(current.text)) return false;
    const decoded = decodeOneMappedPass(current);
    if (!decoded.changed || decoded.view.text === current.text) return false;
    if (!seenTexts.has(decoded.view.text)) {
      seenTexts.add(decoded.view.text);
      outViews.push(decoded.view);
    }
    current = decoded.view;
  }
  if (hasDecodableEscape(current.text)) {
    const probe = decodeOneMappedPass(current);
    if (probe.changed && probe.view.text !== current.text) {
      return true;
    }
  }
  return false;
}

function buildMappedViews(
  text: string,
  includeControlViews: boolean,
): { views: MappedView[]; exceededDepth: boolean } {
  const len = text.length;
  const origStarts = new Array<number>(len);
  const origEnds = new Array<number>(len);
  for (let i = 0; i < len; i += 1) {
    origStarts[i] = i;
    origEnds[i] = i + 1;
  }
  const initial: MappedView = { text, origStarts, origEnds };
  const baseViews: MappedView[] = [initial];
  const seenBase = new Set<string>([text]);

  if (appendBoundedDecodeChain(initial, baseViews, seenBase)) {
    return { views: baseViews, exceededDepth: true };
  }

  if (!includeControlViews) {
    return { views: baseViews, exceededDepth: false };
  }

  const allViews: MappedView[] = [...baseViews];
  const seenAll = new Set<string>(seenBase);

  const pushDerived = (candidate: MappedView | null): boolean => {
    if (candidate === null || candidate.text.length === 0 || seenAll.has(candidate.text)) {
      return false;
    }
    seenAll.add(candidate.text);
    allViews.push(candidate);
    return appendBoundedDecodeChain(candidate, allViews, seenAll);
  };

  for (const base of baseViews) {
    const hasAnsi = hasAnsiIntroducer(base.text);
    const hasCtrl = needsControlScrub(base.text);
    if (hasAnsi) {
      if (pushDerived(buildAnsiOnlyStrippedView(base, true))) {
        return { views: allViews, exceededDepth: true };
      }
      if (pushDerived(buildAnsiOnlyStrippedView(base, false))) {
        return { views: allViews, exceededDepth: true };
      }
    }
    if (hasCtrl) {
      if (pushDerived(buildFullControlStrippedView(base, true))) {
        return { views: allViews, exceededDepth: true };
      }
      if (hasAnsi) {
        if (pushDerived(buildFullControlStrippedView(base, false))) {
          return { views: allViews, exceededDepth: true };
        }
        if (pushDerived(buildBareControlStrippedView(base))) {
          return { views: allViews, exceededDepth: true };
        }
        if (pushDerived(buildSingleCharControlStrippedView(base))) {
          return { views: allViews, exceededDepth: true };
        }
      }
    }
  }

  return { views: allViews, exceededDepth: false };
}

/** Returns bounded multi-pass escape-decoded text variants (raw + up to 6 passes). */
export function decodeEscapedVariants(text: string | null | undefined): string[] {
  if (typeof text !== "string" || text.length === 0) return [];
  const built = buildMappedViews(text, false);
  return built.views.map((v) => v.text);
}

// ---------------------------------------------------------------------------
// O(N) Aho-Corasick explicit secret matcher
// ---------------------------------------------------------------------------

interface AhoNode {
  readonly next: Map<number, number>;
  fail: number;
  maxMatchLen: number;
}

class AhoCorasickMatcher {
  private readonly nodes: AhoNode[] = [{ next: new Map(), fail: 0, maxMatchLen: 0 }];

  constructor(patterns: readonly string[]) {
    for (const pattern of patterns) {
      if (pattern.length === 0) continue;
      let state = 0;
      for (let i = 0; i < pattern.length; i += 1) {
        const code = pattern.charCodeAt(i);
        const node = this.nodes[state]!;
        let nxt = node.next.get(code);
        if (nxt === undefined) {
          nxt = this.nodes.length;
          node.next.set(code, nxt);
          this.nodes.push({ next: new Map(), fail: 0, maxMatchLen: 0 });
        }
        state = nxt;
      }
      const endNode = this.nodes[state]!;
      if (pattern.length > endNode.maxMatchLen) {
        endNode.maxMatchLen = pattern.length;
      }
    }

    const queue: number[] = [];
    for (const child of this.nodes[0]!.next.values()) {
      this.nodes[child]!.fail = 0;
      queue.push(child);
    }
    let head = 0;
    while (head < queue.length) {
      const current = queue[head]!;
      head += 1;
      const curNode = this.nodes[current]!;
      for (const [code, child] of curNode.next.entries()) {
        let f = curNode.fail;
        while (f !== 0 && !this.nodes[f]!.next.has(code)) {
          f = this.nodes[f]!.fail;
        }
        const failTarget = this.nodes[f]!.next.get(code) ?? 0;
        const childNode = this.nodes[child]!;
        childNode.fail = failTarget;
        const failMatchLen = this.nodes[failTarget]!.maxMatchLen;
        if (failMatchLen > childNode.maxMatchLen) {
          childNode.maxMatchLen = failMatchLen;
        }
        queue.push(child);
      }
    }
  }

  collectSpans(view: MappedView, outSpans: Span[]): void {
    if (this.nodes.length <= 1) return;
    const s = view.text;
    const os = view.origStarts;
    const oe = view.origEnds;
    let state = 0;
    for (let i = 0; i < s.length; i += 1) {
      const code = s.charCodeAt(i);
      while (state !== 0 && !this.nodes[state]!.next.has(code)) {
        state = this.nodes[state]!.fail;
      }
      state = this.nodes[state]!.next.get(code) ?? 0;
      const matchLen = this.nodes[state]!.maxMatchLen;
      if (matchLen > 0) {
        const startIdx = i - matchLen + 1;
        outSpans.push({ start: os[startIdx]!, end: oe[i]! });
      }
    }
  }
}

function safePercentEncodeAll(value: string): string | null {
  if (containsLoneSurrogate(value)) return null;
  try {
    return encodeURIComponent(value).replace(
      /[!'()*]/g,
      (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
    );
  } catch {
    return null;
  }
}

function expandExplicitSecrets(
  secrets: readonly (string | null | undefined)[] | undefined,
): string[] {
  if (!secrets || secrets.length === 0) return [];
  const variants = new Set<string>();

  const add = (candidate: string | null | undefined): void => {
    if (!candidate || candidate.length < MIN_EXPLICIT_SECRET_LENGTH) return;
    if (candidate.trim().length === 0) return;
    if (REDACTED_UPPER.includes(candidate.toUpperCase())) return;
    variants.add(candidate);
  };

  const expandOne = (base: string): void => {
    if (
      base.length < MIN_EXPLICIT_SECRET_LENGTH ||
      base.trim().length === 0 ||
      REDACTED_UPPER.includes(base.toUpperCase())
    ) {
      return;
    }
    add(base);
    if (!containsLoneSurrogate(base)) {
      try {
        const jsonEscaped = JSON.stringify(base).slice(1, -1);
        add(jsonEscaped);
        if (jsonEscaped.includes("/")) {
          add(jsonEscaped.replaceAll("/", "\\/"));
        }
      } catch {
        // Ignore unserializable strings
      }
    }
    if (base.includes("/")) {
      add(base.replaceAll("/", "\\/"));
    }
    const pct = safePercentEncodeAll(base);
    if (pct !== null) {
      add(pct);
      add(toAsciiLowerCase(pct));
      const dblPct = safePercentEncodeAll(pct);
      if (dblPct !== null) add(dblPct);
    }
  };

  const expandWithTrim = (candidate: string): void => {
    expandOne(candidate);
    const trimmed = candidate.trim();
    if (trimmed !== candidate) expandOne(trimmed);
  };

  for (const item of secrets) {
    if (typeof item !== "string" || item.length === 0) continue;
    expandWithTrim(item);

    // Explicit newline normalization variants: \r\n/\r -> \n, \n -> \r\n, \n -> \r,
    // 1-space (\n -> " "), and 2-space (\r\n -> "  ") for scrubbed display logs.
    if (item.includes("\r") || item.includes("\n")) {
      const lf = item.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
      if (lf !== item) expandWithTrim(lf);
      const crlf = lf.replace(/\n/g, "\r\n");
      if (crlf !== item && crlf !== lf) expandWithTrim(crlf);
      const cr = lf.replace(/\n/g, "\r");
      if (cr !== item && cr !== lf) expandWithTrim(cr);
      const oneSpace = lf.replace(/\n/g, " ");
      expandWithTrim(oneSpace);
      const twoSpace = lf.replace(/\n/g, "  ");
      expandWithTrim(twoSpace);
      const scrubbedLf = scrubControlChars(lf);
      if (scrubbedLf !== lf) expandWithTrim(scrubbedLf);
    }

    if (containsControlChar(item) || containsLoneSurrogate(item)) {
      const scrubbed = scrubControlChars(item);
      if (scrubbed.length > 0 && scrubbed !== item) {
        expandWithTrim(scrubbed);
      }
    }
  }

  return [...variants];
}

// ---------------------------------------------------------------------------
// Linear-time span scanners (executed uniformly over EVERY mapped view)
// ---------------------------------------------------------------------------

function hasLeftBoundary(
  s: string,
  os: readonly number[],
  oe: readonly number[],
  i: number,
  allowUnderscore: boolean,
): boolean {
  if (i === 0) return true;
  // Stripped ANSI/control/surrogate gap guarantees a boundary even if preceding text is alphanumeric.
  if (os[i]! > oe[i - 1]!) return true;
  const prevCode = s.charCodeAt(i - 1);
  if (isAsciiAlnum(prevCode)) return false;
  if (!allowUnderscore && prevCode === 0x5f) return false;
  return true;
}

function isCredentialBodyChar(ch: string): boolean {
  const code = ch.charCodeAt(0);
  if (code <= 0x20 || code >= 0x7f) return false;
  return !CREDENTIAL_DELIMITERS.has(ch);
}

function isBasicTokenChar(code: number): boolean {
  return (
    isAsciiAlnum(code) ||
    code === 0x2b || // +
    code === 0x2f || // /
    code === 0x3d || // =
    code === 0x3a || // :
    code === 0x2d || // -
    code === 0x5f // _
  );
}

function isRedactedPlaceholderToken(token: string): boolean {
  return token === REDACTED || token === `${REDACTED}.`;
}

function isAuthProseWord(token: string): boolean {
  if (token.length === 0) return false;
  let allLower = true;
  let allUpper = true;
  let isTitle = isAsciiUpper(token.charCodeAt(0));
  for (let i = 0; i < token.length; i += 1) {
    const code = token.charCodeAt(i);
    if (!isAsciiAlpha(code)) return false;
    if (isAsciiUpper(code)) {
      allLower = false;
      if (i > 0) isTitle = false;
    } else {
      allUpper = false;
    }
  }
  if (allLower || allUpper || isTitle) {
    return AUTH_PROSE_STOPWORDS.has(toAsciiLowerCase(token));
  }
  return false;
}

function looksLikeBearerToken(token: string): boolean {
  if (token.length < 4 || isRedactedPlaceholderToken(token) || isAuthProseWord(token)) {
    return false;
  }
  if (token.length >= 6) return true;
  for (let i = 0; i < token.length; i += 1) {
    if (!isAsciiLower(token.charCodeAt(i))) return true;
  }
  return false;
}

function looksLikeBasicToken(token: string): boolean {
  if (token.length < 4 || isRedactedPlaceholderToken(token) || isAuthProseWord(token)) {
    return false;
  }
  let hasUpper = false;
  let hasLower = false;
  let hasSpecial = false;
  for (let i = 0; i < token.length; i += 1) {
    const code = token.charCodeAt(i);
    if (isAsciiUpper(code)) hasUpper = true;
    else if (isAsciiLower(code)) hasLower = true;
    else if (
      isAsciiDigit(code) ||
      code === 0x2b ||
      code === 0x2f ||
      code === 0x3d ||
      code === 0x3a ||
      code === 0x2d ||
      code === 0x5f
    ) {
      hasSpecial = true;
    } else {
      return false;
    }
  }
  if (token.length >= 8) return true;
  return (hasUpper && hasLower) || hasSpecial;
}

type AuthSchemeKind = "bearer" | "basic" | "token" | "hmac";

function matchAuthSchemeAt(
  s: string,
  offset: number,
): { readonly scheme: AuthSchemeKind; readonly len: number } | null {
  const c0 = s[offset];
  if (c0 === "b" || c0 === "B") {
    if (startsWithAsciiCi(s, offset, "bearer")) return { scheme: "bearer", len: 6 };
    if (startsWithAsciiCi(s, offset, "basic")) return { scheme: "basic", len: 5 };
    return null;
  }
  if (c0 === "t" || c0 === "T") {
    if (startsWithAsciiCi(s, offset, "token")) return { scheme: "token", len: 5 };
    return null;
  }
  if (c0 === "h" || c0 === "H") {
    if (startsWithAsciiCi(s, offset, "hmac-sha256")) return { scheme: "hmac", len: 11 };
    return null;
  }
  return null;
}

function isAdjacentAuthScheme(s: string, pos: number, len: number): boolean {
  const matched = matchAuthSchemeAt(s, pos);
  if (matched === null) return false;
  const after = pos + matched.len;
  if (after >= len) return true;
  const ch = s[after]!;
  return AUTH_SEPARATORS.has(ch) || ch === ":" || !isCredentialBodyChar(ch);
}

function isStringLiteralPrefixBefore(s: string, prevIdx: number): boolean {
  if (prevIdx < 0) return false;
  const c1 = toAsciiLowerCase(s[prevIdx]!);
  if (c1 !== "b" && c1 !== "r" && c1 !== "f" && c1 !== "u") return false;
  if (prevIdx === 0 || (!isAsciiAlnum(s.charCodeAt(prevIdx - 1)) && s[prevIdx - 1] !== "_")) {
    return true;
  }
  const c0 = toAsciiLowerCase(s[prevIdx - 1]!);
  if ((c0 === "r" && (c1 === "b" || c1 === "f")) || ((c0 === "b" || c0 === "f") && c1 === "r")) {
    if (prevIdx === 1 || (!isAsciiAlnum(s.charCodeAt(prevIdx - 2)) && s[prevIdx - 2] !== "_")) {
      return true;
    }
  }
  return false;
}

const ENGLISH_CONTRACTION_TAILS: ReadonlySet<string> = new Set([
  "t",
  "s",
  "m",
  "d",
  "re",
  "ve",
  "ll",
]);

/**
 * Exempts real English contractions (`don't`, `client's`, `I'm`, `we'd`, `you're`, `we've`,
 * `they'll`) and plural possessives (`users'`) without suppressing string literal prefixes,
 * adjacent auth schemes (`a'Basic realm='x'`), or closing single quotes.
 */
function isEnglishApostropheAt(
  s: string,
  prevIdx: number,
  quoteIdx: number,
  isSquoteOpenAtLevel: boolean,
): boolean {
  if (prevIdx < 0 || quoteIdx >= s.length || s[quoteIdx] !== "'") return false;
  const len = s.length;
  if (quoteIdx + 1 < len && isAdjacentAuthScheme(s, quoteIdx + 1, len)) {
    return false;
  }
  if (
    quoteIdx + 1 < len &&
    isAsciiAlpha(s.charCodeAt(prevIdx)) &&
    isAsciiAlpha(s.charCodeAt(quoteIdx + 1))
  ) {
    if (isStringLiteralPrefixBefore(s, prevIdx)) return false;
    let tailEnd = quoteIdx + 1;
    while (tailEnd < len && tailEnd - (quoteIdx + 1) < 3 && isAsciiAlpha(s.charCodeAt(tailEnd))) {
      tailEnd += 1;
    }
    if (tailEnd < len && isAsciiAlnum(s.charCodeAt(tailEnd))) {
      return false;
    }
    const tail = toAsciiLowerCase(s.slice(quoteIdx + 1, tailEnd));
    return ENGLISH_CONTRACTION_TAILS.has(tail);
  }
  if (
    !isSquoteOpenAtLevel &&
    prevIdx >= 1 &&
    isAsciiAlpha(s.charCodeAt(prevIdx - 1)) &&
    (s[prevIdx] === "s" || s[prevIdx] === "S") &&
    (quoteIdx + 1 >= len || !isAsciiAlnum(s.charCodeAt(quoteIdx + 1)))
  ) {
    return true;
  }
  return false;
}

interface QuoteFrame {
  readonly q: '"' | "'";
  readonly key: number;
}

/**
 * Scoped O(N) quote-parity stack for `"` and `'` keyed by exact raw escape span length
 * (`1` plain, `2` single-escaped `\"`, `4` double-escaped `\\\"`, `8` triple-escaped `\\\\\\\"`).
 *
 * Closing an enclosing quote pops it AND discards any inner quotes pushed above it
 * (preventing `"5'"` or `'5"'` from leaking unclosed inner quotes to subsequent strings),
 * tracks escaped quotes WITHOUT requiring an outer unescaped quote, resets line parity
 * ONLY on raw single-unit CR/LF, and preserves `path=\"C:\\\\\" Basic realm=\"Paymos\"`.
 */
class QuoteParityTracker {
  private readonly stack: QuoteFrame[] = [];
  private cursor = 0;

  private findIndex(q: '"' | "'", key: number): number {
    for (let idx = this.stack.length - 1; idx >= 0; idx -= 1) {
      const frame = this.stack[idx]!;
      if (frame.q === q && frame.key === key) {
        return idx;
      }
    }
    return -1;
  }

  private toggle(q: '"' | "'", key: number): void {
    const idx = this.findIndex(q, key);
    if (idx !== -1) {
      this.stack.length = idx;
    } else {
      this.stack.push({ q, key });
    }
  }

  isOpen(q: string, key: number): boolean {
    if (q !== '"' && q !== "'") return false;
    return this.findIndex(q, key) !== -1;
  }

  advanceTo(view: MappedView, rawText: string, target: number): void {
    const s = view.text;
    const os = view.origStarts;
    const oe = view.origEnds;
    const len = s.length;
    const limit = Math.min(target, len);

    while (this.cursor < limit) {
      const idx = this.cursor;
      const ch = s[idx]!;
      const origSpanLen = oe[idx]! - os[idx]!;

      // Raw-only newline reset: raw LF/CR (even if scrubbed to ' ') resets parity,
      // while decoded escapes (\n / \r / %0a, origSpanLen >= 2) do NOT.
      const rawAtOrig = origSpanLen === 1 ? rawText[os[idx]!] : "";
      if (rawAtOrig === "\n" || rawAtOrig === "\r") {
        this.stack.length = 0;
        this.cursor += 1;
        continue;
      }

      if (ch === "\\") {
        let bsEnd = idx + 1;
        while (bsEnd < limit && s.charCodeAt(bsEnd) === 0x5c) bsEnd += 1;
        const bs = bsEnd - idx;
        if (bsEnd < limit && (s[bsEnd] === '"' || s[bsEnd] === "'")) {
          const q = s[bsEnd] as '"' | "'";
          if (bs % 2 === 0) {
            // Even backslash run before quote leaves the quote unescaped.
            const qRawLen = oe[bsEnd]! - os[bsEnd]!;
            if (
              !(q === "'" && isEnglishApostropheAt(s, idx - 1, bsEnd, this.isOpen("'", qRawLen)))
            ) {
              this.toggle(q, qRawLen);
            }
          } else if (bs === 1) {
            const singleKey = oe[bsEnd]! - os[idx]!;
            if (
              !(
                q === "'" &&
                isEnglishApostropheAt(s, idx - 1, bsEnd, this.isOpen("'", singleKey))
              )
            ) {
              this.toggle(q, singleKey);
            }
          } else {
            // Odd bs >= 3: distinguish deep-escaped quote (\\\" / \\\\\\\") from literal \\ + closing \"
            const fullKey = oe[bsEnd]! - os[idx]!;
            const singleKey = oe[bsEnd]! - os[bsEnd - 1]!;
            const fullIdx = this.findIndex(q, fullKey);
            const singleIdx = this.findIndex(q, singleKey);
            const afterChar = bsEnd + 1 < len ? s[bsEnd + 1]! : "";
            if (fullIdx !== -1) {
              this.stack.length = fullIdx;
            } else if (
              singleIdx !== -1 &&
              (bsEnd + 1 >= len || AFTER_STRING_CLOSING_CHARS.has(afterChar))
            ) {
              this.stack.length = singleIdx;
            } else if (
              !(q === "'" && isEnglishApostropheAt(s, idx - 1, bsEnd, fullIdx !== -1))
            ) {
              this.stack.push({ q, key: fullKey });
            }
          }
          this.cursor = bsEnd + 1;
          continue;
        }
        this.cursor = bsEnd;
        continue;
      }

      if (ch === '"' || ch === "'") {
        if (
          !(ch === "'" && isEnglishApostropheAt(s, idx - 1, idx, this.isOpen("'", origSpanLen)))
        ) {
          this.toggle(ch, origSpanLen);
        }
      }
      this.cursor += 1;
    }
  }
}

/**
 * Strict RFC 9110 challenge parameter guard restricted ONLY to `basic` and `bearer` schemes
 * (NEVER `hmac` or `token`). Validates strict RFC 9110 `tchar` for unquoted values and
 * quote-parity + matched escape depth for quoted values.
 */
function isRFC9110ChallengeParamAt(
  scheme: AuthSchemeKind,
  view: MappedView,
  tokStart: number,
  coreEnd: number,
  tokEnd: number,
  parity: QuoteParityTracker,
): boolean {
  if (scheme !== "basic" && scheme !== "bearer") {
    return false;
  }

  const s = view.text;
  const os = view.origStarts;
  const oe = view.origEnds;
  const len = s.length;

  const limit = Math.min(coreEnd, tokStart + MAX_CHALLENGE_PARAM_LEN + 1);
  let eqIdx = -1;
  for (let k = tokStart; k < limit; k += 1) {
    if (s.charCodeAt(k) === 0x3d) {
      eqIdx = k;
      break;
    }
  }
  if (eqIdx <= tokStart) return false;
  if (eqIdx + 1 < len && s.charCodeAt(eqIdx + 1) === 0x3d) return false;
  if (!CHALLENGE_PARAM_NAMES.has(toAsciiLowerCase(s.slice(tokStart, eqIdx)))) return false;

  // Unquoted challenge parameter value (e.g., Basic realm=Paymos):
  // MUST consist strictly of RFC 9110 §5.6.2 `tchar` characters (never ':', '/', '=').
  if (eqIdx + 1 < coreEnd) {
    if (coreEnd !== tokEnd) return false;
    const valLen = coreEnd - (eqIdx + 1);
    if (valLen <= 0 || valLen > MAX_CHALLENGE_VALUE_LEN) return false;
    for (let k = eqIdx + 1; k < coreEnd; k += 1) {
      if (!isRfc9110Tchar(s.charCodeAt(k))) return false;
    }
    return true;
  }

  // Quoted challenge parameter value (eqIdx + 1 === coreEnd)
  if (coreEnd >= len) return false;
  const ch = s[coreEnd]!;

  let escapedQuote = false;
  let escBsCount = 0;
  let openKey = 0;
  let singleEscKey = 0;
  let quoteChar = "";
  let valStart = -1;

  if (ch === "\\") {
    const bsLimit = Math.min(len, coreEnd + 32);
    let bsEnd = coreEnd + 1;
    while (bsEnd < bsLimit && s.charCodeAt(bsEnd) === 0x5c) bsEnd += 1;
    escBsCount = bsEnd - coreEnd;
    if (escBsCount % 2 === 1 && bsEnd < len && (s[bsEnd] === '"' || s[bsEnd] === "'")) {
      quoteChar = s[bsEnd]!;
      escapedQuote = true;
      openKey = oe[bsEnd]! - os[coreEnd]!;
      singleEscKey = oe[bsEnd]! - os[bsEnd - 1]!;
      if (parity.isOpen(quoteChar, openKey)) {
        return false;
      }
      valStart = bsEnd + 1;
    } else {
      return false;
    }
  } else if (ch === '"' || ch === "'") {
    quoteChar = ch;
    openKey = oe[coreEnd]! - os[coreEnd]!;
    if (parity.isOpen(quoteChar, openKey)) {
      return false;
    }
    valStart = coreEnd + 1;
  } else {
    return false;
  }

  if (valStart >= len || CHALLENGE_VALUE_BAD_START.has(s[valStart]!)) return false;

  const scanLimit = Math.min(len, valStart + MAX_CHALLENGE_VALUE_LEN);
  let p = valStart;
  let foundClose = -1;
  let afterClose = -1;

  while (p < scanLimit) {
    const c = s[p]!;
    const code = c.charCodeAt(0);
    if (code <= 0x1f || code >= 0x7f || c === "{" || c === "}" || c === "[" || c === "]") {
      return false;
    }
    if (escapedQuote) {
      if (c === quoteChar) return false;
      if (c === "\\") {
        const rLimit = Math.min(len, p + 32);
        let rEnd = p + 1;
        while (rEnd < rLimit && s.charCodeAt(rEnd) === 0x5c) rEnd += 1;
        const rLen = rEnd - p;
        if (rEnd < len && s[rEnd] === quoteChar) {
          if (rLen % 2 === 0) return false;
          const candFullKey = oe[rEnd]! - os[p]!;
          const candSingleKey = oe[rEnd]! - os[rEnd - 1]!;
          if (escBsCount === 1 && rLen >= 1 && candSingleKey === singleEscKey) {
            foundClose = p;
            afterClose = rEnd + 1;
            break;
          }
          if (rLen === escBsCount && candFullKey === openKey) {
            foundClose = p;
            afterClose = rEnd + 1;
            break;
          }
          if (rLen < escBsCount) return false;
          p = rEnd + 1;
          continue;
        }
        p = rEnd + (rLen % 2 === 1 && rEnd < len ? 1 : 0);
        continue;
      }
    } else if (openKey >= 2) {
      if (c === quoteChar) {
        const closeKey = oe[p]! - os[p]!;
        if (closeKey === openKey || (closeKey > openKey && (closeKey - openKey) % 2 === 0)) {
          foundClose = p;
          afterClose = p + 1;
          break;
        }
        return false;
      }
      if (c === "\\") {
        if (p + 1 < len) {
          p += 2;
          continue;
        }
        return false;
      }
    } else {
      if (c === "\\") {
        if (p + 1 < len) {
          p += 2;
          continue;
        }
        return false;
      }
      if (c === quoteChar) {
        const closeKey = oe[p]! - os[p]!;
        if (closeKey !== openKey) return false;
        foundClose = p;
        afterClose = p + 1;
        break;
      }
    }
    p += 1;
  }

  if (foundClose <= valStart) return false;
  if (afterClose < len && !CHALLENGE_AFTER_CLOSE_OK.has(s[afterClose]!)) {
    if (!((escapedQuote || openKey >= 2) && s[afterClose] === "\\")) {
      return false;
    }
  }
  return true;
}

function collectAuthSchemeSpans(
  view: MappedView,
  rawText: string,
  outSpans: Span[],
): void {
  const s = view.text;
  const os = view.origStarts;
  const oe = view.origEnds;
  const len = s.length;
  let i = 0;

  const parity = new QuoteParityTracker();

  let cachedRunStart = -1;
  let cachedRunEnd = -1;
  let cachedCoreEnd = -1;
  let cachedBasicLastBad = -2;
  let cachedBasicCheckedFrom = -1;

  while (i < len) {
    const c0 = s[i]!;
    if (
      c0 !== "b" &&
      c0 !== "B" &&
      c0 !== "t" &&
      c0 !== "T" &&
      c0 !== "h" &&
      c0 !== "H"
    ) {
      i += 1;
      continue;
    }
    if (!hasLeftBoundary(s, os, oe, i, false)) {
      i += 1;
      continue;
    }

    const matched = matchAuthSchemeAt(s, i);
    if (matched === null) {
      i += 1;
      continue;
    }

    const wsStart = i + matched.len;
    let wsEnd = wsStart;
    let sawColon = false;
    while (wsEnd < len) {
      const chSep = s[wsEnd]!;
      if (AUTH_SEPARATORS.has(chSep)) {
        wsEnd += 1;
      } else if (chSep === ":" && !sawColon) {
        sawColon = true;
        wsEnd += 1;
      } else {
        break;
      }
    }

    if (wsEnd === wsStart || wsEnd >= len) {
      i = Math.max(wsEnd, i + 1);
      continue;
    }

    const quoted = s[wsEnd] === '"' || s[wsEnd] === "'";
    const innerStart = quoted ? wsEnd + 1 : wsEnd;
    if (innerStart >= len) {
      i = Math.max(wsEnd, i + 1);
      continue;
    }

    if (isAdjacentAuthScheme(s, innerStart, len)) {
      i = innerStart;
      continue;
    }

    let tokEnd: number;
    let coreEnd: number;
    if (!quoted && cachedRunStart <= innerStart && innerStart < cachedRunEnd) {
      tokEnd = cachedRunEnd;
      coreEnd = cachedCoreEnd;
    } else {
      tokEnd = innerStart;
      while (tokEnd < len) {
        if (quoted && s[tokEnd] === s[wsEnd]) {
          break;
        }
        if (s.startsWith(REDACTED, tokEnd)) {
          tokEnd += REDACTED.length;
        } else if (isCredentialBodyChar(s[tokEnd]!)) {
          tokEnd += 1;
        } else if (s[tokEnd] === "\\" && tokEnd + 1 < len && s[tokEnd + 1] === "/") {
          tokEnd += 2;
        } else {
          break;
        }
      }

      coreEnd = tokEnd;
      if (
        quoted ||
        tokEnd === len ||
        isAsciiSpace(s.charCodeAt(tokEnd)) ||
        CREDENTIAL_DELIMITERS.has(s[tokEnd]!)
      ) {
        while (coreEnd > innerStart && s[coreEnd - 1] === ".") {
          coreEnd -= 1;
        }
      }

      if (!quoted) {
        cachedRunStart = innerStart;
        cachedRunEnd = tokEnd;
        cachedCoreEnd = coreEnd;
        cachedBasicLastBad = -2;
        cachedBasicCheckedFrom = coreEnd;
      }
    }

    if (coreEnd > innerStart) {
      if (!quoted) {
        parity.advanceTo(view, rawText, i);
        if (isRFC9110ChallengeParamAt(matched.scheme, view, innerStart, coreEnd, tokEnd, parity)) {
          i = Math.max(wsEnd, i + 1);
          continue;
        }
      }

      let shouldRedact = false;
      if (matched.scheme === "basic") {
        if (!quoted) {
          if (cachedBasicLastBad === -2) {
            let foundBad = -1;
            for (let idx = coreEnd - 1; idx >= innerStart; idx -= 1) {
              if (!isBasicTokenChar(s.charCodeAt(idx))) {
                foundBad = idx;
                break;
              }
            }
            cachedBasicLastBad = foundBad;
            cachedBasicCheckedFrom = foundBad === -1 ? innerStart : foundBad;
          } else if (cachedBasicLastBad === -1 && innerStart < cachedBasicCheckedFrom) {
            for (let idx = cachedBasicCheckedFrom - 1; idx >= innerStart; idx -= 1) {
              if (!isBasicTokenChar(s.charCodeAt(idx))) {
                cachedBasicLastBad = idx;
                break;
              }
            }
            cachedBasicCheckedFrom = innerStart;
          }
          if (cachedBasicLastBad >= innerStart) {
            i = Math.max(wsEnd, i + 1);
            continue;
          }
        }
        shouldRedact = looksLikeBasicToken(s.slice(innerStart, coreEnd));
      } else if (matched.scheme === "hmac") {
        const token = s.slice(innerStart, coreEnd);
        shouldRedact =
          !isRedactedPlaceholderToken(token) &&
          !isAuthProseWord(token) &&
          (token.includes(":") || token.length >= 6);
      } else {
        shouldRedact = looksLikeBearerToken(s.slice(innerStart, coreEnd));
      }

      if (shouldRedact) {
        outSpans.push({ start: os[innerStart]!, end: oe[coreEnd - 1]! });
        i = quoted && tokEnd < len && s[tokEnd] === s[wsEnd] ? tokEnd + 1 : tokEnd;
        continue;
      }
    }

    i = quoted ? innerStart : Math.max(wsEnd, i + 1);
  }
}

function isAllStars(s: string, start: number, end: number): boolean {
  if (end <= start) return false;
  for (let k = start; k < end; k += 1) {
    if (s.charCodeAt(k) !== 0x2a) return false;
  }
  return true;
}

function collectV1HexSpans(view: MappedView, outSpans: Span[]): void {
  const s = view.text;
  const os = view.origStarts;
  const oe = view.origEnds;
  const len = s.length;
  if (len < 19) return;

  let i = 0;
  while (i <= len - 3) {
    const c0 = s[i]!;
    if ((c0 !== "v" && c0 !== "V") || s[i + 1] !== "1") {
      i += 1;
      continue;
    }
    if (!hasLeftBoundary(s, os, oe, i, true)) {
      i += 1;
      continue;
    }
    let p = i + 2;
    if (i > 0 && (s[i - 1] === '"' || s[i - 1] === "'") && p < len && s[p] === s[i - 1]) {
      p += 1;
    }
    while (p < len && V1_WHITESPACE.has(s[p]!)) p += 1;
    if (p >= len || (s[p] !== "=" && s[p] !== ":")) {
      i += 2;
      continue;
    }
    p += 1;
    while (p < len && V1_WHITESPACE.has(s[p]!)) p += 1;
    const quoted = p < len && (s[p] === '"' || s[p] === "'");
    const quoteChar = quoted ? s[p]! : "";
    if (quoted) p += 1;

    const hexStart = p;
    while (p < len && isHexCode(s.charCodeAt(p))) p += 1;
    const hexLen = p - hexStart;
    const rightOk = p === len || (quoted && s[p] === quoteChar) || !isAsciiAlnum(s.charCodeAt(p));

    if (hexLen >= 64 || (hexLen >= 16 && rightOk)) {
      outSpans.push({ start: os[hexStart]!, end: oe[p - 1]! });
      i = quoted && p < len && s[p] === quoteChar ? p + 1 : p;
    } else {
      i = quoted ? hexStart : Math.max(p, i + 2);
    }
  }
}

function matchCredentialPrefixAt(text: string, offset: number): string | null {
  const c0 = text[offset];
  if (c0 === "p" || c0 === "P") {
    if (startsWithAsciiCi(text, offset, "pk_live_")) return "pk_live_";
    if (startsWithAsciiCi(text, offset, "pk_test_")) return "pk_test_";
    return null;
  }
  if (c0 === "r" || c0 === "R") {
    if (startsWithAsciiCi(text, offset, "rk_live_")) return "rk_live_";
    if (startsWithAsciiCi(text, offset, "rk_test_")) return "rk_test_";
    if (startsWithAsciiCi(text, offset, "rs_live_")) return "rs_live_";
    if (startsWithAsciiCi(text, offset, "rs_test_")) return "rs_test_";
    return null;
  }
  if (c0 === "s" || c0 === "S") {
    if (startsWithAsciiCi(text, offset, "sk_live_")) return "sk_live_";
    if (startsWithAsciiCi(text, offset, "sk_test_")) return "sk_test_";
    return null;
  }
  if (c0 === "w" || c0 === "W") {
    if (startsWithAsciiCi(text, offset, "whsec_")) return "whsec_";
    if (startsWithAsciiCi(text, offset, "wgt_")) return "wgt_";
    return null;
  }
  return null;
}

function collectCredentialPrefixSpans(view: MappedView, outSpans: Span[]): void {
  const s = view.text;
  const os = view.origStarts;
  const oe = view.origEnds;
  const len = s.length;
  if (len < 5) return;

  let i = 0;
  while (i < len) {
    const c0 = s[i]!;
    if (
      c0 !== "p" &&
      c0 !== "P" &&
      c0 !== "r" &&
      c0 !== "R" &&
      c0 !== "s" &&
      c0 !== "S" &&
      c0 !== "w" &&
      c0 !== "W"
    ) {
      i += 1;
      continue;
    }
    if (!hasLeftBoundary(s, os, oe, i, true)) {
      i += 1;
      continue;
    }
    const matchedPrefix = matchCredentialPrefixAt(s, i);
    if (matchedPrefix === null) {
      i += 1;
      continue;
    }

    const bodyStart = i + matchedPrefix.length;
    let bodyEnd = bodyStart;
    while (bodyEnd < len) {
      const ch = s[bodyEnd]!;
      if (ch === "%") {
        if (isValidPercentAt(s, bodyEnd)) {
          const decodedByte =
            (hexValue(s.charCodeAt(bodyEnd + 1)) << 4) |
            hexValue(s.charCodeAt(bodyEnd + 2));
          if (
            decodedByte <= 0x20 ||
            decodedByte === 0x7f ||
            (decodedByte < 0x80 &&
              CREDENTIAL_DELIMITERS.has(String.fromCharCode(decodedByte)))
          ) {
            break;
          }
          bodyEnd += 3;
          continue;
        }
        bodyEnd += 1;
      } else if (isCredentialBodyChar(ch)) {
        bodyEnd += 1;
      } else if (ch === "\\" && bodyEnd + 1 < len && s[bodyEnd + 1] === "/") {
        bodyEnd += 2;
      } else {
        break;
      }
    }

    let coreEnd = bodyEnd;
    if (
      bodyEnd > bodyStart &&
      (bodyEnd === len ||
        isAsciiSpace(s.charCodeAt(bodyEnd)) ||
        CREDENTIAL_DELIMITERS.has(s[bodyEnd]!))
    ) {
      let trimmed = coreEnd;
      while (trimmed > bodyStart && s[trimmed - 1] === ".") trimmed -= 1;
      if (trimmed > bodyStart) coreEnd = trimmed;
    }

    if (coreEnd > bodyStart) {
      if (!isAllStars(s, bodyStart, coreEnd)) {
        outSpans.push({ start: os[i]!, end: oe[coreEnd - 1]! });
      }
    }
    i = Math.max(bodyEnd, bodyStart);
  }
}

function mergeSpans(spans: readonly Span[], textLen: number): Span[] {
  const valid: Span[] = [];
  for (const sp of spans) {
    if (sp.start >= 0 && sp.start < sp.end && sp.end <= textLen) {
      valid.push(sp);
    }
  }
  if (valid.length <= 1) return valid;
  valid.sort((a, b) => a.start - b.start || a.end - b.end);
  const merged: Span[] = [valid[0]!];
  for (let i = 1; i < valid.length; i += 1) {
    const cur = valid[i]!;
    const last = merged[merged.length - 1]!;
    if (cur.start <= last.end) {
      if (cur.end > last.end) {
        merged[merged.length - 1] = { start: last.start, end: cur.end };
      }
    } else {
      merged.push(cur);
    }
  }
  return merged;
}

function applySpans(text: string, spans: readonly Span[]): string {
  const merged = mergeSpans(spans, text.length);
  if (merged.length === 0) return text;
  const parts: string[] = [];
  let cursor = 0;
  for (const sp of merged) {
    if (sp.start > cursor) parts.push(text.slice(cursor, sp.start));
    parts.push(REDACTED);
    cursor = sp.end;
  }
  if (cursor < text.length) parts.push(text.slice(cursor));
  return parts.join("");
}

function collectAllSpans(
  views: readonly MappedView[],
  rawText: string,
  explicitMatcher: AhoCorasickMatcher | null,
): Span[] {
  const spans: Span[] = [];
  for (const view of views) {
    explicitMatcher?.collectSpans(view, spans);
    collectAuthSchemeSpans(view, rawText, spans);
    collectV1HexSpans(view, spans);
    collectCredentialPrefixSpans(view, spans);
  }
  return spans;
}

/**
 * Redacts Paymos credentials, auth schemes, webhook `v1=` signatures, and explicit
 * caller secrets in strict O(N) time. Fails closed to `"[REDACTED]"` on deeply nested
 * escape evasion (> 6 passes) or any residual sensitive span on post-check.
 */
export function redactSecrets(
  text: string | null | undefined,
  secrets?: readonly (string | null | undefined)[],
): string {
  if (typeof text !== "string" || text.length === 0) return "";

  const expanded = expandExplicitSecrets(secrets);
  const matcher = expanded.length > 0 ? new AhoCorasickMatcher(expanded) : null;

  const built = buildMappedViews(text, true);
  if (built.exceededDepth) return REDACTED;

  const spans = collectAllSpans(built.views, text, matcher);
  if (spans.length === 0) return text;
  const result = applySpans(text, spans);

  const check = buildMappedViews(result, true);
  if (check.exceededDepth) return REDACTED;
  const residual = collectAllSpans(check.views, result, matcher);
  if (residual.length > 0) return REDACTED;
  return result;
}

/**
 * Redacts secrets BEFORE stripping ANSI/control characters and lone surrogates,
 * then runs a post-scrub redaction pass for safe single-line logging and RFC 9457 messages.
 */
export function sanitizeForDisplay(
  text: string | null | undefined,
  secrets?: readonly (string | null | undefined)[],
): string {
  if (typeof text !== "string" || text.length === 0) return "";
  const firstPass = redactSecrets(text, secrets);
  const scrubbed = scrubControlChars(firstPass);
  return redactSecrets(scrubbed, secrets).trim();
}

function computeSafeSliceCut(
  sanitized: string,
  budget: number,
  trimTrailingSpace: boolean,
): number {
  let cut = Math.max(0, Math.min(budget, sanitized.length));

  if (cut > 0 && cut < sanitized.length) {
    const prev = sanitized.charCodeAt(cut - 1);
    const next = sanitized.charCodeAt(cut);
    if (prev >= 0xd800 && prev <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) {
      cut -= 1;
    }
  }

  const markerLen = REDACTED.length;
  let searchPos = 0;
  while (true) {
    const found = sanitized.indexOf(REDACTED, searchPos);
    if (found === -1 || found >= cut) break;
    if (found < cut && cut < found + markerLen) {
      cut = found;
      break;
    }
    searchPos = found + markerLen;
  }

  if (trimTrailingSpace) {
    while (cut > 0 && sanitized[cut - 1] === " ") cut -= 1;
  }

  return cut;
}

/**
 * Redacts secrets, scrubs controls/surrogates, and truncates safely to `<= maxLen`
 * without splitting `"[REDACTED]"` or UTF-16 surrogate pairs and without letting
 * `ellipsis` introduce or synthesize secrets across the truncation boundary.
 */
export function redactAndTruncate(
  text: string | null | undefined,
  maxLen: number,
  secrets?: readonly (string | null | undefined)[],
  ellipsis = "...",
): string {
  if (!Number.isInteger(maxLen) || maxLen < 0) {
    throw new RangeError("maxLen must be a non-negative integer.");
  }
  if (typeof ellipsis !== "string" || containsLoneSurrogate(ellipsis)) {
    throw new TypeError("ellipsis must be a valid string without lone surrogates.");
  }
  if (maxLen === 0 || typeof text !== "string" || text.length === 0) return "";

  const sanitized = sanitizeForDisplay(text, secrets);
  if (sanitized.length <= maxLen) return sanitized;

  const scrubbedEllipsis = sanitizeForDisplay(ellipsis, secrets);
  const ellipsisWasRedacted =
    redactSecrets(ellipsis, secrets) !== ellipsis ||
    redactSecrets(scrubControlChars(ellipsis), secrets) !== scrubControlChars(ellipsis);
  const cleanEllipsis = ellipsisWasRedacted ? "..." : scrubbedEllipsis;
  const effEllipsis = cleanEllipsis.length <= maxLen ? cleanEllipsis : "";

  const cut = computeSafeSliceCut(sanitized, maxLen - effEllipsis.length, effEllipsis.length > 0);
  const combined = sanitized.slice(0, cut) + effEllipsis;

  if (redactSecrets(combined, secrets) === combined) {
    return combined;
  }

  // Fail closed when prefix + ellipsis synthesizes a sensitive span across the boundary.
  if (effEllipsis !== "..." && maxLen >= 3) {
    const fallbackCut = computeSafeSliceCut(sanitized, maxLen - 3, true);
    const fallback = `${sanitized.slice(0, fallbackCut)}...`;
    if (redactSecrets(fallback, secrets) === fallback) {
      return fallback;
    }
  }

  const bareCut = computeSafeSliceCut(sanitized, maxLen, false);
  const bare = sanitized.slice(0, bareCut);
  if (redactSecrets(bare, secrets) === bare) {
    return bare;
  }

  return REDACTED.length <= maxLen ? REDACTED : "";
}
