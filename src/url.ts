import {
  getPaymosCurrencyDecimals,
  isPaymosCurrency,
  PAYMOS_API_BASE_URL,
  PAYMOS_CHECKOUT_ORIGIN,
  PAYMOS_PAY_ORIGIN,
} from "./catalog.js";
import {
  containsAnchoredSecretPrefix,
  containsControlChar,
  containsLoneSurrogate,
  isWellFormedUtf8String,
  toAsciiLowerCase,
} from "./redactor.js";

const MAX_URL_LENGTH = 2_048;
const NON_PRINTABLE_OR_WHITESPACE_RE = /[^\x21-\x7e]/;
const DISALLOWED_API_URL_CHARS_RE = /[\u0000-\u0020\u007f-\uffff\\<>"'`]/;
const INVOICE_ID_RE = /^inv_[A-Za-z0-9][A-Za-z0-9_-]{0,123}$/;
const CHECKOUT_INVOICE_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const PROJECT_ID_RE = /^prj_[A-Za-z0-9][A-Za-z0-9_-]{0,123}$/;
const CHANNEL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const STRICT_CHECKOUT_URL_RE =
  /^https:\/\/(?:(checkout\.paymos\.io)\/(invoice)|(pay\.paymos\.io)\/(i))\/([A-Za-z0-9][A-Za-z0-9_-]{0,127})$/;
const CANONICAL_DECIMAL_RE = /^(?:0|[1-9]\d{0,19})(?:\.(\d{1,18}))?$/;
const SAFE_TABLE_PREFIX_RE = /^[a-z][a-z0-9_]{0,31}$/;
const SAFE_SCHEMA_RE = /^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/;
const PORT_DIGITS_RE = /^[1-9]\d{0,4}$/;

export interface ApiBaseUrlOptions {
  /**
   * Explicitly permits loopback `http://127.0.0.1[:port]` or `http://[::1][:port]`
   * ONLY for automated local mock HTTP tests. Production callers MUST leave this `false`.
   */
  readonly allowLoopbackHttp?: boolean | undefined;
}

export type CheckoutUrlFailureReason =
  | "empty_url"
  | "url_too_long"
  | "invalid_characters"
  | "invalid_scheme"
  | "forbidden_backslash"
  | "forbidden_query"
  | "forbidden_fragment"
  | "forbidden_percent_encoding"
  | "forbidden_traversal"
  | "forbidden_userinfo"
  | "forbidden_port"
  | "forbidden_trailing_dot"
  | "unknown_host"
  | "invalid_path"
  | "invalid_invoice_id"
  | "malformed_url";

export type CheckoutUrlValidationResult =
  | {
      readonly valid: true;
      readonly url: string;
      readonly origin: typeof PAYMOS_CHECKOUT_ORIGIN | typeof PAYMOS_PAY_ORIGIN;
      readonly host: "checkout.paymos.io" | "pay.paymos.io";
      readonly pathPrefix: "/invoice/" | "/i/";
      readonly kind: "canonical" | "short";
      readonly invoiceId: string;
      readonly canonicalUrl: string;
    }
  | {
      readonly valid: false;
      readonly reason: CheckoutUrlFailureReason;
      readonly message: string;
    };

function isValidPort(rawPort: string | undefined): boolean {
  if (rawPort === undefined) return true;
  if (!PORT_DIGITS_RE.test(rawPort)) return false;
  const num = Number(rawPort);
  return Number.isInteger(num) && num >= 1 && num <= 65_535;
}

/**
 * Validates and normalizes the Paymos Merchant API base URL.
 *
 * Locked strictly to `https://api.paymos.io` by default.
 * Only permits literal loopback `http://127.0.0.1[:port]` or `http://[::1][:port]`
 * when `options.allowLoopbackHttp === true` (boolean opt-in).
 */
export function normalizeApiBaseUrl(
  rawUrl: string = PAYMOS_API_BASE_URL,
  options: ApiBaseUrlOptions = {},
): string {
  if (
    typeof rawUrl !== "string" ||
    rawUrl.length === 0 ||
    rawUrl.length > MAX_URL_LENGTH ||
    !isWellFormedUtf8String(rawUrl) ||
    DISALLOWED_API_URL_CHARS_RE.test(rawUrl) ||
    rawUrl.includes("@") ||
    rawUrl.includes("?") ||
    rawUrl.includes("#") ||
    rawUrl.includes("%")
  ) {
    throw new RangeError(`API base URL must be strictly locked to ${PAYMOS_API_BASE_URL}.`);
  }

  if (rawUrl === PAYMOS_API_BASE_URL || rawUrl === `${PAYMOS_API_BASE_URL}/`) {
    return PAYMOS_API_BASE_URL;
  }

  if (options?.allowLoopbackHttp === true) {
    const loopbackMatch = /^http:\/\/(127\.0\.0\.1|\[::1\])(?::(\d{1,5}))?\/?$/.exec(rawUrl);
    if (loopbackMatch && isValidPort(loopbackMatch[2])) {
      const parsed = new URL(rawUrl);
      if (
        parsed.protocol === "http:" &&
        parsed.username === "" &&
        parsed.password === "" &&
        parsed.pathname === "/" &&
        parsed.search === "" &&
        parsed.hash === ""
      ) {
        return parsed.origin;
      }
    }
  }

  throw new RangeError(`API base URL must be strictly locked to ${PAYMOS_API_BASE_URL}.`);
}

/**
 * Strictly validates a Paymos Hosted Checkout URL against the canonical allowlist:
 * - `https://checkout.paymos.io/invoice/{id}`
 * - `https://pay.paymos.io/i/{id}`
 *
 * Rejects non-HTTPS schemes, queries, fragments, percent-encoding, traversal,
 * backslashes, userinfo, explicit ports (including `:443`), trailing host dots,
 * mismatched host/prefix pairs, unknown hosts, control characters, and embedded secrets.
 */
export function validateCheckoutUrl(rawUrl: unknown): CheckoutUrlValidationResult {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    return Object.freeze({
      valid: false,
      reason: "empty_url",
      message: "Hosted Checkout URL must be a non-empty string.",
    });
  }
  if (rawUrl.length > MAX_URL_LENGTH) {
    return Object.freeze({
      valid: false,
      reason: "url_too_long",
      message: "Hosted Checkout URL exceeds maximum allowed length (2048 characters).",
    });
  }
  if (!isWellFormedUtf8String(rawUrl) || NON_PRINTABLE_OR_WHITESPACE_RE.test(rawUrl)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_characters",
      message:
        "Hosted Checkout URL must contain printable ASCII without whitespace or control characters.",
    });
  }
  if (!rawUrl.startsWith("https://")) {
    return Object.freeze({
      valid: false,
      reason: "invalid_scheme",
      message: 'Hosted Checkout URL must start with lowercase "https://".',
    });
  }
  if (rawUrl.includes("\\")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_backslash",
      message: "Hosted Checkout URL must not contain backslashes.",
    });
  }
  if (rawUrl.includes("?")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_query",
      message: 'Hosted Checkout URL must not contain a query string ("?").',
    });
  }
  if (rawUrl.includes("#")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_fragment",
      message: 'Hosted Checkout URL must not contain a fragment ("#").',
    });
  }
  if (rawUrl.includes("%")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_percent_encoding",
      message: 'Hosted Checkout URL must not contain percent-encoded characters ("%").',
    });
  }
  if (rawUrl.includes("..")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_traversal",
      message: 'Hosted Checkout URL must not contain path traversal ("..").',
    });
  }

  const afterScheme = rawUrl.slice("https://".length);
  const slashIdx = afterScheme.indexOf("/");
  if (slashIdx <= 0) {
    return Object.freeze({
      valid: false,
      reason: "invalid_path",
      message: "Hosted Checkout URL must include an allowed path (/invoice/{id} or /i/{id}).",
    });
  }

  const authority = afterScheme.slice(0, slashIdx);
  if (authority.includes("@")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_userinfo",
      message: 'Hosted Checkout URL must not include userinfo ("@").',
    });
  }
  if (authority.includes(":")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_port",
      message: 'Hosted Checkout URL must not specify an explicit port (including ":443").',
    });
  }
  if (authority.endsWith(".")) {
    return Object.freeze({
      valid: false,
      reason: "forbidden_trailing_dot",
      message: 'Hosted Checkout URL hostname must not end with a trailing dot (".").',
    });
  }
  if (authority !== "checkout.paymos.io" && authority !== "pay.paymos.io") {
    return Object.freeze({
      valid: false,
      reason: "unknown_host",
      message:
        "Hosted Checkout URL host is not allowlisted. Allowed hosts are checkout.paymos.io and pay.paymos.io.",
    });
  }

  const match = STRICT_CHECKOUT_URL_RE.exec(rawUrl);
  if (!match) {
    return Object.freeze({
      valid: false,
      reason: "invalid_path",
      message:
        "Hosted Checkout URL must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}.",
    });
  }

  const host = (match[1] ?? match[3]) as "checkout.paymos.io" | "pay.paymos.io";
  const pathPrefix = match[2] ? "/invoice/" : "/i/";
  const invoiceId = match[5]!;

  if (!CHECKOUT_INVOICE_SEGMENT_RE.test(invoiceId) || containsAnchoredSecretPrefix(invoiceId)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_invoice_id",
      message: "Hosted Checkout URL invoice identifier is invalid.",
    });
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return Object.freeze({
      valid: false,
      reason: "malformed_url",
      message: "Hosted Checkout URL could not be parsed.",
    });
  }

  if (
    parsed.protocol !== "https:" ||
    parsed.hostname !== host ||
    parsed.port !== "" ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.search !== "" ||
    parsed.hash !== "" ||
    parsed.pathname !== `${pathPrefix}${invoiceId}` ||
    parsed.href !== rawUrl
  ) {
    return Object.freeze({
      valid: false,
      reason: "malformed_url",
      message: "Hosted Checkout URL did not survive strict canonical URL normalization.",
    });
  }

  const origin = host === "checkout.paymos.io" ? PAYMOS_CHECKOUT_ORIGIN : PAYMOS_PAY_ORIGIN;
  return Object.freeze({
    valid: true,
    url: rawUrl,
    origin,
    host,
    pathPrefix,
    kind: host === "checkout.paymos.io" ? "canonical" : "short",
    invoiceId,
    canonicalUrl: `${PAYMOS_CHECKOUT_ORIGIN}/invoice/${invoiceId}`,
  });
}

export function isValidCheckoutUrl(rawUrl: unknown): rawUrl is string {
  return validateCheckoutUrl(rawUrl).valid;
}

export function assertCheckoutUrl(
  rawUrl: unknown,
  expectedInvoiceId?: string,
): Extract<CheckoutUrlValidationResult, { valid: true }> {
  const result = validateCheckoutUrl(rawUrl);
  if (!result.valid) {
    throw new RangeError(result.message);
  }
  if (expectedInvoiceId !== undefined && result.invoiceId !== expectedInvoiceId) {
    throw new RangeError(
      "Hosted Checkout URL invoice identifier does not match the invoice_id.",
    );
  }
  return result;
}

/** Validates a canonical Paymos invoice identifier (`inv_*`). */
export function validateInvoiceId(rawId: unknown): string {
  if (
    typeof rawId !== "string" ||
    !INVOICE_ID_RE.test(rawId) ||
    containsAnchoredSecretPrefix(rawId)
  ) {
    throw new RangeError('invoice_id must match the canonical "inv_*" format.');
  }
  return rawId;
}

/** Validates a canonical Paymos project identifier (`prj_*`). */
export function validateProjectId(rawId: unknown): string {
  if (
    typeof rawId !== "string" ||
    !PROJECT_ID_RE.test(rawId) ||
    containsAnchoredSecretPrefix(rawId)
  ) {
    throw new RangeError('project_id must match the canonical "prj_*" format.');
  }
  return rawId;
}

/** Validates a Paymos payment channel identifier. */
export function validatePaymentChannelId(rawId: unknown): string {
  if (
    typeof rawId !== "string" ||
    !CHANNEL_ID_RE.test(rawId) ||
    containsAnchoredSecretPrefix(rawId)
  ) {
    throw new RangeError("channel_id must be a valid Paymos identifier.");
  }
  return rawId;
}

/** Validates a merchant `external_order_id` or `external_id` (1..128 chars, no edge whitespace, never `wgt_*`). */
export function validateExternalId(rawId: unknown, fieldName = "external_order_id"): string {
  if (
    typeof rawId !== "string" ||
    rawId.length === 0 ||
    rawId.length > 128 ||
    rawId !== rawId.trim() ||
    containsControlChar(rawId) ||
    containsLoneSurrogate(rawId)
  ) {
    throw new RangeError(
      `${fieldName} must be 1 to 128 characters without leading/trailing whitespace, control characters, or lone surrogates.`,
    );
  }
  if (toAsciiLowerCase(rawId).startsWith("wgt_")) {
    throw new RangeError(`${fieldName} must not start with reserved prefix "wgt_".`);
  }
  return rawId;
}

/**
 * Validates a canonical positive decimal monetary amount string (NEVER a JS float)
 * against the exact minor-unit decimal precision of a supported Paymos currency.
 */
export function validateDecimalAmount(rawAmount: unknown, currency: string): string {
  if (typeof currency !== "string" || !isPaymosCurrency(currency)) {
    throw new RangeError("Unsupported Paymos currency.");
  }
  const maxDecimals = getPaymosCurrencyDecimals(currency);
  if (maxDecimals === undefined) {
    throw new RangeError("Unsupported Paymos currency.");
  }
  if (typeof rawAmount !== "string" || containsControlChar(rawAmount) || containsLoneSurrogate(rawAmount)) {
    throw new RangeError("amount_decimal must be a canonical positive decimal string (never float).");
  }
  const trimmed = rawAmount.trim();
  if (trimmed !== rawAmount) {
    throw new RangeError("amount_decimal must not contain leading or trailing whitespace.");
  }
  const match = CANONICAL_DECIMAL_RE.exec(trimmed);
  if (!match || !/[1-9]/.test(trimmed)) {
    throw new RangeError(
      'amount_decimal must be a canonical positive decimal string without leading zeros (for example "10.50").',
    );
  }
  const fraction = match[1] ?? "";
  if (fraction.length > maxDecimals) {
    throw new RangeError(
      `Currency ${currency} allows at most ${maxDecimals} decimal places.`,
    );
  }
  return trimmed;
}

/**
 * Validates an optional SQL table prefix against strict safe identifier syntax:
 * `""` (no prefix) OR `^[a-z][a-z0-9_]{0,31}$`.
 */
export function validateTablePrefix(prefix: unknown): string {
  if (prefix === undefined || prefix === null || prefix === "") {
    return "";
  }
  if (typeof prefix !== "string" || !SAFE_TABLE_PREFIX_RE.test(prefix)) {
    throw new RangeError(
      "tablePrefix must be empty or match /^[a-z][a-z0-9_]{0,31}$/ (lowercase SQL identifier).",
    );
  }
  return prefix;
}

/** Validates an optional SQL schema name against safe SQL identifier syntax. */
export function validateSchemaName(schema: unknown): string | undefined {
  if (schema === undefined || schema === null || schema === "") {
    return undefined;
  }
  if (typeof schema !== "string" || !SAFE_SCHEMA_RE.test(schema)) {
    throw new RangeError("schema must match /^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/.");
  }
  return schema;
}
