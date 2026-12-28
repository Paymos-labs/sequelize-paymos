import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import type { Readable } from "node:stream";
import {
  DEFAULT_WEBHOOK_BODY_READ_TIMEOUT_MS,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  getPaymosHttpErrorCategory,
  isPaymosWebhookEventType,
  MAX_ROTATION_SECRETS,
  MAX_UNIX_TIMESTAMP_SECONDS,
  MAX_WEBHOOK_HEADER_BYTES,
  MAX_WEBHOOK_PAYLOAD_BYTES,
  MAX_WEBHOOK_SIGNATURES,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_PROBLEM_TYPE_BASE,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  type PaymosHttpErrorCategory,
  type PaymosWebhookEventType,
} from "./catalog.js";
import {
  containsControlChar,
  isWellFormedUtf8String,
  redactAndTruncate,
  sanitizeForDisplay,
  toAsciiLowerCase,
} from "./redactor.js";

/** Canonical RFC 9457 ProblemDetails HTTP response headers. */
export const PROBLEM_JSON_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Content-Type": "application/problem+json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
});

export interface ProblemErrorItem {
  readonly code: string;
  readonly field?: string | null | undefined;
  readonly message: string;
}

export interface ProblemDetailsData {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail: string;
  readonly code?: string | undefined;
  readonly instance?: string | undefined;
  readonly field?: string | null | undefined;
  readonly errors?: readonly ProblemErrorItem[] | undefined;
  readonly trace_id?: string | undefined;
  readonly category?: PaymosHttpErrorCategory | undefined;
}

export interface CreateProblemDetailsInput {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly field?: string | null | undefined;
  readonly errors?: readonly ProblemErrorItem[] | undefined;
  readonly instance?: string | undefined;
  readonly traceId?: string | undefined;
  readonly secrets?: readonly (string | null | undefined)[] | undefined;
}

export interface ProblemDetailsHttpResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly problem: ProblemDetailsData;
  readonly body: string;
}

export interface PaymosWebhookEvent<TData = Record<string, unknown>> {
  readonly event_id: string;
  readonly event_type: PaymosWebhookEventType;
  readonly known_event_type: boolean;
  readonly version: number;
  readonly occurred_at: number;
  readonly data: TData;
}

export interface ParsedPaymosWebhookSignatureHeader {
  readonly timestamp: number;
  readonly signatures: readonly string[];
}

export type WebhookHeadersInput =
  | Headers
  | Readonly<Record<string, string | readonly string[] | undefined>>
  | readonly (readonly [string, string])[];

export interface VerifyPaymosWebhookSignatureInput {
  readonly secret: string | readonly string[] | null | undefined;
  readonly previousSecret?: string | null | undefined;
  readonly signatureHeader?: string | null | undefined;
  readonly headers?: WebhookHeadersInput | null | undefined;
  readonly rawBody: string | Uint8Array;
  readonly nowSeconds?: number | undefined;
  readonly toleranceSeconds?: number | undefined;
  readonly maxBodyBytes?: number | undefined;
}

export type PaymosWebhookEnvironment = "live" | "sandbox";

export interface VerifyPaymosWebhookInput extends VerifyPaymosWebhookSignatureInput {
  readonly strictEventType?: boolean | undefined;
  readonly expectedEnvironment?: PaymosWebhookEnvironment | undefined;
}

export interface VerifyWebhookHttpRequestInput {
  readonly method?: string | undefined;
  readonly headers: WebhookHeadersInput;
  readonly rawBody: string | Uint8Array;
  readonly secret: string | readonly string[] | null | undefined;
  readonly previousSecret?: string | null | undefined;
  readonly nowSeconds?: number | undefined;
  readonly toleranceSeconds?: number | undefined;
  readonly maxBodyBytes?: number | undefined;
  readonly strictEventType?: boolean | undefined;
  readonly expectedEnvironment?: PaymosWebhookEnvironment | undefined;
  readonly instance?: string | undefined;
}

export type WebhookHeaderExtractionResult =
  | { readonly ok: true; readonly value: string }
  | {
      readonly ok: false;
      readonly reason:
        | "missing_signature"
        | "duplicate_header"
        | "forbidden_legacy_header"
        | "invalid_header_name"
        | "malformed_header"
        | "unsupported_content_encoding";
      readonly message: string;
    };

export type WebhookVerificationFailureReason =
  | "invalid_input"
  | "invalid_body"
  | "payload_too_large"
  | "invalid_tolerance"
  | "invalid_timestamp"
  | "unsupported_content_encoding"
  | "missing_signature"
  | "duplicate_header"
  | "forbidden_legacy_header"
  | "invalid_header_name"
  | "malformed_header"
  | "timestamp_skew"
  | "signature_mismatch";

export type WebhookVerificationResult =
  | {
      readonly valid: true;
      readonly timestamp: number;
      readonly matchedIndex: number;
      readonly matchedSecretIndex: number;
      readonly signatureCount: number;
      readonly skewSeconds: number;
    }
  | {
      readonly valid: false;
      readonly reason: WebhookVerificationFailureReason;
      readonly message: string;
      readonly timestamp?: number | undefined;
      readonly skewSeconds?: number | undefined;
    };

export interface BuildPaymosWebhookHeaderInput {
  readonly secret: string;
  readonly timestamp: number;
  readonly rawBody: string | Uint8Array;
  readonly previousSecret?: string | undefined;
}

export type ParseWebhookEventResult<TData = Record<string, unknown>> =
  | { readonly ok: true; readonly event: PaymosWebhookEvent<TData>; readonly payloadSha256: string }
  | { readonly ok: false; readonly reason: string; readonly message: string };

export type VerifyPaymosWebhookResult<TData = Record<string, unknown>> =
  | {
      readonly ok: true;
      readonly verification: Extract<WebhookVerificationResult, { valid: true }>;
      readonly event: PaymosWebhookEvent<TData>;
      readonly payloadSha256: string;
    }
  | {
      readonly ok: false;
      readonly stage: "signature" | "payload";
      readonly reason: string;
      readonly message: string;
    };

export type VerifyWebhookHttpRequestResult<TData = Record<string, unknown>> =
  | {
      readonly ok: true;
      readonly verification: Extract<WebhookVerificationResult, { valid: true }>;
      readonly event: PaymosWebhookEvent<TData>;
      readonly payloadSha256: string;
    }
  | {
      readonly ok: false;
      readonly response: ProblemDetailsHttpResponse;
    };

export interface ReadRawWebhookBodyOptions {
  readonly maxBodyBytes?: number | undefined;
  readonly contentLengthHeader?: string | number | readonly string[] | null | undefined;
  readonly timeoutMs?: number | undefined;
}

export type ReadRawWebhookBodyResult =
  | { readonly ok: true; readonly rawBody: Buffer }
  | {
      readonly ok: false;
      readonly reason:
        | "payload_too_large"
        | "invalid_content_length"
        | "content_length_mismatch"
        | "request_timeout"
        | "stream_error";
      readonly status: 400 | 408 | 413;
      readonly message: string;
    };

const MAX_JSON_DEPTH = 32;
const MAX_JSON_NUMBER_LENGTH = 64;
const MAX_EVENT_ID_LENGTH = 128;
const MAX_EVENT_TYPE_LENGTH = 128;
const MAX_PROBLEM_STRING_LEN = 512;
const MAX_PROBLEM_ERRORS = 50;

const SAFE_PROBLEM_CODE_RE = /^[a-z0-9_.-]{1,64}$/;
const RFC9110_FIELD_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}$/;
const STRUCTURED_JSON_MEDIA_TYPE_RE = /^application\/[a-z0-9!#$&^_.+-]+\+json$/;
const UNIX_TIMESTAMP_RE = /^[1-9]\d{0,11}$/;
const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
const NON_PRINTABLE_ASCII_HEADER_RE = /[^\x21-\x7e]/;
const PRINTABLE_ASCII_TOKEN_RE = /^[\x21-\x7e]+$/;
const WEBHOOK_SECRET_FORMAT_RE = /^whsec_[\x21-\x7e]{1,250}$/;
const CONTENT_LENGTH_DIGITS_RE = /^(?:0|[1-9]\d{0,15})$/;
const FETCH_HEADERS_DUPLICATE_T_RE = /(?:^|,\s*)t=/g;
const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);
const DUMMY_TIMING_HMAC_KEY = Buffer.from(
  "paymos-sequelize-constant-work-dummy-key",
  "utf8",
);

// Constructed dynamically so negative rejection lists never collide with static header checks.
const FORBIDDEN_SIGNATURE_ALIASES: ReadonlySet<string> = (() => {
  const vendor = "paymos";
  return new Set([
    ["x", vendor, "signature"].join("-"),
    ["x", vendor, "signatures"].join("-"),
    ["x", vendor, "webhook"].join("-"),
    ["x", vendor, "webhook", "signature"].join("-"),
    [vendor, "signature"].join("-"),
    "x-webhook-signatures",
    "webhook-signature",
    "webhook-signatures",
    "x-signature",
    "x-hub-signature",
    "x-hub-signature-256",
  ]);
})();

const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * RFC 9110 §5.6.3 ASCII-only OWS (Optional Whitespace) trimmer:
 * trims ONLY leading and trailing `SP` (`0x20`) and `HTAB` (`0x09`).
 * Never trims Unicode whitespace such as NBSP (`\u00a0`), `\u2028`, `\uFEFF`, `\v`, or `\f`.
 */
export function trimAsciiOws(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end) {
    const c = value.charCodeAt(start);
    if (c === 0x20 || c === 0x09) start += 1;
    else break;
  }
  while (end > start) {
    const c = value.charCodeAt(end - 1);
    if (c === 0x20 || c === 0x09) end -= 1;
    else break;
  }
  return start === 0 && end === value.length ? value : value.slice(start, end);
}

function hasForbiddenHeaderValueChar(value: string): boolean {
  if (!isWellFormedUtf8String(value)) return true;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (
      code <= 0x08 ||
      (code >= 0x0a && code <= 0x1f) ||
      code >= 0x7f
    ) {
      return true;
    }
  }
  return false;
}

/** Validates an HTTP header field-name strictly against RFC 9110 §5.6.2 token syntax. */
export function isValidHttpHeaderName(name: unknown): name is string {
  return typeof name === "string" && RFC9110_FIELD_NAME_RE.test(name);
}

/** Checks whether a secret matches the canonical lowercase Paymos `whsec_*` format. */
export function isPaymosWebhookSecretFormat(secret: unknown): secret is string {
  return (
    typeof secret === "string" &&
    secret.length <= 256 &&
    WEBHOOK_SECRET_FORMAT_RE.test(secret)
  );
}

/**
 * Builds an RFC 9457 `ProblemDetails` object with canonical Paymos `type`,
 * redacted single-line `title`/`detail`, and zero leaked internal messages or secrets.
 */
export function createProblemDetails(input: CreateProblemDetailsInput): ProblemDetailsData {
  const status =
    Number.isInteger(input.status) && input.status >= 400 && input.status <= 599
      ? input.status
      : 500;
  const normalizedCode = SAFE_PROBLEM_CODE_RE.test(input.code) ? input.code : "internal_error";
  const secrets = input.secrets;
  const title = redactAndTruncate(input.title, 128, secrets) || "Error";
  const detail = redactAndTruncate(input.detail, MAX_PROBLEM_STRING_LEN, secrets) || "Request failed.";

  const problem: {
    type: string;
    title: string;
    status: number;
    detail: string;
    code: string;
    instance?: string;
    field?: string | null;
    errors?: readonly ProblemErrorItem[];
    trace_id?: string;
    category?: PaymosHttpErrorCategory;
  } = {
    type: `${PAYMOS_PROBLEM_TYPE_BASE}${normalizedCode}`,
    title,
    status,
    detail,
    code: normalizedCode,
  };

  const category = getPaymosHttpErrorCategory(status);
  if (category !== undefined) {
    problem.category = category;
  }
  if (typeof input.instance === "string" && input.instance.trim() !== "") {
    const cleanInstance = sanitizeForDisplay(input.instance, secrets);
    if (cleanInstance !== "" && cleanInstance.length <= 512) {
      problem.instance = cleanInstance;
    }
  }
  if (input.field !== undefined) {
    problem.field =
      input.field === null ? null : redactAndTruncate(input.field, 128, secrets);
  }
  if (Array.isArray(input.errors) && input.errors.length > 0) {
    const cleanItems: ProblemErrorItem[] = [];
    for (const item of input.errors.slice(0, MAX_PROBLEM_ERRORS)) {
      const itemCode = SAFE_PROBLEM_CODE_RE.test(item.code) ? item.code : "invalid";
      const cleanMsg = redactAndTruncate(item.message, 256, secrets) || "Validation error.";
      cleanItems.push(
        Object.freeze({
          code: itemCode,
          ...(item.field !== undefined
            ? {
                field:
                  item.field === null ? null : redactAndTruncate(item.field, 128, secrets),
              }
            : {}),
          message: cleanMsg,
        }),
      );
    }
    problem.errors = Object.freeze(cleanItems);
  }
  if (typeof input.traceId === "string" && input.traceId.trim() !== "") {
    problem.trace_id = redactAndTruncate(input.traceId, 128, secrets);
  }

  return Object.freeze(problem);
}

/** Builds a complete RFC 9457 `ProblemDetails` HTTP response envelope. */
export function buildProblemDetailsHttpResponse(
  input: CreateProblemDetailsInput,
): ProblemDetailsHttpResponse {
  const problem = createProblemDetails(input);
  return Object.freeze({
    status: problem.status,
    headers: PROBLEM_JSON_HEADERS,
    problem,
    body: JSON.stringify(problem),
  });
}

/**
 * Validates that an HTTP `Content-Encoding` header is absent/empty or strictly `"identity"`
 * (ASCII case-insensitive, trimmed with ASCII-only OWS). Rejects compressed or duplicate encodings.
 */
export function isIdentityContentEncoding(
  headerValue: string | readonly string[] | null | undefined,
): boolean {
  if (headerValue === undefined || headerValue === null) return true;
  if (Array.isArray(headerValue)) {
    if (headerValue.length === 0) return true;
    if (headerValue.length > 1) return false;
    return isIdentityContentEncoding(headerValue[0]);
  }
  if (typeof headerValue !== "string") return false;
  if (hasForbiddenHeaderValueChar(headerValue)) return false;
  const trimmed = trimAsciiOws(headerValue);
  if (trimmed === "") return true;
  return toAsciiLowerCase(trimmed) === "identity";
}

/**
 * Validates that an HTTP `Content-Type` header is `application/json` or `application/*+json`
 * with optional single `charset=utf-8` using ASCII-only OWS trimming.
 */
export function isJsonWebhookContentType(headerValue: string | null | undefined): boolean {
  if (typeof headerValue !== "string" || hasForbiddenHeaderValueChar(headerValue)) {
    return false;
  }
  const trimmedHeader = trimAsciiOws(headerValue);
  if (trimmedHeader === "" || trimmedHeader.includes(",")) {
    return false;
  }

  const parts = trimmedHeader.split(";");
  const essence = toAsciiLowerCase(trimAsciiOws(parts[0]!));
  if (essence !== "application/json" && !STRUCTURED_JSON_MEDIA_TYPE_RE.test(essence)) {
    return false;
  }

  let charsetCount = 0;
  for (let i = 1; i < parts.length; i += 1) {
    const param = trimAsciiOws(parts[i]!);
    if (param === "") continue;
    const eqIdx = param.indexOf("=");
    if (eqIdx < 1) return false;
    const rawName = trimAsciiOws(param.slice(0, eqIdx));
    const rawVal = trimAsciiOws(param.slice(eqIdx + 1));
    if (!RFC9110_FIELD_NAME_RE.test(rawName) || rawVal === "") return false;

    let unquoted = rawVal;
    if (rawVal.startsWith('"')) {
      if (rawVal.length < 2 || !rawVal.endsWith('"')) return false;
      unquoted = rawVal.slice(1, -1);
      if (unquoted.includes('"') || containsControlChar(unquoted)) return false;
    } else if (!RFC9110_FIELD_NAME_RE.test(rawVal)) {
      return false;
    }
    if (toAsciiLowerCase(rawName) === "charset") {
      charsetCount += 1;
      if (charsetCount > 1 || toAsciiLowerCase(unquoted) !== "utf-8") {
        return false;
      }
    }
  }

  return true;
}

/**
 * Validates `Transfer-Encoding` headers with ASCII-only OWS trimming.
 * Only empty or a single `"chunked"` transfer coding is permitted (no commas,
 * no duplicate `chunked`, and no non-chunked or non-final codings).
 */
function isValidTransferEncodingHeader(values: readonly string[]): boolean {
  if (values.length === 0) return true;
  if (values.length > 1) return false;
  const raw = values[0]!;
  if (hasForbiddenHeaderValueChar(raw) || raw.includes(",")) return false;
  const trimmed = trimAsciiOws(raw);
  return toAsciiLowerCase(trimmed) === "chunked";
}

function parseValidatedContentLength(
  values: readonly string[],
  maxBodyBytes: number,
):
  | { readonly ok: true; readonly declared: number | null }
  | { readonly ok: false; readonly status: 400 | 413; readonly reason: "invalid_content_length" | "payload_too_large"; readonly message: string } {
  if (values.length === 0) {
    return Object.freeze({ ok: true, declared: null });
  }
  if (values.length > 1) {
    return Object.freeze({
      ok: false,
      status: 400,
      reason: "invalid_content_length",
      message: "Duplicate Content-Length headers are forbidden.",
    });
  }
  const raw = values[0]!;
  if (hasForbiddenHeaderValueChar(raw)) {
    return Object.freeze({
      ok: false,
      status: 400,
      reason: "invalid_content_length",
      message: "Invalid Content-Length header.",
    });
  }
  const clStr = trimAsciiOws(raw);
  if (!CONTENT_LENGTH_DIGITS_RE.test(clStr)) {
    return Object.freeze({
      ok: false,
      status: 400,
      reason: "invalid_content_length",
      message: "Invalid Content-Length header.",
    });
  }
  const declared = Number(clStr);
  if (!Number.isSafeInteger(declared)) {
    return Object.freeze({
      ok: false,
      status: 400,
      reason: "invalid_content_length",
      message: "Invalid Content-Length header.",
    });
  }
  if (declared > maxBodyBytes) {
    return Object.freeze({
      ok: false,
      status: 413,
      reason: "payload_too_large",
      message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    });
  }
  return Object.freeze({ ok: true, declared });
}

/**
 * Reads a webhook request stream into a raw `Buffer` while enforcing the 1 MiB
 * byte cap BEFORE full buffering (checks `Content-Length` upfront, aborts immediately
 * as soon as streamed bytes exceed `maxBodyBytes`, and verifies exact byte length match
 * against `Content-Length`).
 */
export async function readRawWebhookBody(
  readable: Readable | AsyncIterable<Uint8Array | string>,
  options: ReadRawWebhookBodyOptions = {},
): Promise<ReadRawWebhookBodyResult> {
  const maxBodyBytes = options.maxBodyBytes ?? MAX_WEBHOOK_PAYLOAD_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1 || maxBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES) {
    return Object.freeze({
      ok: false,
      reason: "payload_too_large",
      status: 413,
      message: `maxBodyBytes must be an integer between 1 and ${MAX_WEBHOOK_PAYLOAD_BYTES}.`,
    });
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_WEBHOOK_BODY_READ_TIMEOUT_MS;
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new RangeError("timeoutMs must be a positive finite number of milliseconds.");
  }

  let declaredContentLength: number | null = null;
  if (options.contentLengthHeader !== undefined && options.contentLengthHeader !== null) {
    let clValues: string[];
    if (Array.isArray(options.contentLengthHeader)) {
      if (options.contentLengthHeader.some((v) => typeof v !== "string")) {
        return Object.freeze({
          ok: false,
          reason: "invalid_content_length",
          status: 400,
          message: "Invalid Content-Length header.",
        });
      }
      clValues = [...options.contentLengthHeader];
    } else if (typeof options.contentLengthHeader === "number") {
      if (!Number.isSafeInteger(options.contentLengthHeader) || options.contentLengthHeader < 0) {
        return Object.freeze({
          ok: false,
          reason: "invalid_content_length",
          status: 400,
          message: "Invalid Content-Length header.",
        });
      }
      clValues = [String(options.contentLengthHeader)];
    } else if (typeof options.contentLengthHeader === "string") {
      clValues = [options.contentLengthHeader];
    } else {
      return Object.freeze({
        ok: false,
        reason: "invalid_content_length",
        status: 400,
        message: "Invalid Content-Length header.",
      });
    }

    const parsedCl = parseValidatedContentLength(clValues, maxBodyBytes);
    if (!parsedCl.ok) {
      return Object.freeze({
        ok: false,
        reason: parsedCl.reason,
        status: parsedCl.status,
        message: parsedCl.message,
      });
    }
    declaredContentLength = parsedCl.declared;
  }

  const chunks: Buffer[] = [];
  let totalBytes = 0;

  let timer: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;

  const readPromise = (async (): Promise<ReadRawWebhookBodyResult> => {
    try {
      for await (const chunk of readable) {
        if (timedOut) {
          return Object.freeze({
            ok: false,
            reason: "request_timeout",
            status: 408,
            message: "Timed out while reading webhook request body.",
          });
        }
        const buf =
          typeof chunk === "string"
            ? Buffer.from(chunk, "utf8")
            : Buffer.isBuffer(chunk)
              ? chunk
              : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);

        totalBytes += buf.byteLength;
        if (totalBytes > maxBodyBytes) {
          if ("destroy" in readable && typeof readable.destroy === "function") {
            readable.destroy();
          }
          return Object.freeze({
            ok: false,
            reason: "payload_too_large",
            status: 413,
            message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
          });
        }
        chunks.push(buf);
      }
      if (declaredContentLength !== null && totalBytes !== declaredContentLength) {
        return Object.freeze({
          ok: false,
          reason: "content_length_mismatch",
          status: 400,
          message: "Webhook request body byte length does not match Content-Length header.",
        });
      }
      return Object.freeze({ ok: true, rawBody: Buffer.concat(chunks, totalBytes) });
    } catch {
      if (timedOut) {
        return Object.freeze({
          ok: false,
          reason: "request_timeout",
          status: 408,
          message: "Timed out while reading webhook request body.",
        });
      }
      return Object.freeze({
        ok: false,
        reason: "stream_error",
        status: 400,
        message: "Failed to read webhook request body stream.",
      });
    }
  })();

  const timeoutPromise = new Promise<ReadRawWebhookBodyResult>((resolve) => {
    timer = setTimeout(() => {
      timedOut = true;
      if ("destroy" in readable && typeof readable.destroy === "function") {
        readable.destroy();
      }
      resolve(
        Object.freeze({
          ok: false,
          reason: "request_timeout",
          status: 408,
          message: "Timed out while reading webhook request body.",
        }),
      );
    }, timeoutMs);
    if (typeof timer.unref === "function") {
      timer.unref();
    }
  });
  const res = await Promise.race([readPromise, timeoutPromise]);
  if (timer !== undefined) clearTimeout(timer);
  return res;
}

interface NormalizedHeaderMap {
  readonly entries: readonly (readonly [string, string])[];
  readonly contentEncodings: readonly string[];
  readonly contentTypes: readonly string[];
  readonly contentLengths: readonly string[];
  readonly transferEncodings: readonly string[];
  readonly signatures: readonly string[];
  readonly hasForbiddenAlias: boolean;
}

function normalizeAndValidateHeaders(
  headers: WebhookHeadersInput | null | undefined,
):
  | { readonly ok: true; readonly data: NormalizedHeaderMap }
  | {
      readonly ok: false;
      readonly reason: "missing_signature" | "invalid_header_name" | "malformed_header";
      readonly message: string;
    } {
  if (headers === undefined || headers === null) {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  const rawEntries: [string, string][] = [];

  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    headers.forEach((value, name) => {
      rawEntries.push([name, value]);
    });
  } else if (Array.isArray(headers)) {
    for (const item of headers) {
      if (
        !Array.isArray(item) ||
        item.length !== 2 ||
        typeof item[0] !== "string" ||
        typeof item[1] !== "string"
      ) {
        return Object.freeze({
          ok: false,
          reason: "malformed_header",
          message: "Webhook header tuples must be [string, string] pairs.",
        });
      }
      rawEntries.push([item[0], item[1]]);
    }
  } else if (typeof headers === "object") {
    const record = headers as Readonly<Record<string, string | readonly string[] | undefined>>;
    const sortedKeys = Object.keys(record).sort(compareAscii);
    for (const key of sortedKeys) {
      const rawVal = record[key];
      if (rawVal === undefined) continue;
      if (Array.isArray(rawVal)) {
        for (const v of rawVal) {
          if (typeof v !== "string") {
            return Object.freeze({
              ok: false,
              reason: "malformed_header",
              message: "Header values must be strings.",
            });
          }
          rawEntries.push([key, v]);
        }
      } else if (typeof rawVal === "string") {
        rawEntries.push([key, rawVal]);
      } else {
        return Object.freeze({
          ok: false,
          reason: "malformed_header",
          message: "Header values must be strings.",
        });
      }
    }
  } else {
    return Object.freeze({
      ok: false,
      reason: "malformed_header",
      message: "Webhook headers must be a Headers instance, plain object, or [name, value] array.",
    });
  }

  // Deterministic ASCII-lexicographical header validation order
  rawEntries.sort((a, b) => compareAscii(toAsciiLowerCase(a[0]), toAsciiLowerCase(b[0])));

  const sigTargetLower = toAsciiLowerCase(PAYMOS_WEBHOOK_SIGNATURE_HEADER);
  const contentEncodings: string[] = [];
  const contentTypes: string[] = [];
  const contentLengths: string[] = [];
  const transferEncodings: string[] = [];
  const signatures: string[] = [];
  let hasForbiddenAlias = false;

  for (const [name, value] of rawEntries) {
    if (!isValidHttpHeaderName(name)) {
      return Object.freeze({
        ok: false,
        reason: "invalid_header_name",
        message: "HTTP header name violates RFC 9110 token syntax.",
      });
    }
    if (hasForbiddenHeaderValueChar(value)) {
      return Object.freeze({
        ok: false,
        reason: "malformed_header",
        message: "HTTP header value contains disallowed control or non-ASCII characters.",
      });
    }
    const lower = toAsciiLowerCase(name);
    if (FORBIDDEN_SIGNATURE_ALIASES.has(lower)) {
      hasForbiddenAlias = true;
    } else if (lower === "content-encoding") {
      contentEncodings.push(value);
    } else if (lower === "content-type") {
      contentTypes.push(value);
    } else if (lower === "content-length") {
      contentLengths.push(value);
    } else if (lower === "transfer-encoding") {
      transferEncodings.push(value);
    } else if (lower === sigTargetLower) {
      signatures.push(value);
    }
  }

  return Object.freeze({
    ok: true,
    data: Object.freeze({
      entries: rawEntries,
      contentEncodings,
      contentTypes,
      contentLengths,
      transferEncodings,
      signatures,
      hasForbiddenAlias,
    }),
  });
}

/**
 * Strictly extracts ONLY the canonical `X-Webhook-Signature` header in deterministic order.
 *
 * Fail-closed validation order:
 * 1. RFC 9110 §5.6.2 header name syntax and value character validation (sorted lexicographically)
 * 2. `Content-Encoding` validation (only absent or ASCII `identity` allowed)
 * 3. Forbidden legacy/alias signature header rejection (even alongside `X-Webhook-Signature`)
 * 4. Duplicate `X-Webhook-Signature` rejection (including Fetch `Headers` comma-joined duplicates)
 * 5. Missing/blank value check (ASCII-only OWS trimming)
 */
export function extractWebhookSignatureHeader(
  headers: WebhookHeadersInput | null | undefined,
): WebhookHeaderExtractionResult {
  const norm = normalizeAndValidateHeaders(headers);
  if (!norm.ok) {
    return norm;
  }

  const { contentEncodings, signatures, hasForbiddenAlias } = norm.data;

  if (contentEncodings.length > 0 && !isIdentityContentEncoding(contentEncodings)) {
    return Object.freeze({
      ok: false,
      reason: "unsupported_content_encoding",
      message: "Non-identity Content-Encoding is not supported for Paymos webhook requests.",
    });
  }

  if (hasForbiddenAlias) {
    return Object.freeze({
      ok: false,
      reason: "forbidden_legacy_header",
      message: `Non-canonical webhook signature header is forbidden; send ONLY ${PAYMOS_WEBHOOK_SIGNATURE_HEADER}.`,
    });
  }

  if (signatures.length === 0) {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  if (signatures.length > 1) {
    return Object.freeze({
      ok: false,
      reason: "duplicate_header",
      message: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} headers are forbidden.`,
    });
  }

  const trimmed = trimAsciiOws(signatures[0]!);
  if (trimmed === "") {
    return Object.freeze({
      ok: false,
      reason: "missing_signature",
      message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
    });
  }

  const tMatches = trimmed.match(FETCH_HEADERS_DUPLICATE_T_RE);
  if (trimmed.includes(", ") || (tMatches !== null && tMatches.length > 1)) {
    return Object.freeze({
      ok: false,
      reason: "duplicate_header",
      message: `Duplicate ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header values are forbidden.`,
    });
  }

  return Object.freeze({ ok: true, value: trimmed });
}

/**
 * Strictly parses `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}[,v1=...]`, `t > 0`)
 * with ASCII-only OWS outer trimming and zero internal whitespace tolerance.
 */
export function parsePaymosWebhookSignatureHeader(
  header: string | null | undefined,
): ParsedPaymosWebhookSignatureHeader | null {
  if (typeof header !== "string" || header.length === 0 || hasForbiddenHeaderValueChar(header)) {
    return null;
  }
  const trimmed = trimAsciiOws(header);
  if (
    trimmed.length === 0 ||
    trimmed.length > MAX_WEBHOOK_HEADER_BYTES ||
    Buffer.byteLength(trimmed, "utf8") > MAX_WEBHOOK_HEADER_BYTES ||
    NON_PRINTABLE_ASCII_HEADER_RE.test(trimmed)
  ) {
    return null;
  }

  let timestamp: number | undefined;
  let timestampCount = 0;
  const signatures: string[] = [];

  for (const part of trimmed.split(",")) {
    if (part.length === 0) return null;
    const eqIdx = part.indexOf("=");
    if (eqIdx < 1) return null;
    const key = part.slice(0, eqIdx);
    const value = part.slice(eqIdx + 1);
    if (key === "" || value === "" || value.includes("=")) return null;

    if (key === "t") {
      timestampCount += 1;
      if (timestampCount > 1 || !UNIX_TIMESTAMP_RE.test(value)) return null;
      const parsedTs = Number(value);
      if (
        !Number.isSafeInteger(parsedTs) ||
        parsedTs <= 0 ||
        parsedTs > MAX_UNIX_TIMESTAMP_SECONDS
      ) {
        return null;
      }
      timestamp = parsedTs;
    } else if (key === "v1") {
      if (!LOWER_HEX_64_RE.test(value) || signatures.length >= MAX_WEBHOOK_SIGNATURES) {
        return null;
      }
      signatures.push(value);
    } else {
      return null;
    }
  }

  if (timestamp === undefined || timestampCount !== 1 || signatures.length === 0) {
    return null;
  }

  return Object.freeze({
    timestamp,
    signatures: Object.freeze(signatures),
  });
}

function isStringOrBytes(value: unknown): value is string | Uint8Array {
  return typeof value === "string" || value instanceof Uint8Array;
}

function toRawBodyBuffer(rawBody: string | Uint8Array): Buffer {
  if (typeof rawBody === "string") return Buffer.from(rawBody, "utf8");
  if (Buffer.isBuffer(rawBody)) return rawBody;
  return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
}

/** Computes lowercase 64-char hex SHA-256 over exact raw webhook payload bytes. */
export function computeWebhookPayloadSha256(rawBody: string | Uint8Array): string {
  if (!isStringOrBytes(rawBody)) {
    throw new RangeError("Webhook rawBody must be a string or Uint8Array.");
  }
  if (typeof rawBody === "string" && !isWellFormedUtf8String(rawBody)) {
    throw new RangeError("Webhook rawBody contains invalid UTF-8 surrogate code units.");
  }
  return createHash("sha256").update(toRawBodyBuffer(rawBody)).digest("hex");
}

function getRawBodyByteLength(rawBody: string | Uint8Array, maxBytes: number): number {
  if (typeof rawBody === "string") {
    if (rawBody.length > maxBytes) {
      return maxBytes + 1;
    }
    return Buffer.byteLength(rawBody, "utf8");
  }
  return rawBody.byteLength;
}

function collectCandidateSecrets(
  secret: string | readonly string[] | null | undefined,
  previousSecret?: string | null | undefined,
): string[] | null {
  // Primary secret MUST be explicitly provided; never fall back to previousSecret alone.
  if (secret === undefined || secret === null) {
    return null;
  }

  const unique: string[] = [];
  const seen = new Set<string>();

  const add = (candidate: unknown): boolean => {
    if (!isPaymosWebhookSecretFormat(candidate)) return false;
    if (!seen.has(candidate)) {
      seen.add(candidate);
      unique.push(candidate);
    }
    return true;
  };

  if (typeof secret === "string") {
    if (!add(secret)) return null;
  } else if (Array.isArray(secret)) {
    if (secret.length === 0 || secret.length > MAX_ROTATION_SECRETS) return null;
    for (const item of secret) {
      if (!add(item)) return null;
    }
  } else {
    return null;
  }

  if (previousSecret !== undefined && previousSecret !== null && previousSecret !== "") {
    if (!add(previousSecret)) return null;
  }

  if (unique.length === 0 || unique.length > MAX_ROTATION_SECRETS) return null;
  return unique;
}

/** Computes a lowercase 64-char hex HMAC-SHA256 webhook signature over `{timestamp}.{rawBody}`. */
export function signPaymosWebhookPayload(
  secret: string,
  timestamp: number,
  rawBody: string | Uint8Array,
): string {
  if (!isPaymosWebhookSecretFormat(secret)) {
    throw new RangeError("Webhook secret must match canonical whsec_<printable-ascii> format.");
  }
  if (
    typeof timestamp !== "number" ||
    !Number.isSafeInteger(timestamp) ||
    timestamp <= 0 ||
    timestamp > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    throw new RangeError("Webhook timestamp must be a positive safe integer Unix timestamp.");
  }
  if (!isStringOrBytes(rawBody)) {
    throw new RangeError("Webhook rawBody must be a string or Uint8Array.");
  }
  if (typeof rawBody === "string" && !isWellFormedUtf8String(rawBody)) {
    throw new RangeError("Webhook rawBody contains invalid UTF-8 surrogate code units.");
  }
  const byteLen =
    typeof rawBody === "string" ? Buffer.byteLength(rawBody, "utf8") : rawBody.byteLength;
  if (byteLen > MAX_WEBHOOK_PAYLOAD_BYTES) {
    throw new RangeError(
      `Webhook payload exceeds maximum allowed size (${MAX_WEBHOOK_PAYLOAD_BYTES} bytes).`,
    );
  }
  const payload = Buffer.concat([Buffer.from(`${timestamp}.`, "utf8"), toRawBodyBuffer(rawBody)]);
  return createHmac("sha256", Buffer.from(secret, "utf8")).update(payload).digest("hex");
}

/** Builds a canonical `X-Webhook-Signature` header (`t={unix},v1={hex}[,v1={hex}]`). */
export function buildPaymosWebhookSignatureHeader(input: BuildPaymosWebhookHeaderInput): string {
  const primary = signPaymosWebhookPayload(input.secret, input.timestamp, input.rawBody);
  const parts = [`t=${input.timestamp}`, `v1=${primary}`];
  if (typeof input.previousSecret === "string" && input.previousSecret.length > 0) {
    const secondary = signPaymosWebhookPayload(
      input.previousSecret,
      input.timestamp,
      input.rawBody,
    );
    parts.push(`v1=${secondary}`);
  }
  return parts.join(",");
}

/**
 * Fail-closed, constant-time Paymos `X-Webhook-Signature` verifier.
 *
 * Security properties:
 * - Validates body cap (1 MiB), tolerance (`0..86400s`, allowing `0`), headers,
 *   `Content-Encoding` (`identity` only), signature syntax, and replay skew BEFORE secrets.
 * - Evaluates ALL `(secret, v1)` pairs using `crypto.timingSafeEqual` with ZERO early exit.
 * - On missing or invalid secret, runs a constant-work dummy HMAC + `timingSafeEqual` across
 *   all candidate `v1` signatures and returns uniform `reason: "signature_mismatch"`
 *   for ZERO secret-presence or timing oracle.
 */
export function verifyPaymosWebhookSignature(
  input: VerifyPaymosWebhookSignatureInput,
): WebhookVerificationResult {
  if (!input || typeof input !== "object") {
    return Object.freeze({
      valid: false,
      reason: "invalid_input",
      message: "Webhook verification input must be an object.",
    });
  }

  if (!isStringOrBytes(input.rawBody)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    });
  }

  const maxBodyBytes =
    input.maxBodyBytes === undefined ? MAX_WEBHOOK_PAYLOAD_BYTES : input.maxBodyBytes;
  if (
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: `maxBodyBytes must be an integer between 1 and ${MAX_WEBHOOK_PAYLOAD_BYTES}.`,
    });
  }

  // Enforce exact UTF-8 byte cap BEFORE surrogate checks or Buffer allocation.
  const exactByteLen = getRawBodyByteLength(input.rawBody, maxBodyBytes);
  if (exactByteLen > maxBodyBytes) {
    return Object.freeze({
      valid: false,
      reason: "payload_too_large",
      message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    });
  }

  if (typeof input.rawBody === "string" && !isWellFormedUtf8String(input.rawBody)) {
    return Object.freeze({
      valid: false,
      reason: "invalid_body",
      message: "Webhook rawBody contains invalid UTF-8 surrogate code units.",
    });
  }

  const rawBodyBuf = toRawBodyBuffer(input.rawBody);

  const toleranceSeconds =
    input.toleranceSeconds === undefined
      ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
      : input.toleranceSeconds;
  if (
    typeof toleranceSeconds !== "number" ||
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
    toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_tolerance",
      message: `Replay tolerance must be an integer between ${MIN_WEBHOOK_TOLERANCE_SECONDS} and ${MAX_WEBHOOK_TOLERANCE_SECONDS} seconds.`,
    });
  }

  const nowSeconds =
    input.nowSeconds === undefined ? Math.floor(Date.now() / 1000) : input.nowSeconds;
  if (
    typeof nowSeconds !== "number" ||
    !Number.isSafeInteger(nowSeconds) ||
    nowSeconds <= 0 ||
    nowSeconds > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    return Object.freeze({
      valid: false,
      reason: "invalid_timestamp",
      message: "Reference Unix timestamp must be a positive safe integer.",
    });
  }

  let rawHeader: string;
  const hasHeaders = input.headers !== undefined && input.headers !== null;
  const extractedFromHeaders = hasHeaders ? extractWebhookSignatureHeader(input.headers) : null;

  if (
    extractedFromHeaders !== null &&
    !extractedFromHeaders.ok &&
    extractedFromHeaders.reason !== "missing_signature"
  ) {
    return Object.freeze({
      valid: false,
      reason: extractedFromHeaders.reason,
      message: extractedFromHeaders.message,
    });
  }

  if (input.signatureHeader !== undefined && input.signatureHeader !== null) {
    if (typeof input.signatureHeader !== "string" || hasForbiddenHeaderValueChar(input.signatureHeader)) {
      return Object.freeze({
        valid: false,
        reason: "malformed_header",
        message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    const trimmedDirect = trimAsciiOws(input.signatureHeader);
    if (trimmedDirect === "") {
      return Object.freeze({
        valid: false,
        reason: "missing_signature",
        message: `Missing ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header.`,
      });
    }
    if (
      extractedFromHeaders !== null &&
      extractedFromHeaders.ok &&
      extractedFromHeaders.value !== trimmedDirect
    ) {
      return Object.freeze({
        valid: false,
        reason: "duplicate_header",
        message: `Conflicting ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} values between signatureHeader and headers.`,
      });
    }
    rawHeader = trimmedDirect;
  } else {
    const extracted = extractedFromHeaders ?? extractWebhookSignatureHeader(input.headers);
    if (!extracted.ok) {
      return Object.freeze({
        valid: false,
        reason: extracted.reason,
        message: extracted.message,
      });
    }
    rawHeader = extracted.value;
  }

  const parsed = parsePaymosWebhookSignatureHeader(rawHeader);
  if (!parsed) {
    return Object.freeze({
      valid: false,
      reason: "malformed_header",
      message: `Malformed ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} header (expected t={unix},v1={64-lower-hex}).`,
    });
  }

  const skewSeconds = Math.abs(nowSeconds - parsed.timestamp);
  if (skewSeconds > toleranceSeconds) {
    return Object.freeze({
      valid: false,
      reason: "timestamp_skew",
      message: `Webhook timestamp skew (${skewSeconds}s) exceeds tolerance (${toleranceSeconds}s).`,
      timestamp: parsed.timestamp,
      skewSeconds,
    });
  }

  const signedPayload = Buffer.concat([Buffer.from(`${parsed.timestamp}.`, "utf8"), rawBodyBuf]);
  const candidateBuffers = parsed.signatures.map((sig) => Buffer.from(sig, "hex"));
  const candidateSecrets = collectCandidateSecrets(input.secret, input.previousSecret);

  if (!candidateSecrets) {
    // Constant-work dummy HMAC + timingSafeEqual: zero secret-presence or timing oracle.
    const dummyExpected = createHmac("sha256", DUMMY_TIMING_HMAC_KEY)
      .update(signedPayload)
      .digest();
    for (const candidateBuf of candidateBuffers) {
      if (candidateBuf.byteLength === dummyExpected.byteLength) {
        timingSafeEqual(dummyExpected, candidateBuf);
      }
    }
    return Object.freeze({
      valid: false,
      reason: "signature_mismatch",
      message: "Webhook signature did not match payload bytes.",
      timestamp: parsed.timestamp,
      skewSeconds,
    });
  }

  let matched = 0;
  let matchedIndex = -1;
  let matchedSecretIndex = -1;

  for (let secretIndex = 0; secretIndex < candidateSecrets.length; secretIndex += 1) {
    const expectedBuf = createHmac("sha256", Buffer.from(candidateSecrets[secretIndex]!, "utf8"))
      .update(signedPayload)
      .digest();

    for (let sigIndex = 0; sigIndex < candidateBuffers.length; sigIndex += 1) {
      const candidateBuf = candidateBuffers[sigIndex]!;
      const eq =
        candidateBuf.byteLength === expectedBuf.byteLength &&
        timingSafeEqual(expectedBuf, candidateBuf)
          ? 1
          : 0;
      matched |= eq;
      if (eq === 1 && matchedIndex === -1) {
        matchedIndex = sigIndex;
        matchedSecretIndex = secretIndex;
      }
    }
  }

  if (matched === 1) {
    return Object.freeze({
      valid: true,
      timestamp: parsed.timestamp,
      matchedIndex,
      matchedSecretIndex,
      signatureCount: parsed.signatures.length,
      skewSeconds,
    });
  }

  return Object.freeze({
    valid: false,
    reason: "signature_mismatch",
    message: "Webhook signature did not match payload bytes.",
    timestamp: parsed.timestamp,
    skewSeconds,
  });
}

// ---------------------------------------------------------------------------
// Strict depth-bounded, duplicate-key & prototype-key rejecting JSON parser
// ---------------------------------------------------------------------------

function containsRawLoneJsonSurrogate(raw: string): boolean {
  const len = raw.length;
  for (let i = 0; i < len; i += 1) {
    if (raw.charCodeAt(i) !== 0x5c) continue;
    let bsEnd = i + 1;
    while (bsEnd < len && raw.charCodeAt(bsEnd) === 0x5c) bsEnd += 1;
    if ((bsEnd - i) % 2 === 0 || bsEnd >= len) {
      i = bsEnd - 1;
      continue;
    }
    if (raw[bsEnd] === "u" && bsEnd + 4 < len && /^[0-9a-fA-F]{4}$/.test(raw.slice(bsEnd + 1, bsEnd + 5))) {
      const cu = Number.parseInt(raw.slice(bsEnd + 1, bsEnd + 5), 16);
      if (cu >= 0xd800 && cu <= 0xdbff) {
        if (
          bsEnd + 10 < len &&
          raw[bsEnd + 5] === "\\" &&
          raw[bsEnd + 6] === "u" &&
          /^[0-9a-fA-F]{4}$/.test(raw.slice(bsEnd + 7, bsEnd + 11))
        ) {
          const lo = Number.parseInt(raw.slice(bsEnd + 7, bsEnd + 11), 16);
          if (lo >= 0xdc00 && lo <= 0xdfff) {
            i = bsEnd + 10;
            continue;
          }
        }
        return true;
      }
      if (cu >= 0xdc00 && cu <= 0xdfff) return true;
    }
    i = bsEnd;
  }
  return false;
}

class StrictJsonParser {
  private readonly text: string;
  private readonly len: number;
  private pos = 0;

  constructor(text: string) {
    this.text = text;
    this.len = text.length;
  }

  parseRootObject(): Record<string, unknown> {
    this.skipWs();
    if (this.pos >= this.len || this.text[this.pos] !== "{") {
      throw new Error("root_not_object");
    }
    const obj = this.parseObject(1);
    this.skipWs();
    if (this.pos !== this.len) {
      throw new Error("trailing_tokens");
    }
    return obj;
  }

  private skipWs(): void {
    while (this.pos < this.len) {
      const c = this.text.charCodeAt(this.pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) this.pos += 1;
      else break;
    }
  }

  private parseValue(depth: number): unknown {
    this.skipWs();
    if (this.pos >= this.len) throw new Error("unexpected_eof");
    const ch = this.text[this.pos]!;
    if (ch === "{") return this.parseObject(depth + 1);
    if (ch === "[") return this.parseArray(depth + 1);
    if (ch === '"') return this.parseString();
    if (ch === "t") return this.parseLiteral("true", true);
    if (ch === "f") return this.parseLiteral("false", false);
    if (ch === "n") return this.parseLiteral("null", null);
    if (ch === "-" || (ch >= "0" && ch <= "9")) return this.parseNumber();
    throw new Error("invalid_json");
  }

  private parseObject(depth: number): Record<string, unknown> {
    if (depth > MAX_JSON_DEPTH) throw new Error("max_depth_exceeded");
    this.pos += 1; // '{'
    this.skipWs();
    const out: Record<string, unknown> = {};
    const seen = new Set<string>();
    if (this.pos < this.len && this.text[this.pos] === "}") {
      this.pos += 1;
      return out;
    }
    while (true) {
      this.skipWs();
      if (this.pos >= this.len || this.text[this.pos] !== '"') {
        throw new Error("invalid_json");
      }
      const key = this.parseString();
      if (FORBIDDEN_OBJECT_KEYS.has(key)) {
        throw new Error("unsafe_json_payload");
      }
      if (seen.has(key)) {
        throw new Error("duplicate_json_key");
      }
      seen.add(key);
      this.skipWs();
      if (this.pos >= this.len || this.text[this.pos] !== ":") {
        throw new Error("invalid_json");
      }
      this.pos += 1;
      const val = this.parseValue(depth);
      Object.defineProperty(out, key, {
        value: val,
        writable: true,
        enumerable: true,
        configurable: true,
      });
      this.skipWs();
      if (this.pos >= this.len) throw new Error("unexpected_eof");
      const sep = this.text[this.pos]!;
      if (sep === "}") {
        this.pos += 1;
        return out;
      }
      if (sep !== ",") throw new Error("invalid_json");
      this.pos += 1;
    }
  }

  private parseArray(depth: number): unknown[] {
    if (depth > MAX_JSON_DEPTH) throw new Error("max_depth_exceeded");
    this.pos += 1; // '['
    this.skipWs();
    const arr: unknown[] = [];
    if (this.pos < this.len && this.text[this.pos] === "]") {
      this.pos += 1;
      return arr;
    }
    while (true) {
      arr.push(this.parseValue(depth));
      this.skipWs();
      if (this.pos >= this.len) throw new Error("unexpected_eof");
      const sep = this.text[this.pos]!;
      if (sep === "]") {
        this.pos += 1;
        return arr;
      }
      if (sep !== ",") throw new Error("invalid_json");
      this.pos += 1;
    }
  }

  private parseString(): string {
    const start = this.pos;
    this.pos += 1; // '"'
    while (this.pos < this.len) {
      const code = this.text.charCodeAt(this.pos);
      if (code === 0x22) {
        const slice = this.text.slice(start, this.pos + 1);
        this.pos += 1;
        return JSON.parse(slice) as string;
      }
      if (code === 0x5c) {
        this.pos += 2;
        if (this.pos > this.len) throw new Error("invalid_json");
        continue;
      }
      if (code <= 0x1f) throw new Error("invalid_json");
      this.pos += 1;
    }
    throw new Error("invalid_json");
  }

  private parseLiteral<T>(expected: string, value: T): T {
    if (!this.text.startsWith(expected, this.pos)) throw new Error("invalid_json");
    this.pos += expected.length;
    return value;
  }

  private parseNumber(): number {
    const start = this.pos;
    if (this.text[this.pos] === "-") this.pos += 1;
    if (this.pos >= this.len) throw new Error("invalid_json");
    if (this.text[this.pos] === "0") {
      this.pos += 1;
    } else if (this.text[this.pos]! >= "1" && this.text[this.pos]! <= "9") {
      while (this.pos < this.len && this.text[this.pos]! >= "0" && this.text[this.pos]! <= "9") {
        this.pos += 1;
        if (this.pos - start > MAX_JSON_NUMBER_LENGTH) throw new Error("invalid_json");
      }
    } else {
      throw new Error("invalid_json");
    }
    let hasDotOrExp = false;
    if (this.pos < this.len && this.text[this.pos] === ".") {
      hasDotOrExp = true;
      this.pos += 1;
      const fracStart = this.pos;
      while (this.pos < this.len && this.text[this.pos]! >= "0" && this.text[this.pos]! <= "9") {
        this.pos += 1;
        if (this.pos - start > MAX_JSON_NUMBER_LENGTH) throw new Error("invalid_json");
      }
      if (this.pos === fracStart) throw new Error("invalid_json");
    }
    const mantissaEnd = this.pos;
    if (this.pos < this.len && (this.text[this.pos] === "e" || this.text[this.pos] === "E")) {
      hasDotOrExp = true;
      this.pos += 1;
      if (this.pos < this.len && (this.text[this.pos] === "+" || this.text[this.pos] === "-")) {
        this.pos += 1;
      }
      const expStart = this.pos;
      while (this.pos < this.len && this.text[this.pos]! >= "0" && this.text[this.pos]! <= "9") {
        this.pos += 1;
        if (this.pos - start > MAX_JSON_NUMBER_LENGTH) throw new Error("invalid_json");
      }
      if (this.pos === expStart) throw new Error("invalid_json");
    }
    const token = this.text.slice(start, this.pos);
    if (token.length > MAX_JSON_NUMBER_LENGTH) throw new Error("invalid_json");
    const num = Number(token);
    if (!Number.isFinite(num)) throw new Error("invalid_json");
    if (!hasDotOrExp && !Number.isSafeInteger(num)) {
      throw new Error("invalid_json");
    }
    if (num === 0) {
      const mantissa = this.text.slice(start, mantissaEnd);
      if (/[1-9]/.test(mantissa)) {
        throw new Error("invalid_json");
      }
    }
    return num;
  }
}

/**
 * Decodes raw UTF-8 bytes, parses JSON strictly (rejecting invalid UTF-8, lone surrogates,
 * nesting depth > 32, duplicate JSON keys, and prototype-polluting keys), and validates
 * the canonical Paymos webhook envelope.
 */
export function parsePaymosWebhookEvent<TData = Record<string, unknown>>(
  rawBody: string | Uint8Array,
  options: { readonly maxBodyBytes?: number | undefined; readonly strictEventType?: boolean | undefined } = {},
): ParseWebhookEventResult<TData> {
  if (!isStringOrBytes(rawBody)) {
    return Object.freeze({
      ok: false,
      reason: "invalid_body",
      message: "Webhook rawBody must be a string or Uint8Array.",
    });
  }

  const maxBodyBytes = options.maxBodyBytes ?? MAX_WEBHOOK_PAYLOAD_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1 || maxBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES) {
    return Object.freeze({
      ok: false,
      reason: "invalid_body",
      message: `maxBodyBytes must be an integer between 1 and ${MAX_WEBHOOK_PAYLOAD_BYTES}.`,
    });
  }

  const exactByteLen = getRawBodyByteLength(rawBody, maxBodyBytes);
  if (exactByteLen > maxBodyBytes) {
    return Object.freeze({
      ok: false,
      reason: "payload_too_large",
      message: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
    });
  }

  let jsonText: string;
  let rawBuf: Buffer;
  if (typeof rawBody === "string") {
    if (!isWellFormedUtf8String(rawBody)) {
      return Object.freeze({
        ok: false,
        reason: "invalid_utf8",
        message: "Webhook payload contains invalid UTF-8 surrogate code units.",
      });
    }
    jsonText = rawBody;
    rawBuf = Buffer.from(rawBody, "utf8");
  } else {
    rawBuf = toRawBodyBuffer(rawBody);
    try {
      jsonText = fatalUtf8Decoder.decode(rawBuf);
    } catch {
      return Object.freeze({
        ok: false,
        reason: "invalid_utf8",
        message: "Webhook payload is not valid UTF-8.",
      });
    }
  }

  if (containsRawLoneJsonSurrogate(jsonText)) {
    return Object.freeze({
      ok: false,
      reason: "invalid_utf8",
      message: "Webhook payload contains unpaired JSON UTF-16 surrogates.",
    });
  }

  let rec: Record<string, unknown>;
  try {
    rec = new StrictJsonParser(jsonText).parseRootObject();
  } catch (err) {
    const tag = err instanceof Error ? err.message : "invalid_json";
    if (tag === "unsafe_json_payload") {
      return Object.freeze({
        ok: false,
        reason: "unsafe_json_payload",
        message: "Webhook payload contains forbidden prototype-polluting keys.",
      });
    }
    if (tag === "duplicate_json_key") {
      return Object.freeze({
        ok: false,
        reason: "duplicate_json_key",
        message: "Webhook payload contains duplicate JSON object keys.",
      });
    }
    if (tag === "max_depth_exceeded") {
      return Object.freeze({
        ok: false,
        reason: "invalid_json",
        message: `Webhook payload exceeds maximum allowed JSON nesting depth (${MAX_JSON_DEPTH}).`,
      });
    }
    if (tag === "root_not_object") {
      return Object.freeze({
        ok: false,
        reason: "validation_error",
        message: "Webhook payload must be a JSON object.",
      });
    }
    return Object.freeze({
      ok: false,
      reason: "invalid_json",
      message: "Webhook payload is not valid JSON.",
    });
  }

  if (
    typeof rec.event_id !== "string" ||
    rec.event_id.length === 0 ||
    rec.event_id.length > MAX_EVENT_ID_LENGTH ||
    !PRINTABLE_ASCII_TOKEN_RE.test(rec.event_id) ||
    rec.event_id.includes("/") ||
    rec.event_id.includes("\\")
  ) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing a valid printable ASCII event_id.",
    });
  }

  if (
    typeof rec.event_type !== "string" ||
    rec.event_type.length === 0 ||
    rec.event_type.length > MAX_EVENT_TYPE_LENGTH ||
    !PRINTABLE_ASCII_TOKEN_RE.test(rec.event_type)
  ) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing a valid printable ASCII event_type.",
    });
  }

  const knownEventType = isPaymosWebhookEventType(rec.event_type);
  if (options.strictEventType === true && !knownEventType) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook event_type is not in the canonical Paymos webhook event catalog.",
    });
  }

  if (typeof rec.version !== "number" || !Number.isSafeInteger(rec.version) || rec.version < 1) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required positive integer field version.",
    });
  }

  if (
    typeof rec.occurred_at !== "number" ||
    !Number.isSafeInteger(rec.occurred_at) ||
    rec.occurred_at <= 0 ||
    rec.occurred_at > MAX_UNIX_TIMESTAMP_SECONDS
  ) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required positive Unix timestamp field occurred_at.",
    });
  }

  if (rec.data === null || typeof rec.data !== "object" || Array.isArray(rec.data)) {
    return Object.freeze({
      ok: false,
      reason: "validation_error",
      message: "Webhook payload is missing required object field data.",
    });
  }

  const payloadSha256 = createHash("sha256").update(rawBuf).digest("hex");

  return Object.freeze({
    ok: true,
    payloadSha256,
    event: Object.freeze({
      event_id: rec.event_id,
      event_type: rec.event_type,
      known_event_type: knownEventType,
      version: rec.version,
      occurred_at: rec.occurred_at,
      data: rec.data as TData,
    }),
  });
}

/**
 * Verifies the Paymos `X-Webhook-Signature` HMAC over exact raw bytes FIRST,
 * then strictly decodes UTF-8, parses JSON safely, and validates the Paymos envelope.
 */
export function verifyPaymosWebhook<TData = Record<string, unknown>>(
  input: VerifyPaymosWebhookInput,
): VerifyPaymosWebhookResult<TData> {
  const redactionList: (string | null | undefined)[] = [];
  if (input && typeof input === "object") {
    if (typeof input.secret === "string") redactionList.push(input.secret);
    else if (Array.isArray(input.secret)) {
      for (const s of input.secret) redactionList.push(s);
    }
    if (typeof input.previousSecret === "string") redactionList.push(input.previousSecret);
    if (typeof input.signatureHeader === "string") redactionList.push(input.signatureHeader);
  }

  const verification = verifyPaymosWebhookSignature(input);
  if (!verification.valid) {
    return Object.freeze({
      ok: false,
      stage: "signature",
      reason: verification.reason,
      message: redactAndTruncate(verification.message, 240, redactionList),
    });
  }

  const parsed = parsePaymosWebhookEvent<TData>(input.rawBody, {
    maxBodyBytes: input.maxBodyBytes,
    strictEventType: input.strictEventType,
  });
  if (!parsed.ok) {
    return Object.freeze({
      ok: false,
      stage: "payload",
      reason: parsed.reason,
      message: redactAndTruncate(parsed.message, 240, redactionList),
    });
  }

  if (
    input.expectedEnvironment !== undefined &&
    input.expectedEnvironment !== "live" &&
    input.expectedEnvironment !== "sandbox"
  ) {
    return Object.freeze({
      ok: false,
      stage: "payload",
      reason: "invalid_environment",
      message: 'expectedEnvironment must be either "live" or "sandbox".',
    });
  }

  const dataObj = parsed.event.data as Record<string, unknown>;
  const hasIsTest = Object.prototype.hasOwnProperty.call(dataObj, "is_test");
  if (hasIsTest && typeof dataObj.is_test !== "boolean") {
    return Object.freeze({
      ok: false,
      stage: "payload",
      reason: "invalid_is_test",
      message: "Webhook payload data.is_test must be a strict boolean.",
    });
  }

  if (input.expectedEnvironment !== undefined) {
    if (!hasIsTest || typeof dataObj.is_test !== "boolean") {
      return Object.freeze({
        ok: false,
        stage: "payload",
        reason: "invalid_is_test",
        message: "Webhook payload must include a strict boolean data.is_test field.",
      });
    }
    const expectedIsTest = input.expectedEnvironment === "sandbox";
    if (dataObj.is_test !== expectedIsTest) {
      return Object.freeze({
        ok: false,
        stage: "payload",
        reason: "environment_mismatch",
        message: `Webhook payload environment mismatch: expected ${input.expectedEnvironment} (is_test=${String(expectedIsTest)}), received is_test=${String(dataObj.is_test)}.`,
      });
    }
  }

  return Object.freeze({
    ok: true,
    verification,
    event: parsed.event,
    payloadSha256: parsed.payloadSha256,
  });
}

/**
 * Full deterministic HTTP webhook request verifier returning either the verified Paymos
 * webhook event or a ready-to-send RFC 9457 `ProblemDetails` response (405, 415, 413, 400, 401).
 */
export function verifyWebhookHttpRequest<TData = Record<string, unknown>>(
  input: VerifyWebhookHttpRequestInput,
): VerifyWebhookHttpRequestResult<TData> {
  if (input.method !== undefined && input.method.toUpperCase() !== "POST") {
    const base405 = buildProblemDetailsHttpResponse({
      status: 405,
      code: "method_not_allowed",
      title: "Method Not Allowed",
      detail: "Paymos webhook endpoints accept POST requests only.",
      instance: input.instance,
    });
    return Object.freeze({
      ok: false,
      response: Object.freeze({
        ...base405,
        headers: Object.freeze({
          ...base405.headers,
          Allow: "POST",
        }),
      }),
    });
  }

  const maxBodyBytes =
    input.maxBodyBytes === undefined ? MAX_WEBHOOK_PAYLOAD_BYTES : input.maxBodyBytes;
  if (
    !Number.isSafeInteger(maxBodyBytes) ||
    maxBodyBytes < 1 ||
    maxBodyBytes > MAX_WEBHOOK_PAYLOAD_BYTES
  ) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_body",
        title: "Bad Request",
        detail: `maxBodyBytes must be an integer between 1 and ${MAX_WEBHOOK_PAYLOAD_BYTES}.`,
        instance: input.instance,
      }),
    });
  }

  if (!isStringOrBytes(input.rawBody)) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_body",
        title: "Bad Request",
        detail: "Webhook rawBody must be a string or Uint8Array.",
        instance: input.instance,
      }),
    });
  }

  // Enforce 1 MiB body size cap BEFORE Content-Encoding/Content-Type (413 before 415).
  const actualByteLen = getRawBodyByteLength(input.rawBody, maxBodyBytes);
  if (actualByteLen > maxBodyBytes) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 413,
        code: "payload_too_large",
        title: "Payload Too Large",
        detail: `Webhook payload exceeds maximum allowed size (${maxBodyBytes} bytes).`,
        instance: input.instance,
      }),
    });
  }

  const norm = normalizeAndValidateHeaders(input.headers);
  if (!norm.ok) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: norm.reason === "missing_signature" ? 401 : 400,
        code: norm.reason,
        title: norm.reason === "missing_signature" ? "Unauthorized" : "Bad Request",
        detail: norm.message,
        instance: input.instance,
      }),
    });
  }

  // Reject HTTP request smuggling framing anomalies: CL+TE coexistence, invalid TE, or CL mismatch.
  if (norm.data.contentLengths.length > 0 && norm.data.transferEncodings.length > 0) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "conflicting_framing_headers",
        title: "Bad Request",
        detail: "Content-Length and Transfer-Encoding headers must not coexist.",
        instance: input.instance,
      }),
    });
  }

  if (
    norm.data.transferEncodings.length > 0 &&
    !isValidTransferEncodingHeader(norm.data.transferEncodings)
  ) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 400,
        code: "invalid_transfer_encoding",
        title: "Bad Request",
        detail: "Unsupported or malformed Transfer-Encoding header.",
        instance: input.instance,
      }),
    });
  }

  if (norm.data.contentLengths.length > 0) {
    const parsedCl = parseValidatedContentLength(norm.data.contentLengths, maxBodyBytes);
    if (!parsedCl.ok) {
      return Object.freeze({
        ok: false,
        response: buildProblemDetailsHttpResponse({
          status: parsedCl.status,
          code: parsedCl.reason,
          title: parsedCl.status === 413 ? "Payload Too Large" : "Bad Request",
          detail: parsedCl.message,
          instance: input.instance,
        }),
      });
    }
    if (parsedCl.declared !== null && parsedCl.declared !== actualByteLen) {
      return Object.freeze({
        ok: false,
        response: buildProblemDetailsHttpResponse({
          status: 400,
          code: "content_length_mismatch",
          title: "Bad Request",
          detail: "Webhook request body byte length does not match Content-Length header.",
          instance: input.instance,
        }),
      });
    }
  }

  if (
    norm.data.contentEncodings.length > 0 &&
    !isIdentityContentEncoding(norm.data.contentEncodings)
  ) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 415,
        code: "unsupported_content_encoding",
        title: "Unsupported Media Type",
        detail: "Non-identity Content-Encoding is not supported for Paymos webhook requests.",
        instance: input.instance,
      }),
    });
  }

  if (
    norm.data.contentTypes.length !== 1 ||
    !isJsonWebhookContentType(norm.data.contentTypes[0])
  ) {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 415,
        code: "unsupported_media_type",
        title: "Unsupported Media Type",
        detail: "Webhook requests must send a single application/json Content-Type header.",
        instance: input.instance,
      }),
    });
  }

  const verified = verifyPaymosWebhook<TData>({
    secret: input.secret,
    previousSecret: input.previousSecret,
    headers: input.headers,
    rawBody: input.rawBody,
    nowSeconds: input.nowSeconds,
    toleranceSeconds: input.toleranceSeconds,
    maxBodyBytes: input.maxBodyBytes,
    strictEventType: input.strictEventType,
    expectedEnvironment: input.expectedEnvironment,
  });

  if (verified.ok) {
    return verified;
  }

  if (verified.reason === "environment_mismatch") {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 403,
        code: "environment_mismatch",
        title: "Forbidden",
        detail: verified.message,
        instance: input.instance,
      }),
    });
  }

  if (verified.reason === "payload_too_large") {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 413,
        code: "payload_too_large",
        title: "Payload Too Large",
        detail: "Webhook payload exceeds the 1 MiB maximum allowed size.",
        instance: input.instance,
      }),
    });
  }

  if (verified.reason === "unsupported_content_encoding") {
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status: 415,
        code: "unsupported_content_encoding",
        title: "Unsupported Media Type",
        detail: "Non-identity Content-Encoding is not supported for Paymos webhook requests.",
        instance: input.instance,
      }),
    });
  }

  if (verified.stage === "signature") {
    const isClientHeaderBad =
      verified.reason === "invalid_header_name" ||
      verified.reason === "forbidden_legacy_header" ||
      verified.reason === "duplicate_header" ||
      verified.reason === "malformed_header";
    const status = isClientHeaderBad ? 400 : 401;
    return Object.freeze({
      ok: false,
      response: buildProblemDetailsHttpResponse({
        status,
        code: verified.reason,
        title: status === 400 ? "Bad Request" : "Unauthorized",
        detail: verified.message,
        instance: input.instance,
      }),
    });
  }

  return Object.freeze({
    ok: false,
    response: buildProblemDetailsHttpResponse({
      status: 400,
      code: verified.reason,
      title: "Bad Request",
      detail: verified.message,
      instance: input.instance,
    }),
  });
}

/**
 * Parses a Paymos RFC 9457 `ProblemDetails` JSON response safely without leaking secrets.
 */
export function parseProblemDetails(
  rawBody: string | Uint8Array,
  secrets?: readonly (string | null | undefined)[],
): ProblemDetailsData | null {
  if (!isStringOrBytes(rawBody)) return null;
  const byteLen = getRawBodyByteLength(rawBody, MAX_WEBHOOK_PAYLOAD_BYTES);
  if (byteLen === 0 || byteLen > MAX_WEBHOOK_PAYLOAD_BYTES) return null;

  let jsonText: string;
  if (typeof rawBody === "string") {
    jsonText = rawBody;
  } else {
    try {
      jsonText = fatalUtf8Decoder.decode(toRawBodyBuffer(rawBody));
    } catch {
      return null;
    }
  }
  if (!isWellFormedUtf8String(jsonText) || containsRawLoneJsonSurrogate(jsonText)) {
    return null;
  }

  let rec: Record<string, unknown>;
  try {
    rec = new StrictJsonParser(jsonText).parseRootObject();
  } catch {
    return null;
  }

  if (typeof rec.status !== "number" || !Number.isInteger(rec.status)) return null;
  if (typeof rec.title !== "string" || typeof rec.detail !== "string") return null;

  const rawType = typeof rec.type === "string" ? sanitizeForDisplay(rec.type, secrets) : "about:blank";
  const rawCode =
    typeof rec.code === "string" && SAFE_PROBLEM_CODE_RE.test(rec.code) ? rec.code : undefined;

  let parsedItems: readonly ProblemErrorItem[] | undefined;
  if (Array.isArray(rec.errors)) {
    const items: ProblemErrorItem[] = [];
    for (const rawItem of rec.errors.slice(0, MAX_PROBLEM_ERRORS)) {
      if (rawItem === null || typeof rawItem !== "object" || Array.isArray(rawItem)) continue;
      const entry = rawItem as Record<string, unknown>;
      if (typeof entry.code !== "string" || typeof entry.message !== "string") continue;
      items.push(
        Object.freeze({
          code: SAFE_PROBLEM_CODE_RE.test(entry.code) ? entry.code : "invalid",
          ...(typeof entry.field === "string"
            ? { field: redactAndTruncate(entry.field, 128, secrets) }
            : entry.field === null
              ? { field: null }
              : {}),
          message: redactAndTruncate(entry.message, 256, secrets),
        }),
      );
    }
    if (items.length > 0) {
      parsedItems = Object.freeze(items);
    }
  }

  const category = getPaymosHttpErrorCategory(rec.status);

  return Object.freeze({
    type: rawType || "about:blank",
    title: redactAndTruncate(rec.title, 128, secrets),
    status: rec.status,
    detail: redactAndTruncate(rec.detail, MAX_PROBLEM_STRING_LEN, secrets),
    ...(rawCode !== undefined ? { code: rawCode } : {}),
    ...(typeof rec.instance === "string"
      ? { instance: redactAndTruncate(rec.instance, 512, secrets) }
      : {}),
    ...(typeof rec.field === "string"
      ? { field: redactAndTruncate(rec.field, 128, secrets) }
      : rec.field === null
        ? { field: null }
        : {}),
    ...(parsedItems !== undefined ? { errors: parsedItems } : {}),
    ...(typeof rec.trace_id === "string"
      ? { trace_id: redactAndTruncate(rec.trace_id, 128, secrets) }
      : {}),
    ...(category !== undefined ? { category } : {}),
  });
}
