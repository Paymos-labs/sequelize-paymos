import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { Readable } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  assertKeyScopeForPath,
  buildPaymosWebhookSignatureHeader,
  buildProblemDetailsHttpResponse,
  createProblemDetails,
  isIdentityContentEncoding,
  isJsonWebhookContentType,
  normalizeApiBaseUrl,
  parsePaymosWebhookEvent,
  parsePaymosWebhookSignatureHeader,
  PAYMOS_API_BASE_URL,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PROBLEM_JSON_HEADERS,
  readRawWebhookBody,
  signPaymosRequest,
  trimAsciiOws,
  validateApiKeyPair,
  validateCheckoutUrl,
  validateExternalId,
  validateTablePrefix,
  verifyPaymosWebhookSignature,
  verifyWebhookHttpRequest,
} from "../dist/esm/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));

test("URL normalization and Hosted Checkout allowlist validation", () => {
  assert.equal(normalizeApiBaseUrl(), PAYMOS_API_BASE_URL);
  assert.equal(normalizeApiBaseUrl("https://api.paymos.io/"), PAYMOS_API_BASE_URL);
  assert.throws(() => normalizeApiBaseUrl("http://127.0.0.1:8080"));
  assert.equal(
    normalizeApiBaseUrl("http://127.0.0.1:8080", { allowLoopbackHttp: true }),
    "http://127.0.0.1:8080",
  );
  assert.equal(
    normalizeApiBaseUrl("http://[::1]:9000/", { allowLoopbackHttp: true }),
    "http://[::1]:9000",
  );
  assert.throws(() =>
    normalizeApiBaseUrl("http://localhost:8080", { allowLoopbackHttp: true }),
  );
  assert.throws(() => normalizeApiBaseUrl("https://evil.example.com"));

  const canonical = validateCheckoutUrl("https://checkout.paymos.io/invoice/inv_orders_live_1");
  assert.equal(canonical.valid, true);
  assert.equal(canonical.invoiceId, "inv_orders_live_1");

  const shortUrl = validateCheckoutUrl("https://pay.paymos.io/i/inv_abc123");
  assert.equal(shortUrl.valid, true);
  assert.equal(shortUrl.canonicalUrl, "https://checkout.paymos.io/invoice/inv_abc123");

  const badCheckoutUrls = [
    "http://checkout.paymos.io/invoice/inv_1",
    "HTTPS://checkout.paymos.io/invoice/inv_1",
    "https://checkout.paymos.io:443/invoice/inv_1",
    "https://checkout.paymos.io./invoice/inv_1",
    "https://checkout.paymos.io/i/inv_1",
    "https://pay.paymos.io/invoice/inv_1",
    ["https://paymos", ".io/i/inv_1"].join(""),
    "https://checkout.paymos.io/invoice/inv_1?foo=bar",
    "https://checkout.paymos.io/invoice/inv_1#frag",
    "https://checkout.paymos.io/invoice/inv_%31",
    "https://checkout.paymos.io/invoice/../inv_1",
    "https://user@checkout.paymos.io/invoice/inv_1",
    "https://checkout.paymos.io/invoice/pk_test_leak",
  ];
  for (const url of badCheckoutUrls) {
    assert.equal(validateCheckoutUrl(url).valid, false, `Should reject ${url}`);
  }

  assert.equal(validateTablePrefix(""), "");
  assert.equal(validateTablePrefix("billing_"), "billing_");
  assert.throws(() => validateTablePrefix("Billing_"));
  assert.throws(() => validateTablePrefix("bad;drop"));
  assert.throws(() => validateTablePrefix("1abc"));
  assert.throws(() => validateTablePrefix("a".repeat(33)));
});

test("request signing route, role, environment, and 6-pass percent-decode enforcement", () => {
  const payTest = validateApiKeyPair("pk_test_demo", "sk_test_demo");
  const payoutTest = validateApiKeyPair("rk_test_demo", "sk_test_demo");
  const payLive = validateApiKeyPair("pk_live_demo", "sk_live_demo");
  const payoutLive = validateApiKeyPair("rk_live_demo", "sk_live_demo");

  assert.equal(payTest.scope, "payment");
  assert.equal(payTest.environment, "test");
  assert.equal(payoutLive.scope, "payout");
  assert.equal(payoutLive.environment, "live");

  // Reject wgt_*, live/test mismatch, uppercase prefix
  assert.throws(() => validateApiKeyPair("wgt_abc123", "sk_test_demo"));
  assert.throws(() => validateApiKeyPair("pk_live_demo", "sk_test_demo"));
  assert.throws(() => validateApiKeyPair("pk_test_demo", "sk_live_demo"));
  assert.throws(() => validateApiKeyPair("PK_TEST_demo", "sk_test_demo"));

  // Reject /v1/time* (including percent-encoded), ';' matrix params, '//' empty segments
  assert.throws(() => assertKeyScopeForPath(payTest, "/v1/time"));
  assert.throws(() => assertKeyScopeForPath(payTest, "/v1/time/now"));
  assert.throws(() => assertKeyScopeForPath(payTest, "/v1/%74ime"));
  assert.throws(() => assertKeyScopeForPath(payTest, "/v1/invoices;matrix=1"));
  assert.throws(() => assertKeyScopeForPath(payTest, "/v1/invoices%3bmatrix=1"));
  assert.throws(() => assertKeyScopeForPath(payTest, "/v1//invoices"));
  assert.throws(() => assertKeyScopeForPath(payTest, "/v1/invoices/../balances"));

  // Enforce /v1/sandbox/balances -> rk_test_* strictly
  assert.doesNotThrow(() => assertKeyScopeForPath(payoutTest, "/v1/sandbox/balances"));
  assert.throws(() => assertKeyScopeForPath(payTest, "/v1/sandbox/balances"));
  assert.throws(() => assertKeyScopeForPath(payoutLive, "/v1/sandbox/balances"));
  assert.throws(() => assertKeyScopeForPath(payLive, "/v1/sandbox/invoices/inv_1/simulate-payment"));

  // Enforce payment vs payout scopes
  assert.doesNotThrow(() => assertKeyScopeForPath(payLive, "/v1/invoices"));
  assert.throws(() => assertKeyScopeForPath(payoutLive, "/v1/invoices"));
  assert.doesNotThrow(() => assertKeyScopeForPath(payoutLive, "/v1/balances"));
  assert.throws(() => assertKeyScopeForPath(payLive, "/v1/balances"));

  // Reject active secret embedded in query or path
  assert.throws(() =>
    signPaymosRequest({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_secret_xyz",
      timestamp: 1700000000,
      method: "GET",
      path: "/v1/invoices",
      query: { leak: "sk_test_secret_xyz" },
    }),
  );
});

test("webhook signature rotation, zero tolerance, dummy HMAC zero-oracle, ASCII-only OWS, and RFC 9457 HTTP validation", async () => {
  const secret1 = "whsec_primary_demo";
  const secret2 = "whsec_rotated_demo";
  const rawBody = JSON.stringify({
    event_id: "evt_rot_1",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: 1700000000,
    data: { invoice_id: "inv_rot_1", status: "paid" },
  });

  const rotatedHeader = buildPaymosWebhookSignatureHeader({
    secret: secret2,
    timestamp: 1700000000,
    rawBody,
  });

  // Rotation succeeds when secondary secret matches
  const rotRes = verifyPaymosWebhookSignature({
    secret: secret1,
    previousSecret: secret2,
    signatureHeader: rotatedHeader,
    rawBody,
    nowSeconds: 1700000000,
    toleranceSeconds: 0,
  });
  assert.equal(rotRes.valid, true);
  assert.equal(rotRes.matchedSecretIndex, 1);

  // toleranceSeconds = 0 allows exact match and rejects 1s skew
  const skewRes = verifyPaymosWebhookSignature({
    secret: secret2,
    signatureHeader: rotatedHeader,
    rawBody,
    nowSeconds: 1700000001,
    toleranceSeconds: 0,
  });
  assert.equal(skewRes.valid, false);
  assert.equal(skewRes.reason, "timestamp_skew");

  // Missing or invalid secret runs dummy HMAC and returns uniform signature_mismatch (ZERO oracle)
  const missingSecretRes = verifyPaymosWebhookSignature({
    secret: "",
    signatureHeader: rotatedHeader,
    rawBody,
    nowSeconds: 1700000000,
  });
  const wrongSecretRes = verifyPaymosWebhookSignature({
    secret: "whsec_wrong_secret",
    signatureHeader: rotatedHeader,
    rawBody,
    nowSeconds: 1700000000,
  });
  assert.equal(missingSecretRes.valid, false);
  assert.equal(missingSecretRes.reason, "signature_mismatch");
  assert.equal(missingSecretRes.reason, wrongSecretRes.reason);
  assert.equal(missingSecretRes.message, wrongSecretRes.message);

  // ASCII-only OWS trimming (strips SP and HTAB only, rejects NBSP \u00a0)
  assert.equal(trimAsciiOws(" \t identity \t "), "identity");
  assert.equal(trimAsciiOws("\u00a0identity\u00a0"), "\u00a0identity\u00a0");
  assert.equal(isIdentityContentEncoding("  Identity\t"), true);
  assert.equal(isIdentityContentEncoding("gzip"), false);
  assert.equal(isIdentityContentEncoding("\u00a0identity"), false);
  assert.equal(isJsonWebhookContentType("application/json; charset=utf-8"), true);
  assert.equal(isJsonWebhookContentType("text/plain"), false);
  assert.equal(parsePaymosWebhookSignatureHeader(`\u00a0${rotatedHeader}`), null);
  assert.ok(parsePaymosWebhookSignatureHeader(` \t${rotatedHeader}\t `) !== null);

  // Non-identity Content-Encoding -> RFC 9457 415
  const gzipRes = verifyWebhookHttpRequest({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Content-Encoding": "gzip",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: rotatedHeader,
    },
    rawBody,
    secret: secret2,
    nowSeconds: 1700000000,
  });
  assert.equal(gzipRes.ok, false);
  assert.equal(gzipRes.response.status, 415);
  assert.equal(gzipRes.response.headers["Content-Type"], PROBLEM_JSON_HEADERS["Content-Type"]);
  assert.equal(gzipRes.response.headers["X-Content-Type-Options"], "nosniff");
  assert.equal(gzipRes.response.headers["Cache-Control"], "no-store");
  assert.equal(gzipRes.response.problem.code, "unsupported_content_encoding");

  // Reject forbidden alias headers (constructed dynamically) and Webhook-Signature + duplicates
  const legacyAlias = ["X", "Paymos", "Signature"].join("-");
  for (const badHeaders of [
    {
      "Content-Type": "application/json",
      [legacyAlias]: rotatedHeader,
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: rotatedHeader,
    },
    {
      "Content-Type": "application/json",
      "Webhook-Signature": rotatedHeader,
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: rotatedHeader,
    },
    {
      "Content-Type": "application/json",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: [rotatedHeader, rotatedHeader],
    },
  ]) {
    const res = verifyWebhookHttpRequest({
      method: "POST",
      headers: badHeaders,
      rawBody,
      secret: secret2,
      nowSeconds: 1700000000,
    });
    assert.equal(res.ok, false);
    assert.equal(res.response.status, 400);
  }

  // Strict JSON rejects duplicate keys, prototype pollution, deep nesting (>32), and lone surrogates
  assert.equal(
    parsePaymosWebhookEvent(
      '{"event_id":"evt_1","event_id":"evt_2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
    ).ok,
    false,
  );
  assert.equal(
    parsePaymosWebhookEvent(
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"__proto__":{"x":1}}}',
    ).ok,
    false,
  );
  const deepJson = `${'{"a":'.repeat(35)}1${"}".repeat(35)}`;
  assert.equal(parsePaymosWebhookEvent(deepJson).ok, false);
  assert.equal(
    parsePaymosWebhookEvent(
      '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"bad":"\\uD800"}}',
    ).ok,
    false,
  );

  // 1 MiB body cap enforced BEFORE buffering in readRawWebhookBody
  const clTooBig = await readRawWebhookBody(Readable.from(["small"]), {
    maxBodyBytes: 1024,
    contentLengthHeader: "2048",
  });
  assert.equal(clTooBig.ok, false);
  assert.equal(clTooBig.status, 413);

  let yieldedChunks = 0;
  async function* oversizedStream() {
    for (let i = 0; i < 20; i += 1) {
      yieldedChunks += 1;
      yield Buffer.alloc(100_000, 0x61);
    }
  }
  const streamTooBig = await readRawWebhookBody(oversizedStream(), {
    maxBodyBytes: 1_048_576,
  });
  assert.equal(streamTooBig.ok, false);
  assert.equal(streamTooBig.status, 413);
  assert.ok(yieldedChunks <= 12, `Expected early abort before full stream, got ${yieldedChunks}`);

  // ProblemDetails redacts secrets from detail
  const prob = createProblemDetails({
    status: 401,
    code: "invalid_signature",
    title: "Unauthorized",
    detail: "Rejected secret whsec_never_leak_999",
    secrets: ["whsec_never_leak_999"],
  });
  assert.ok(!prob.detail.includes("whsec_never_leak_999"));
  assert.equal(prob.type, "https://paymos.io/docs/errors/codes#invalid_signature");

  const httpProb = buildProblemDetailsHttpResponse({
    status: 400,
    code: "validation_failed",
    title: "Bad Request",
    detail: "Invalid payload",
  });
  assert.equal(httpProb.headers["Content-Type"], "application/problem+json; charset=utf-8");
});

test("Round-1 Audit Regressions (HIGH-4/5/6/7, MED-1/2/3/5/6/7, LOW-1/3): framing, JSON numbers, headers, sizes, paths, and packaging", async () => {
  // MED-1: package.json top-level types matches CJS main
  const pkgJson = JSON.parse(readFileSync(resolve(__dirname, "..", "package.json"), "utf8"));
  assert.equal(pkgJson.main, "./dist/cjs/index.js");
  assert.equal(pkgJson.types, "./dist/cjs/index.d.ts");

  // HIGH-5: DUMMY_TIMING_HMAC_KEY source contains no whsec_ prefix literal
  const webhookSrc = readFileSync(resolve(__dirname, "..", "src", "webhook.ts"), "utf8");
  const dummyLine = webhookSrc
    .split("\n")
    .find((line) => line.includes("DUMMY_TIMING_HMAC_KEY"));
  assert.ok(dummyLine && !dummyLine.includes("whsec_"));

  // MED-5 & LOW-1: validateExternalId whitespace/length and normalizeApiBaseUrl null options
  assert.equal(validateExternalId("ord-valid-1"), "ord-valid-1");
  assert.throws(() => validateExternalId(" ord-leading"));
  assert.throws(() => validateExternalId("ord-trailing "));
  assert.throws(() => validateExternalId("\tord-tab"));
  assert.throws(() => validateExternalId(` ${"a".repeat(128)}`));
  assert.equal(normalizeApiBaseUrl("https://api.paymos.io", null), PAYMOS_API_BASE_URL);
  assert.throws(() =>
    normalizeApiBaseUrl("http://127.0.0.1:8080", { allowLoopbackHttp: "true" }),
  );

  // MED-6: signPaymosRequest rejects anchored secret prefixes in raw AND percent-decoded paths
  for (const leakPath of [
    "/v1/invoices/whsec_demo123",
    "/v1/invoices/%77hsec_demo123",
    "/v1/invoices/%2577hsec_demo123",
    "/v1/invoices/sk_test_leak99",
  ]) {
    assert.throws(() =>
      signPaymosRequest({
        apiKey: "pk_test_demo",
        apiSecret: "sk_test_demo",
        timestamp: 1700000000,
        method: "GET",
        path: leakPath,
      }),
    );
  }
  assert.doesNotThrow(() =>
    signPaymosRequest({
      apiKey: "pk_test_demo",
      apiSecret: "sk_test_demo",
      timestamp: 1700000000,
      method: "GET",
      path: "/v1/invoices/inv_orders_live_1",
    }),
  );

  const secret = "whsec_audit_primary";
  const previousSecret = "whsec_audit_previous";
  const rawBody = JSON.stringify({
    event_id: "evt_audit_1",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: 1700000000,
    data: { invoice_id: "inv_audit_1", status: "paid" },
  });
  const sigHeader = buildPaymosWebhookSignatureHeader({
    secret,
    timestamp: 1700000000,
    rawBody,
  });
  const prevSigHeader = buildPaymosWebhookSignatureHeader({
    secret: previousSecret,
    timestamp: 1700000000,
    rawBody,
  });

  // MED-3: Missing primary secret with valid previousSecret MUST fail closed
  for (const missingPrimary of [undefined, null]) {
    const res = verifyPaymosWebhookSignature({
      secret: missingPrimary,
      previousSecret,
      signatureHeader: prevSigHeader,
      rawBody,
      nowSeconds: 1700000000,
    });
    assert.equal(res.valid, false);
    assert.equal(res.reason, "signature_mismatch");
  }

  // MED-7: 405 Method Not Allowed includes Allow: POST
  const method405 = verifyWebhookHttpRequest({
    method: "GET",
    headers: { "Content-Type": "application/json", [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sigHeader },
    rawBody,
    secret,
    nowSeconds: 1700000000,
  });
  assert.equal(method405.ok, false);
  assert.equal(method405.response.status, 405);
  assert.equal(method405.response.headers.Allow, "POST");

  // HIGH-6: Reject plural signature aliases
  const vendorPluralAlias = ["X", "Paymos", "Signatures"].join("-");
  for (const pluralHdr of ["X-Webhook-Signatures", "Webhook-Signatures", vendorPluralAlias]) {
    const res = verifyWebhookHttpRequest({
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [pluralHdr]: sigHeader,
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sigHeader,
      },
      rawBody,
      secret,
      nowSeconds: 1700000000,
    });
    assert.equal(res.ok, false);
    assert.equal(res.response.status, 400);
    assert.equal(res.response.problem.code, "forbidden_legacy_header");
  }

  // HIGH-4: CL+TE coexistence, Transfer-Encoding validation, and Content-Length validation
  const clTeConflict = verifyWebhookHttpRequest({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Content-Length": String(Buffer.byteLength(rawBody, "utf8")),
      "Transfer-Encoding": "chunked",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sigHeader,
    },
    rawBody,
    secret,
    nowSeconds: 1700000000,
  });
  assert.equal(clTeConflict.ok, false);
  assert.equal(clTeConflict.response.status, 400);
  assert.equal(clTeConflict.response.problem.code, "conflicting_framing_headers");

  for (const badTe of ["gzip, chunked", "chunked, chunked", "identity", "gzip", "chunked,"]) {
    const res = verifyWebhookHttpRequest({
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Transfer-Encoding": badTe,
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sigHeader,
      },
      rawBody,
      secret,
      nowSeconds: 1700000000,
    });
    assert.equal(res.ok, false, `Expected TE "${badTe}" to fail`);
    assert.equal(res.response.status, 400);
    assert.equal(res.response.problem.code, "invalid_transfer_encoding");
  }

  const validChunked = verifyWebhookHttpRequest({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Transfer-Encoding": " \tchunked\t ",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sigHeader,
    },
    rawBody,
    secret,
    nowSeconds: 1700000000,
  });
  assert.equal(validChunked.ok, true);

  const dupCl = verifyWebhookHttpRequest({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Content-Length": [
        String(Buffer.byteLength(rawBody, "utf8")),
        String(Buffer.byteLength(rawBody, "utf8")),
      ],
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sigHeader,
    },
    rawBody,
    secret,
    nowSeconds: 1700000000,
  });
  assert.equal(dupCl.ok, false);
  assert.equal(dupCl.response.status, 400);
  assert.equal(dupCl.response.problem.code, "invalid_content_length");

  const hugeCl = verifyWebhookHttpRequest({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Content-Length": "2097152",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sigHeader,
    },
    rawBody,
    secret,
    nowSeconds: 1700000000,
  });
  assert.equal(hugeCl.ok, false);
  assert.equal(hugeCl.response.status, 413);

  const mismatchCl = verifyWebhookHttpRequest({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Content-Length": String(Buffer.byteLength(rawBody, "utf8") + 5),
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sigHeader,
    },
    rawBody,
    secret,
    nowSeconds: 1700000000,
  });
  assert.equal(mismatchCl.ok, false);
  assert.equal(mismatchCl.response.status, 400);
  assert.equal(mismatchCl.response.problem.code, "content_length_mismatch");

  const exactCl = verifyWebhookHttpRequest({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Content-Length": String(Buffer.byteLength(rawBody, "utf8")),
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sigHeader,
    },
    rawBody,
    secret,
    nowSeconds: 1700000000,
  });
  assert.equal(exactCl.ok, true);

  // readRawWebhookBody: exact CL match, mismatch (too short/too long), duplicate CL, and LOW-3 timeoutMs
  const streamExact = await readRawWebhookBody(Readable.from(["hello"]), {
    contentLengthHeader: "5",
  });
  assert.equal(streamExact.ok, true);
  assert.equal(streamExact.rawBody.toString("utf8"), "hello");

  const streamMismatchShort = await readRawWebhookBody(Readable.from(["hi"]), {
    contentLengthHeader: "5",
  });
  assert.equal(streamMismatchShort.ok, false);
  assert.equal(streamMismatchShort.status, 400);
  assert.equal(streamMismatchShort.reason, "content_length_mismatch");

  const streamMismatchLong = await readRawWebhookBody(Readable.from(["hello world"]), {
    contentLengthHeader: "5",
  });
  assert.equal(streamMismatchLong.ok, false);
  assert.equal(streamMismatchLong.status, 400);
  assert.equal(streamMismatchLong.reason, "content_length_mismatch");

  const streamDupCl = await readRawWebhookBody(Readable.from(["hello"]), {
    contentLengthHeader: ["5", "5"],
  });
  assert.equal(streamDupCl.ok, false);
  assert.equal(streamDupCl.status, 400);
  assert.equal(streamDupCl.reason, "invalid_content_length");

  for (const badTimeout of [-1, 0, Number.NaN, Number.POSITIVE_INFINITY]) {
    await assert.rejects(
      () => readRawWebhookBody(Readable.from(["{}"]), { timeoutMs: badTimeout }),
      RangeError,
    );
  }

  // HIGH-7: StrictJsonParser rejects >64-char numbers, unsafe integers, and underflow-to-0
  const baseWrap = (valExpr) =>
    `{"event_id":"evt_n","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"n":${valExpr}}}`;
  assert.equal(parsePaymosWebhookEvent(baseWrap("9007199254740993")).ok, false);
  assert.equal(parsePaymosWebhookEvent(baseWrap("1e-400")).ok, false);
  assert.equal(parsePaymosWebhookEvent(baseWrap(`1${"0".repeat(65)}`)).ok, false);
  assert.equal(parsePaymosWebhookEvent(baseWrap("9007199254740991")).ok, true);
  assert.equal(parsePaymosWebhookEvent(baseWrap("0")).ok, true);
  assert.equal(parsePaymosWebhookEvent(baseWrap("0.0")).ok, true);

  // MED-2: 413 payload_too_large checked BEFORE 415 Content-Encoding/Content-Type and BEFORE lone surrogates
  const multiByteOverCap = "€".repeat(400); // 400 UTF-16 code units, 1200 UTF-8 bytes > 1024
  const capBefore415 = verifyWebhookHttpRequest({
    method: "POST",
    headers: {
      "Content-Type": "text/plain",
      "Content-Encoding": "gzip",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sigHeader,
    },
    rawBody: multiByteOverCap,
    secret,
    nowSeconds: 1700000000,
    maxBodyBytes: 1024,
  });
  assert.equal(capBefore415.ok, false);
  assert.equal(capBefore415.response.status, 413);

  const oversizedWithSurrogate = `\uD800${"a".repeat(1200)}`;
  const sigCapRes = verifyPaymosWebhookSignature({
    secret,
    signatureHeader: sigHeader,
    rawBody: oversizedWithSurrogate,
    nowSeconds: 1700000000,
    maxBodyBytes: 1024,
  });
  assert.equal(sigCapRes.valid, false);
  assert.equal(sigCapRes.reason, "payload_too_large");

  const parseCapRes = parsePaymosWebhookEvent(oversizedWithSurrogate, { maxBodyBytes: 1024 });
  assert.equal(parseCapRes.ok, false);
  assert.equal(parseCapRes.reason, "payload_too_large");
});
