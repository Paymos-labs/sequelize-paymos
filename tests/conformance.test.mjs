import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  computeBodyHash,
  getPaymosCurrencyDecimals,
  getPaymosHttpErrorCategory,
  isPaymosCryptoAsset,
  isPaymosDepositNetwork,
  isPaymosDepositOnlyNetwork,
  isPaymosFiatCurrency,
  isPaymosGoldBackedAsset,
  isPaymosInvoiceStatus,
  isPaymosPaymentChannelNetwork,
  isPaymosStablecoin,
  isPaymosWebhookEventType,
  isPaymosWithdrawalNetwork,
  parseProblemDetails,
  PAYMOS_API_BASE_URL,
  PAYMOS_AUTH_SCHEME,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_PAYMENT_CHANNEL_NETWORKS,
  PAYMOS_REQUEST_TIMESTAMP_HEADER,
  PAYMOS_STABLECOINS,
  PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PAYMOS_WITHDRAWAL_NETWORKS,
  PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES,
  signPaymosRequest,
  validateCheckoutUrl,
  verifyPaymosWebhook,
  verifyPaymosWebhookSignature,
} from "../dist/esm/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CONTRACT_PATH = resolve(__dirname, "fixtures", "contract.json");
const EXPECTED_CONTRACT_SHA256 =
  "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975";

const contractBytes = readFileSync(CONTRACT_PATH);
const contract = JSON.parse(contractBytes.toString("utf8"));

function readNestedPath(obj, segments) {
  let cursor = obj;
  for (const key of segments) {
    assert.ok(cursor !== null && typeof cursor === "object", `Expected object before "${key}"`);
    cursor = cursor[key];
  }
  return cursor;
}

test("contract.json fixture matches pinned canonical SHA-256 verbatim", () => {
  const normalizedBytes = Buffer.from(contractBytes.toString("utf8").replace(/\r\n/g, "\n"), "utf8");
  const actualSha256 = createHash("sha256").update(normalizedBytes).digest("hex");
  assert.equal(actualSha256, EXPECTED_CONTRACT_SHA256);
  assert.equal(contract.schema, 1);
  assert.equal(contract.base_url, PAYMOS_API_BASE_URL);
  assert.equal(contract.request_signing.algorithm, PAYMOS_AUTH_SCHEME);
  assert.equal(contract.request_signing.timestamp_header, PAYMOS_REQUEST_TIMESTAMP_HEADER);
});

test("request signing conformance vectors (post_signing, post_empty_body_signing, get_query_signing)", () => {
  const postVec = contract.vectors.post_signing;
  const postRes = signPaymosRequest({
    apiKey: postVec.api_key,
    apiSecret: postVec.api_secret,
    timestamp: postVec.timestamp,
    method: postVec.method,
    path: postVec.path,
    query: postVec.query,
    body: postVec.body,
  });
  assert.equal(postRes.bodyHash, postVec.body_sha256);
  assert.equal(postRes.signature, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
  assert.equal(postRes.signature, postVec.signature);
  assert.equal(postRes.authorization, postVec.authorization);
  assert.equal(postRes.headers.Authorization, postVec.authorization);
  assert.equal(postRes.headers[PAYMOS_REQUEST_TIMESTAMP_HEADER], postVec.timestamp);

  const emptyPostVec = contract.vectors.post_empty_body_signing;
  assert.equal(computeBodyHash(""), "");
  assert.equal(computeBodyHash(new Uint8Array(0)), "");
  const emptyPostRes = signPaymosRequest({
    apiKey: emptyPostVec.api_key,
    apiSecret: emptyPostVec.api_secret,
    timestamp: emptyPostVec.timestamp,
    method: emptyPostVec.method,
    path: emptyPostVec.path,
    query: emptyPostVec.query,
    body: emptyPostVec.body,
  });
  assert.equal(emptyPostRes.bodyHash, "");
  assert.equal(emptyPostRes.signature, "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
  assert.equal(emptyPostRes.signature, emptyPostVec.signature);
  assert.equal(emptyPostRes.authorization, emptyPostVec.authorization);

  const getQueryVec = contract.vectors.get_query_signing;
  const getQueryRes = signPaymosRequest({
    apiKey: getQueryVec.api_key,
    apiSecret: getQueryVec.api_secret,
    timestamp: getQueryVec.timestamp,
    method: getQueryVec.method,
    path: getQueryVec.path,
    query: {
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    },
  });
  assert.equal(getQueryRes.query, getQueryVec.query);
  assert.equal(getQueryRes.signature, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
  assert.equal(getQueryRes.signature, getQueryVec.signature);
});

test("canonical webhook verification vector (multi-v1 header with invalid first digest)", () => {
  const vec = contract.vectors.webhook;
  assert.equal(
    vec.signature,
    "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b",
  );

  const sigRes = verifyPaymosWebhookSignature({
    secret: vec.secret,
    headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: vec.header },
    rawBody: vec.raw_body,
    nowSeconds: vec.now,
    toleranceSeconds: vec.tolerance_seconds,
  });
  assert.equal(sigRes.valid, true);
  assert.equal(sigRes.matchedIndex, 1);
  assert.equal(sigRes.matchedSecretIndex, 0);
  assert.equal(sigRes.signatureCount, 2);

  const fullRes = verifyPaymosWebhook({
    secret: vec.secret,
    signatureHeader: vec.header,
    rawBody: vec.raw_body,
    nowSeconds: vec.now,
    toleranceSeconds: vec.tolerance_seconds,
    strictEventType: true,
  });
  assert.equal(fullRes.ok, true);
  assert.equal(fullRes.event.event_id, "evt_123");
  assert.equal(fullRes.event.event_type, "invoice.paid");
  assert.equal(fullRes.event.version, 1);
});

test("all 16 TON webhook conformance vectors pass signature and field verification", () => {
  const ton = contract.vectors.ton_webhooks;
  assert.equal(ton.vectors.length, 16);

  for (const vec of ton.vectors) {
    const verified = verifyPaymosWebhook({
      secret: ton.secret,
      signatureHeader: vec.header,
      rawBody: vec.raw_body,
      nowSeconds: ton.now,
      toleranceSeconds: 300,
      strictEventType: true,
    });
    assert.equal(verified.ok, true, `TON vector ${vec.name} failed verification`);
    assert.equal(verified.event.event_id, vec.event_id);
    assert.equal(verified.event.event_type, vec.event_type);
    assert.equal(verified.event.version, vec.version);
    for (const assertion of vec.expect) {
      const actual = readNestedPath(verified.event.data, assertion.path);
      assert.deepEqual(
        actual,
        assertion.value,
        `TON vector ${vec.name} mismatch at ${assertion.path.join(".")}`,
      );
    }
  }
});

test("problem_details and invoice payment_url conformance vectors", () => {
  const flatRaw = JSON.stringify(contract.vectors.problem_details.flat);
  const flatParsed = parseProblemDetails(flatRaw);
  assert.ok(flatParsed !== null);
  assert.equal(flatParsed.status, 409);
  assert.equal(flatParsed.code, "conflict");
  assert.equal(flatParsed.field, "client_request_id");
  assert.equal(flatParsed.category, "conflict");

  const multiRaw = JSON.stringify(contract.vectors.problem_details.multi);
  const multiParsed = parseProblemDetails(multiRaw);
  assert.ok(multiParsed !== null);
  assert.equal(multiParsed.status, 400);
  assert.equal(multiParsed.code, "validation_failed");
  const firstProblemItem = multiParsed.errors?.at(0);
  assert.ok(firstProblemItem !== undefined);
  assert.equal(firstProblemItem.code, "field_required");
  assert.equal(firstProblemItem.field, "address");

  for (const [statusKey, expectedCategory] of Object.entries(contract.errors)) {
    assert.equal(getPaymosHttpErrorCategory(Number(statusKey)), expectedCategory);
  }

  for (const key of [
    "create_single_product",
    "create_multi_product",
    "legacy_without_products",
    "null_products",
  ]) {
    const resp = contract.vectors.invoices[key].response;
    const urlCheck = validateCheckoutUrl(resp.payment_url);
    assert.equal(urlCheck.valid, true, `Expected valid payment_url for ${key}`);
    assert.equal(urlCheck.invoiceId, resp.invoice_id);
    assert.equal(isPaymosInvoiceStatus(resp.status), true);
  }
});

test("canonical Paymos catalog invariants (assets, networks, 45 fiats, 9 statuses, 18 webhook events)", () => {
  assert.deepEqual(PAYMOS_STABLECOINS, ["USDT", "USDC", "USD1", "DAI"]);
  assert.deepEqual(PAYMOS_GOLD_BACKED_ASSETS, ["XAUT"]);
  const [goldAsset] = PAYMOS_GOLD_BACKED_ASSETS;
  assert.equal(isPaymosStablecoin("USDT"), true);
  assert.equal(isPaymosStablecoin(goldAsset), false);
  assert.equal(isPaymosGoldBackedAsset(goldAsset), true);
  assert.equal(isPaymosCryptoAsset(goldAsset), true);
  assert.equal(getPaymosCurrencyDecimals("USDT"), 2);
  assert.equal(getPaymosCurrencyDecimals("XAUT"), 6);

  assert.equal(PAYMOS_DEPOSIT_NETWORKS.length, 13);
  assert.equal(PAYMOS_WITHDRAWAL_NETWORKS.length, 11);
  assert.equal(PAYMOS_PAYMENT_CHANNEL_NETWORKS.length, 11);
  assert.deepEqual(PAYMOS_DEPOSIT_ONLY_NETWORKS, ["NEAR", "SUI"]);
  assert.equal(isPaymosDepositNetwork("NEAR"), true);
  assert.equal(isPaymosDepositNetwork("SUI"), true);
  assert.equal(isPaymosWithdrawalNetwork("NEAR"), false);
  assert.equal(isPaymosWithdrawalNetwork("SUI"), false);
  assert.equal(isPaymosPaymentChannelNetwork("NEAR"), false);
  assert.equal(isPaymosPaymentChannelNetwork("SUI"), false);
  assert.equal(isPaymosDepositOnlyNetwork("NEAR"), true);
  assert.equal(isPaymosDepositOnlyNetwork("TON"), false);

  assert.equal(PAYMOS_FIAT_CURRENCIES.length, 45);
  assert.equal(PAYMOS_ZERO_DECIMAL_FIAT_CURRENCIES.length, 4);
  assert.equal(PAYMOS_THREE_DECIMAL_FIAT_CURRENCIES.length, 2);
  assert.equal(getPaymosCurrencyDecimals("JPY"), 0);
  assert.equal(getPaymosCurrencyDecimals("KRW"), 0);
  assert.equal(getPaymosCurrencyDecimals("VND"), 0);
  assert.equal(getPaymosCurrencyDecimals("CLP"), 0);
  assert.equal(getPaymosCurrencyDecimals("BHD"), 3);
  assert.equal(getPaymosCurrencyDecimals("KWD"), 3);
  assert.equal(getPaymosCurrencyDecimals("USD"), 2);
  assert.equal(isPaymosFiatCurrency("USD"), true);
  assert.equal(isPaymosFiatCurrency("USDT"), false);

  assert.equal(PAYMOS_INVOICE_STATUSES.length, 9);
  assert.equal(PAYMOS_WEBHOOK_EVENTS.length, 18);
  for (const evt of PAYMOS_WEBHOOK_EVENTS) {
    assert.equal(isPaymosWebhookEventType(evt), true);
  }
});
