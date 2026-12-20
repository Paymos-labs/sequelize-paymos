# `@paymos/sequelize`

Production-grade, zero-dependency **Sequelize 6** persistence, atomic webhook deduplication, monotonic invoice state tracking, canonical HMAC-SHA256 request signing, and fail-closed `O(N)` secret redaction for [Paymos](https://paymos.io/docs/overview).

- **Zero runtime dependencies** (`dependencies: {}`, `peerDependencies: { "sequelize": "^6.37.0" }`)
- **Dual ESM + CJS** with strict TypeScript `.d.ts` declarations (`Node >= 20`)
- **Dialect-portable Sequelize 6 models** tested against real SQLite, designed for PostgreSQL, MySQL, MariaDB, SQLite, and MSSQL

## About Paymos

[Paymos](https://paymos.io/docs/overview) is a custodial crypto payment processor with unified double-entry merchant balances per asset and self-serve onboarding with no KYC/KYB gating Sandbox or Production at sign-up. Paymos settles **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimal places) and gold-backed `XAUT` (6 invoice decimal places)** across **13 mainnet deposit networks** (**11 withdrawal and Payment Channel networks**; `NEAR` and `SUI` are deposit-only) with invoicing in **45 ISO 4217 fiat currencies** or supported crypto assets. Incoming transfers carry a **1.0%** standard processing fee (reduced down to **0.3%** on request for high-volume merchants; configurable 0-100% payer pass-through) and **0%** Paymos withdrawal commission (disclosed subsidised network fee only).

Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) share the single API host `https://api.paymos.io`.

## Installation

```bash
npm install @paymos/sequelize sequelize
```

## Quick Start

### 1. Initialize Sequelize 6 Models

`initPaymosModels` creates isolated per-instance model classes with strict validators, unique constraints, indexes, optimistic locking (`version`), and optional SQL-identifier-validated table prefixes (`^[a-z][a-z0-9_]{0,31}$`).

```ts
import { Sequelize } from "sequelize";
import { initPaymosModels, SequelizePaymosWebhookStore } from "@paymos/sequelize";

const sequelize = new Sequelize(process.env.DATABASE_URL!);

const models = initPaymosModels(sequelize, {
  tablePrefix: "billing_", // optional: creates billing_paymos_webhook_events, billing_paymos_invoices, billing_paymos_payment_channels
});

await models.sync();

const webhookStore = new SequelizePaymosWebhookStore(sequelize, models, {
  claimTtlSeconds: 86_400,
  processingTimeoutSeconds: 300,
});
```

### 2. Verify, Deduplicate, and Project Paymos Webhooks

```ts
import type { IncomingMessage, ServerResponse } from "node:http";
import {
  buildProblemDetailsHttpResponse,
  readRawWebhookBody,
  verifyWebhookHttpRequest,
} from "@paymos/sequelize";

export async function handlePaymosWebhook(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const bodyResult = await readRawWebhookBody(req, {
    contentLengthHeader: req.headers["content-length"],
    maxBodyBytes: 1_048_576, // 1 MiB cap enforced before buffering
  });
  if (!bodyResult.ok) {
    const problem = buildProblemDetailsHttpResponse({
      status: bodyResult.status,
      code: bodyResult.reason,
      title:
        bodyResult.status === 413
          ? "Payload Too Large"
          : bodyResult.status === 408
            ? "Request Timeout"
            : "Bad Request",
      detail: bodyResult.message,
    });
    res.writeHead(problem.status, problem.headers).end(problem.body);
    return;
  }

  const verified = verifyWebhookHttpRequest({
    method: req.method,
    headers: req.headers,
    rawBody: bodyResult.rawBody,
    secret: process.env.PAYMOS_WEBHOOK_SECRET,
    previousSecret: process.env.PAYMOS_WEBHOOK_PREVIOUS_SECRET,
    toleranceSeconds: 300, // 0..86400s supported (including 0)
  });
  if (!verified.ok) {
    res.writeHead(verified.response.status, verified.response.headers).end(verified.response.body);
    return;
  }

  // Atomic transactional claim-before-dispatch with per-claim 128-bit owner_token
  const outcome = await webhookStore.processVerifiedWebhook(
    verified.event,
    verified.payloadSha256,
    async (event) => {
      // Monotonic projection: late out-of-order webhooks never regress terminal statuses
      return webhookStore.applyWebhookEvent(event);
    },
  );

  res
    .writeHead(200, { "Content-Type": "application/json; charset=utf-8" })
    .end(JSON.stringify({ status: outcome.status, event_id: outcome.eventId }));
}
```

### 3. Sign Canonical Paymos Merchant API v1 Requests

```ts
import { PAYMOS_API_BASE_URL, signPaymosRequest } from "@paymos/sequelize";

const body = JSON.stringify({
  project_id: "prj_1",
  amount: "47.00",
  currency: "USD",
  external_order_id: "order-1001",
});

const signed = signPaymosRequest({
  apiKey: process.env.PAYMOS_API_KEY!,
  apiSecret: process.env.PAYMOS_API_SECRET!,
  method: "POST",
  path: "/v1/invoices",
  body,
});

const response = await fetch(`${PAYMOS_API_BASE_URL}${signed.path}`, {
  method: signed.method,
  headers: {
    "Content-Type": "application/json",
    ...signed.headers, // Authorization: HMAC-SHA256 {api_key}:{base64}, X-Request-Timestamp: {unix}
  },
  body,
});
```

## Schema Overview

| Model | Default Table | Key Guarantees |
| --- | --- | --- |
| `PaymosWebhookEventRecord` | `paymos_webhook_events` | Primary key `event_id`, 64-lower-hex `payload_sha256`, `status` (`processing` \| `processed` \| `failed`), random 32-hex `owner_token`, `received_at`, `processed_at`, `expires_at` |
| `PaymosInvoiceRecord` | `paymos_invoices` | Primary key `invoice_id` (`inv_*`), indexed `external_order_id`, strict 9 canonical wire statuses (`awaiting_client`, `awaiting_payment`, `confirming`, `underpaid_waiting`, `paid`, `paid_over`, `underpaid`, `expired`, `cancelled`), canonical decimal-string `amount_decimal` (never float), validated 50-currency allowlist, strict Hosted Checkout `payment_url` allowlist (`https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}`), Sequelize optimistic locking (`version`), monotonic terminal state protection, additive `paid_late_at` |
| `PaymosPaymentChannelRecord` | `paymos_payment_channels` | Primary key `channel_id`, unique `(project_id, external_id)`, strict 11 channel/withdrawal networks (rejects deposit-only `NEAR` and `SUI`), strict 5 settlement assets (4 stablecoins `USDT`/`USDC`/`USD1`/`DAI` or gold-backed `XAUT`), `address`, `is_blocked` |

## Subpath Exports

- `@paymos/sequelize` — Full public API
- `@paymos/sequelize/models` — `initPaymosModels`, `PaymosWebhookEventRecord`, `PaymosInvoiceRecord`, `PaymosPaymentChannelRecord`
- `@paymos/sequelize/dedup-store` — `SequelizePaymosWebhookStore`, `generateOwnerToken`
- `@paymos/sequelize/webhook` — `verifyPaymosWebhook`, `verifyPaymosWebhookSignature`, `verifyWebhookHttpRequest`, `readRawWebhookBody`, `createProblemDetails`, `parseProblemDetails`
- `@paymos/sequelize/signing` — `signPaymosRequest`, `buildCanonicalQuery`, `canonicalizeQuery`, `computeBodyHash`, `validateApiKeyPair`, `assertKeyScopeForPath`
- `@paymos/sequelize/url` — `normalizeApiBaseUrl`, `validateCheckoutUrl`, `assertCheckoutUrl`, `validateDecimalAmount`, `validateTablePrefix`
- `@paymos/sequelize/catalog` — Canonical Paymos assets, networks, 45 fiats, 9 invoice statuses, 18 webhook events, `canTransitionInvoiceStatus`
- `@paymos/sequelize/redactor` — Strict `O(N)` fail-closed `redactSecrets`, `sanitizeForDisplay`, `redactAndTruncate`, `scrubControlChars`, `maskKey`

## Documentation & Resources

- [Paymos API Overview](https://paymos.io/docs/overview)
- [Server SDKs & Contract](https://paymos.io/docs/server-sdks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Webhook Events Reference](https://paymos.io/docs/webhooks)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)
- [Paymos Pricing](https://paymos.io/pricing)

## License

MIT © 2026 Paymos Labs
