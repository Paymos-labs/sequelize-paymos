# Changelog

All notable changes to `@paymos/sequelize` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.2] - 2026-12-28

- fix(plugins): make CI and tests version-agnostic across 6 Tier-2 mirrors

## [1.0.1] - 2026-12-28

- fix(plugins): document cross-environment isolation releases for 9 newly onboarded mirrors

### Security
- Enforce fail-closed environment (`live` vs `sandbox`) isolation and strict boolean `is_test` verification across webhook event persistence and invoice state projection.

## [1.0.0] - 2026-12-20

### Added

- Sequelize 6 models (`initPaymosModels`) for `PaymosWebhookEventRecord`, `PaymosInvoiceRecord`, and `PaymosPaymentChannelRecord` with strict validations, unique constraints, indexes, optimistic locking (`version`), and validated custom table prefixes.
- `SequelizePaymosWebhookStore` with transactional claim-before-dispatch deduplication, 128-bit `owner_token` ownership checks on `markProcessed`/`markFailed`/`rollbackClaim`, expired-claim pruning, and monotonic invoice state projection (`applyWebhookEvent`) preventing late out-of-order regressions.
- Fail-closed `X-Webhook-Signature` verifier supporting dual-secret rotation, constant-time evaluation across all `(secret, v1)` pairs, dummy HMAC constant-work fallback, `0..86400s` tolerance (including `0`), 1 MiB pre-buffering body cap, `Content-Encoding` enforcement (RFC 9457 `415`), ASCII-only OWS trimming, and RFC 9457 `ProblemDetails` builder.
- Canonical Paymos Merchant API v1 HMAC-SHA256 request signer (`https://api.paymos.io`), RFC 3986 encode-before-sort query canonicalizer, 6-pass percent-decoded route/role/environment validator, and Hosted Checkout URL validator (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`).
- Canonical Paymos catalog covering 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`), gold-backed `XAUT` (strictly separate), 13 deposit networks vs. 11 withdrawal and Payment Channel networks (`NEAR`/`SUI` deposit-only), 45 ISO 4217 fiat currencies, 9 canonical invoice statuses, and 18 canonical webhook event types.
- Strictly `O(N)` fail-closed secret redactor with monotonic ANSI/C1 watermark scanning, multi-view control stripping, quote-parity RFC 9110 challenge preservation, and Aho-Corasick explicit secret matching.
- Dual ESM and CJS distribution with strict TypeScript `.d.ts` declarations and zero runtime dependencies.
