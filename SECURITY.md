# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@paymos.io**.

Do **not** open a public GitHub issue for security vulnerabilities. Include a clear description of the issue, reproduction steps, and affected versions. Paymos Labs acknowledges reports promptly and coordinates responsible disclosure.

## Security Guarantees in `@paymos/sequelize`

- **Zero runtime dependencies:** `dependencies` is empty (`{}`); only `sequelize` (`^6.37.0`) is declared as a `peerDependency`.
- **Fail-closed webhook verification:** Validates canonical `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`, `t > 0`) in non-short-circuiting constant time across all `(secret, v1)` pairs, runs a constant-work dummy HMAC when secrets are missing or invalid (eliminating secret-presence and timing oracles), caps payloads at 1 MiB prior to buffering, rejects non-identity `Content-Encoding` with RFC 9457 `415`, and rejects duplicate or legacy alias headers.
- **Transactional claim-before-dispatch deduplication:** Acquires claims inside Sequelize transactions with per-claim random 128-bit `owner_token` values so rollback only releases the caller's own claim.
- **Monotonic terminal invoice protection:** Prevents late out-of-order non-terminal webhooks from regressing `paid`, `paid_over`, `underpaid`, `expired`, or `cancelled` invoice rows, backed by Sequelize optimistic locking (`version`).
- **Strict SQL identifier and decimal validation:** Validates custom table prefixes (`^[a-z][a-z0-9_]{0,31}$`) and stores monetary amounts as validated canonical decimal strings (never floating-point numbers).
- **Strict `O(N)` fail-closed secret redaction:** Redacts Paymos API credentials, auth headers, webhook `v1=` signatures, and caller-supplied secrets across multi-pass escape and ANSI/control-spliced views without catastrophic regex backtracking.
