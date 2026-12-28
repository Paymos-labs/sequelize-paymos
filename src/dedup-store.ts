import { randomBytes } from "node:crypto";
import {
  Op,
  UniqueConstraintError,
  type InferAttributes,
  type Sequelize,
  type Transaction,
  type WhereOptions,
} from "sequelize";
import {
  canTransitionInvoiceStatus,
  isPaymosCurrency,
  isPaymosInvoiceStatus,
  MAX_UNIX_TIMESTAMP_SECONDS,
  MIN_UNIX_TIMESTAMP_SECONDS,
  PAYMOS_INVOICE_EVENT_STATUS_MAP,
  PAYMOS_INVOICE_WEBHOOK_EVENTS,
  type PaymosCurrency,
  type PaymosInvoiceStatus,
  type PaymosInvoiceWebhookEventType,
} from "./catalog.js";
import type {
  PaymosInvoiceRecord,
  PaymosModels,
  PaymosWebhookEventRecord,
  WebhookEventRecordStatus,
} from "./models.js";
import { assertCheckoutUrl, validateDecimalAmount, validateExternalId, validateInvoiceId, validateProjectId } from "./url.js";
import {
  computeWebhookPayloadSha256,
  type PaymosWebhookEnvironment,
  type PaymosWebhookEvent,
} from "./webhook.js";

const EVENT_ID_RE = /^[\x21-\x7e]{1,128}$/;
const SHA256_LOWER_HEX_RE = /^[0-9a-f]{64}$/;
const OWNER_TOKEN_HEX_RE = /^[0-9a-f]{32}$/;
const INVOICE_WEBHOOK_EVENT_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_WEBHOOK_EVENTS);

export const DEFAULT_CLAIM_TTL_SECONDS = 86_400; // 24 hours
export const MIN_CLAIM_TTL_SECONDS = 60;
export const MAX_CLAIM_TTL_SECONDS = 2_592_000; // 30 days
export const DEFAULT_PROCESSING_TIMEOUT_SECONDS = 300; // 5 minutes

export interface SequelizePaymosWebhookStoreOptions {
  /** Dedup retention window in seconds (`60..2592000`, default `86400`). */
  readonly claimTtlSeconds?: number | undefined;
  /** In-flight processing claim timeout before safe reclaim (`5..86400`, default `300`). */
  readonly processingTimeoutSeconds?: number | undefined;
  /** Optional expected Paymos environment (`"live"` or `"sandbox"`). Rejects mismatched `is_test` fail-closed. */
  readonly expectedEnvironment?: PaymosWebhookEnvironment | undefined;
  /** Optional deterministic clock for tests. Defaults to `() => new Date()`. */
  readonly clock?: (() => Date) | undefined;
}

export interface TryAcquireOptions {
  readonly eventType?: string | undefined;
  readonly ttlSeconds?: number | undefined;
  readonly transaction?: Transaction | undefined;
}

export type TryAcquireResult =
  | {
      readonly acquired: true;
      readonly eventId: string;
      readonly ownerToken: string;
      readonly reclaimed: boolean;
    }
  | {
      readonly acquired: false;
      readonly eventId: string;
      readonly reason: "already_processed" | "in_progress";
      readonly existingStatus: WebhookEventRecordStatus;
      readonly payloadMismatch: boolean;
    };

export interface ClaimMutationOptions {
  readonly transaction?: Transaction | undefined;
}

export interface InvoiceProjectionDefaults {
  readonly external_order_id?: string | undefined;
  readonly amount_decimal?: string | undefined;
  readonly currency?: PaymosCurrency | undefined;
  readonly project_id?: string | null | undefined;
  readonly payment_url?: string | null | undefined;
  readonly is_test?: boolean | undefined;
}

export interface ApplyWebhookEventOptions {
  readonly transaction?: Transaction | undefined;
  readonly defaults?: InvoiceProjectionDefaults | undefined;
}

export type ApplyWebhookEventResult =
  | {
      readonly action: "created" | "updated" | "idempotent" | "marked_paid_late";
      readonly invoice: PaymosInvoiceRecord;
      readonly previousStatus: PaymosInvoiceStatus | null;
      readonly currentStatus: PaymosInvoiceStatus;
    }
  | {
      readonly action: "ignored_regression";
      readonly invoice: PaymosInvoiceRecord;
      readonly previousStatus: PaymosInvoiceStatus;
      readonly currentStatus: PaymosInvoiceStatus;
      readonly attemptedStatus: PaymosInvoiceStatus;
    }
  | {
      readonly action: "unhandled_event_type";
      readonly eventType: string;
    };

export type ProcessVerifiedWebhookResult<TResult = void> =
  | {
      readonly status: "processed";
      readonly eventId: string;
      readonly ownerToken: string;
      readonly result: TResult;
    }
  | {
      readonly status: "duplicate";
      readonly eventId: string;
      readonly reason: "already_processed" | "in_progress";
      readonly existingStatus: WebhookEventRecordStatus;
      readonly payloadMismatch: boolean;
    };

/** Generates a cryptographically random 128-bit (32 lower-hex) claim ownership token. */
export function generateOwnerToken(): string {
  return randomBytes(16).toString("hex");
}

function assertValidEventId(eventId: unknown): string {
  if (
    typeof eventId !== "string" ||
    !EVENT_ID_RE.test(eventId) ||
    eventId.includes("/") ||
    eventId.includes("\\")
  ) {
    throw new RangeError("eventId must be a non-empty printable ASCII identifier (1-128 chars).");
  }
  return eventId;
}

function assertValidPayloadSha256(hash: unknown): string {
  if (typeof hash !== "string" || !SHA256_LOWER_HEX_RE.test(hash)) {
    throw new RangeError("payloadHash must be a 64-character lowercase hex SHA-256 digest.");
  }
  return hash;
}

function assertValidOwnerToken(token: unknown): string {
  if (typeof token !== "string" || !OWNER_TOKEN_HEX_RE.test(token)) {
    throw new RangeError("ownerToken must be a 32-character lowercase hex string.");
  }
  return token;
}

function isUniqueConstraintFailure(err: unknown): boolean {
  if (err instanceof UniqueConstraintError) return true;
  if (err !== null && typeof err === "object") {
    const rec = err as { name?: unknown; parent?: { code?: unknown; errno?: unknown } };
    if (rec.name === "SequelizeUniqueConstraintError") return true;
    const code = rec.parent?.code;
    if (
      code === "SQLITE_CONSTRAINT" ||
      code === "SQLITE_CONSTRAINT_PRIMARYKEY" ||
      code === "SQLITE_CONSTRAINT_UNIQUE" ||
      code === "23505" ||
      code === "ER_DUP_ENTRY"
    ) {
      return true;
    }
  }
  return false;
}

function asPlainObject(val: unknown): Record<string, unknown> | null {
  if (val !== null && typeof val === "object" && !Array.isArray(val)) {
    return val as Record<string, unknown>;
  }
  return null;
}

function extractInvoiceFieldsFromEvent(
  event: PaymosWebhookEvent<Record<string, unknown>>,
  defaults?: InvoiceProjectionDefaults,
): {
  readonly invoiceId: string;
  readonly targetStatus: PaymosInvoiceStatus | null;
  readonly isPaidLate: boolean;
  readonly externalOrderId: string | undefined;
  readonly amountDecimal: string | undefined;
  readonly currency: PaymosCurrency | undefined;
  readonly projectId: string | null | undefined;
  readonly paymentUrl: string | null | undefined;
  readonly isTest: boolean;
} {
  const data = asPlainObject(event.data) ?? {};
  const orderObj = asPlainObject(data.order);
  const paymentObj = asPlainObject(data.payment);

  const invoiceId = validateInvoiceId(data.invoice_id);
  const isPaidLate = event.event_type === "invoice.paid_late";

  let targetStatus: PaymosInvoiceStatus | null = null;
  if (isPaidLate) {
    if (data.status !== undefined && data.status !== null) {
      if (typeof data.status !== "string" || !isPaymosInvoiceStatus(data.status)) {
        throw new RangeError(
          `Webhook event "${event.event_type}" contains an invalid data.status value.`,
        );
      }
      targetStatus = data.status;
    }
  } else {
    const mapped = PAYMOS_INVOICE_EVENT_STATUS_MAP[event.event_type as PaymosInvoiceWebhookEventType];
    if (mapped === undefined) {
      throw new RangeError(
        `Unknown status-transitioning invoice webhook event type "${event.event_type}".`,
      );
    }
    if (data.status !== undefined && data.status !== null) {
      if (typeof data.status !== "string" || !isPaymosInvoiceStatus(data.status)) {
        throw new RangeError(
          `Webhook event "${event.event_type}" contains an invalid data.status value.`,
        );
      }
      if (data.status !== mapped) {
        throw new RangeError(
          `Webhook event "${event.event_type}" has conflicting data.status "${data.status}" (expected "${mapped}").`,
        );
      }
    }
    targetStatus = mapped;
  }

  const rawExternalOrderId =
    (typeof orderObj?.external_id === "string" ? orderObj.external_id : undefined) ??
    (typeof data.external_order_id === "string" ? data.external_order_id : undefined) ??
    defaults?.external_order_id;
  const externalOrderId =
    rawExternalOrderId !== undefined
      ? validateExternalId(rawExternalOrderId, "external_order_id")
      : undefined;

  // Extract (amount, currency) strictly as a paired tuple from the SAME source
  // (`order` -> `payment` -> `data` -> `defaults`) so mismatched sources are never combined.
  const amountCurrencySources: readonly (readonly [unknown, unknown])[] = [
    [orderObj?.amount, orderObj?.currency],
    [paymentObj?.expected, paymentObj?.currency],
    [data.amount, data.currency],
    [defaults?.amount_decimal, defaults?.currency],
  ];
  let currency: PaymosCurrency | undefined;
  let amountDecimal: string | undefined;
  for (const [rawAmt, rawCur] of amountCurrencySources) {
    const hasAmt = rawAmt !== undefined && rawAmt !== null;
    const hasCur = rawCur !== undefined && rawCur !== null;
    if (!hasAmt && !hasCur) {
      continue;
    }
    if (hasAmt && hasCur) {
      if (typeof rawCur !== "string") {
        throw new RangeError("Webhook invoice event currency must be a string.");
      }
      const normalized = rawCur.trim().toUpperCase();
      if (!isPaymosCurrency(normalized)) {
        throw new RangeError("Webhook invoice event contains an unsupported currency.");
      }
      currency = normalized;
      amountDecimal = validateDecimalAmount(rawAmt, normalized);
      break;
    }
  }

  const rawProjectId =
    typeof data.project_id === "string" ? data.project_id : defaults?.project_id;
  const projectId =
    rawProjectId === undefined
      ? undefined
      : rawProjectId === null
        ? null
        : validateProjectId(rawProjectId);

  const rawPaymentUrl =
    typeof data.payment_url === "string" ? data.payment_url : defaults?.payment_url;
  const paymentUrl =
    rawPaymentUrl === undefined
      ? undefined
      : rawPaymentUrl === null
        ? null
        : assertCheckoutUrl(rawPaymentUrl, invoiceId).url;

  if (typeof data.is_test !== "boolean") {
    throw new RangeError(
      `Webhook event "${event.event_type}" must include a strict boolean data.is_test field.`,
    );
  }
  if (defaults?.is_test !== undefined) {
    if (typeof defaults.is_test !== "boolean") {
      throw new RangeError("InvoiceProjectionDefaults.is_test must be a strict boolean.");
    }
    if (defaults.is_test !== data.is_test) {
      throw new RangeError(
        `Webhook invoice environment mismatch: defaults.is_test=${String(defaults.is_test)}, event is_test=${String(data.is_test)}.`,
      );
    }
  }
  const isTest: boolean = data.is_test;

  return {
    invoiceId,
    targetStatus,
    isPaidLate,
    externalOrderId,
    amountDecimal,
    currency,
    projectId,
    paymentUrl,
    isTest,
  };
}

/**
 * Production Sequelize 6 webhook deduplication store and monotonic invoice projector.
 *
 * Guarantees:
 * - Atomic transactional claim-before-dispatch (`tryAcquire`) using SQL primary-key uniqueness
 *   and nested savepoints so PostgreSQL/MySQL/SQLite transactions remain healthy on conflict.
 * - Per-claim 128-bit `owner_token` verification on `markProcessed`, `markFailed`, and
 *   `rollbackClaim` so a failing worker can NEVER remove another worker's claim or a
 *   completed event.
 * - Monotonic invoice projection (`applyWebhookEvent`) enforcing terminal state protection
 *   and Sequelize optimistic locking (`version`).
 */
export class SequelizePaymosWebhookStore {
  private readonly sequelize: Sequelize;
  private readonly models: PaymosModels;
  private readonly claimTtlSeconds: number;
  private readonly processingTimeoutSeconds: number;
  private readonly expectedEnvironment: PaymosWebhookEnvironment | undefined;
  private readonly clock: () => Date;
  private readonly isSqlite: boolean;
  private sqliteTxTail: Promise<void> = Promise.resolve();

  constructor(
    sequelize: Sequelize,
    models: PaymosModels,
    options: SequelizePaymosWebhookStoreOptions = {},
  ) {
    if (
      sequelize === null ||
      sequelize === undefined ||
      typeof sequelize !== "object" ||
      typeof sequelize.transaction !== "function"
    ) {
      throw new TypeError("A valid Sequelize 6 instance is required.");
    }
    if (!models || !models.PaymosWebhookEventRecord || !models.PaymosInvoiceRecord) {
      throw new TypeError("Initialized PaymosModels from initPaymosModels() are required.");
    }

    const claimTtl = options.claimTtlSeconds ?? DEFAULT_CLAIM_TTL_SECONDS;
    if (
      !Number.isSafeInteger(claimTtl) ||
      claimTtl < MIN_CLAIM_TTL_SECONDS ||
      claimTtl > MAX_CLAIM_TTL_SECONDS
    ) {
      throw new RangeError(
        `claimTtlSeconds must be an integer between ${MIN_CLAIM_TTL_SECONDS} and ${MAX_CLAIM_TTL_SECONDS}.`,
      );
    }

    const procTimeout = options.processingTimeoutSeconds ?? DEFAULT_PROCESSING_TIMEOUT_SECONDS;
    if (!Number.isSafeInteger(procTimeout) || procTimeout < 5 || procTimeout > 86_400) {
      throw new RangeError("processingTimeoutSeconds must be an integer between 5 and 86400.");
    }

    if (
      options.expectedEnvironment !== undefined &&
      options.expectedEnvironment !== "live" &&
      options.expectedEnvironment !== "sandbox"
    ) {
      throw new RangeError('expectedEnvironment must be either "live" or "sandbox".');
    }

    this.sequelize = sequelize;
    this.models = models;
    this.claimTtlSeconds = claimTtl;
    this.processingTimeoutSeconds = procTimeout;
    this.expectedEnvironment = options.expectedEnvironment;
    this.clock = options.clock ?? (() => new Date());
    this.isSqlite =
      typeof sequelize.getDialect === "function" && sequelize.getDialect() === "sqlite";
  }

  private assertEventEnvironment(
    event: PaymosWebhookEvent<Record<string, unknown>>,
    requireStrictIsTest: boolean,
  ): void {
    const rawData = asPlainObject(event.data);
    if (
      rawData !== null &&
      Object.prototype.hasOwnProperty.call(rawData, "is_test") &&
      typeof rawData.is_test !== "boolean"
    ) {
      throw new RangeError(
        `Webhook event "${event.event_type}" data.is_test must be a strict boolean.`,
      );
    }
    if (this.expectedEnvironment !== undefined || requireStrictIsTest) {
      if (rawData === null || typeof rawData.is_test !== "boolean") {
        throw new RangeError(
          `Webhook event "${event.event_type}" must include a strict boolean data.is_test field.`,
        );
      }
      if (this.expectedEnvironment !== undefined) {
        const expectedIsTest = this.expectedEnvironment === "sandbox";
        if (rawData.is_test !== expectedIsTest) {
          throw new RangeError(
            `Webhook environment mismatch: store expects ${this.expectedEnvironment} (is_test=${String(expectedIsTest)}), event has is_test=${String(rawData.is_test)}.`,
          );
        }
      }
    }
  }

  private async withSqliteLock<T>(
    externalTx: Transaction | undefined,
    work: () => Promise<T>,
  ): Promise<T> {
    if (!this.isSqlite || externalTx !== undefined) {
      return work();
    }
    // SQLite shares a single writer handle (especially for :memory:), so serialize
    // store-managed queries and transactions to prevent overlapping transaction errors.
    const prev = this.sqliteTxTail;
    let release!: () => void;
    this.sqliteTxTail = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await work();
    } finally {
      release();
    }
  }

  private async withTransaction<T>(
    externalTx: Transaction | undefined,
    work: (tx: Transaction) => Promise<T>,
  ): Promise<T> {
    if (externalTx !== undefined) {
      return work(externalTx);
    }
    return this.withSqliteLock(undefined, () => this.sequelize.transaction(work));
  }

  /**
   * Atomically claims `eventId` before dispatching downstream business logic.
   *
   * Catches `UniqueConstraintError` cleanly inside a nested savepoint, rejects null/blank
   * IDs, detects payload hash mismatches on duplicates, and safely reclaims only failed or
   * expired/timed-out claims using an optimistic `WHERE owner_token = existing.owner_token`
   * conditional update.
   */
  async tryAcquire(
    eventId: string,
    payloadHash: string,
    ownerToken?: string,
    options: TryAcquireOptions = {},
  ): Promise<TryAcquireResult> {
    const cleanEventId = assertValidEventId(eventId);
    const cleanHash = assertValidPayloadSha256(payloadHash);
    const cleanOwnerToken =
      ownerToken === undefined ? generateOwnerToken() : assertValidOwnerToken(ownerToken);

    const ttlSeconds = options.ttlSeconds ?? this.claimTtlSeconds;
    if (
      !Number.isSafeInteger(ttlSeconds) ||
      ttlSeconds < MIN_CLAIM_TTL_SECONDS ||
      ttlSeconds > MAX_CLAIM_TTL_SECONDS
    ) {
      throw new RangeError(
        `ttlSeconds must be an integer between ${MIN_CLAIM_TTL_SECONDS} and ${MAX_CLAIM_TTL_SECONDS}.`,
      );
    }

    const eventType = options.eventType ?? "webhook.event";
    const now = this.clock();
    const expiresAt = new Date(now.getTime() + ttlSeconds * 1000);
    const WebhookModel = this.models.PaymosWebhookEventRecord;

    return this.withTransaction(options.transaction, async (tx) => {
      try {
        await this.sequelize.transaction({ transaction: tx }, async (savepointTx) => {
          await WebhookModel.create(
            {
              event_id: cleanEventId,
              event_type: eventType,
              payload_sha256: cleanHash,
              status: "processing",
              owner_token: cleanOwnerToken,
              received_at: now,
              processed_at: null,
              expires_at: expiresAt,
            },
            { transaction: savepointTx },
          );
        });
        return Object.freeze({
          acquired: true as const,
          eventId: cleanEventId,
          ownerToken: cleanOwnerToken,
          reclaimed: false,
        });
      } catch (err) {
        if (!isUniqueConstraintFailure(err)) {
          throw err;
        }
      }

      const existing = await WebhookModel.findByPk(cleanEventId, { transaction: tx });
      if (existing === null) {
        // Rare race where the conflicting claim rolled back between INSERT and SELECT; retry once.
        try {
          await this.sequelize.transaction({ transaction: tx }, async (savepointTx) => {
            await WebhookModel.create(
              {
                event_id: cleanEventId,
                event_type: eventType,
                payload_sha256: cleanHash,
                status: "processing",
                owner_token: cleanOwnerToken,
                received_at: now,
                processed_at: null,
                expires_at: expiresAt,
              },
              { transaction: savepointTx },
            );
          });
          return Object.freeze({
            acquired: true as const,
            eventId: cleanEventId,
            ownerToken: cleanOwnerToken,
            reclaimed: false,
          });
        } catch (retryErr) {
          if (!isUniqueConstraintFailure(retryErr)) throw retryErr;
          return Object.freeze({
            acquired: false as const,
            eventId: cleanEventId,
            reason: "in_progress" as const,
            existingStatus: "processing" as const,
            payloadMismatch: false,
          });
        }
      }

      const payloadMismatch = existing.payload_sha256 !== cleanHash;
      const isExpired = existing.expires_at.getTime() <= now.getTime();
      const staleCutoff = new Date(now.getTime() - this.processingTimeoutSeconds * 1000);
      const isStaleProcessing =
        existing.status === "processing" &&
        existing.received_at.getTime() <= staleCutoff.getTime();

      if (existing.status === "processed" && !isExpired) {
        return Object.freeze({
          acquired: false as const,
          eventId: cleanEventId,
          reason: "already_processed" as const,
          existingStatus: "processed" as const,
          payloadMismatch,
        });
      }

      const sameOwner = cleanOwnerToken === existing.owner_token;
      const canReclaimExpired = isExpired && !sameOwner;
      const canReclaimFailed =
        !isExpired && !payloadMismatch && existing.status === "failed" && !sameOwner;
      const canReclaimStaleProcessing =
        !isExpired && !payloadMismatch && isStaleProcessing && !sameOwner;

      if (canReclaimExpired || canReclaimFailed || canReclaimStaleProcessing) {
        const reclaimWhere: WhereOptions<InferAttributes<PaymosWebhookEventRecord>> = canReclaimExpired
          ? {
              event_id: cleanEventId,
              status: existing.status,
              owner_token: existing.owner_token,
              expires_at: { [Op.lte]: now },
            }
          : canReclaimFailed
            ? {
                event_id: cleanEventId,
                status: existing.status,
                owner_token: existing.owner_token,
                payload_sha256: cleanHash,
              }
            : {
                event_id: cleanEventId,
                status: existing.status,
                owner_token: existing.owner_token,
                payload_sha256: cleanHash,
                received_at: { [Op.lte]: staleCutoff },
              };

        const [affectedCount] = await WebhookModel.update(
          {
            event_type: eventType,
            payload_sha256: cleanHash,
            status: "processing",
            owner_token: cleanOwnerToken,
            received_at: now,
            processed_at: null,
            expires_at: expiresAt,
          },
          {
            where: reclaimWhere,
            transaction: tx,
          },
        );
        if (affectedCount === 1) {
          return Object.freeze({
            acquired: true as const,
            eventId: cleanEventId,
            ownerToken: cleanOwnerToken,
            reclaimed: true,
          });
        }

        const latest = await WebhookModel.findByPk(cleanEventId, { transaction: tx });
        if (latest !== null) {
          const latestStatus = latest.status;
          const latestMismatch = latest.payload_sha256 !== cleanHash;
          return Object.freeze({
            acquired: false as const,
            eventId: cleanEventId,
            reason:
              latestStatus === "processed"
                ? ("already_processed" as const)
                : ("in_progress" as const),
            existingStatus: latestStatus,
            payloadMismatch: latestMismatch,
          });
        }
        return Object.freeze({
          acquired: false as const,
          eventId: cleanEventId,
          reason: "in_progress" as const,
          existingStatus: "processing" as const,
          payloadMismatch: false,
        });
      }

      return Object.freeze({
        acquired: false as const,
        eventId: cleanEventId,
        reason: existing.status === "processed" ? ("already_processed" as const) : ("in_progress" as const),
        existingStatus: existing.status,
        payloadMismatch,
      });
    });
  }

  /**
   * Transitions an active claim from `"processing"` to `"processed"` ONLY if `ownerToken`
   * matches the row's `owner_token`. Returns `true` iff the caller owned the claim.
   */
  async markProcessed(
    eventId: string,
    ownerToken: string,
    options: ClaimMutationOptions = {},
  ): Promise<boolean> {
    const cleanEventId = assertValidEventId(eventId);
    const cleanOwnerToken = assertValidOwnerToken(ownerToken);
    const now = this.clock();

    return this.withSqliteLock(options.transaction, async () => {
      const [affectedCount] = await this.models.PaymosWebhookEventRecord.update(
        {
          status: "processed",
          processed_at: now,
        },
        {
          where: {
            event_id: cleanEventId,
            owner_token: cleanOwnerToken,
            status: "processing",
          },
          ...(options.transaction !== undefined ? { transaction: options.transaction } : {}),
        },
      );
      return affectedCount === 1;
    });
  }

  /**
   * Marks an active claim as `"failed"` ONLY if `ownerToken` matches the row's `owner_token`.
   * Returns `true` iff the caller owned the claim.
   */
  async markFailed(
    eventId: string,
    ownerToken: string,
    options: ClaimMutationOptions = {},
  ): Promise<boolean> {
    const cleanEventId = assertValidEventId(eventId);
    const cleanOwnerToken = assertValidOwnerToken(ownerToken);

    return this.withSqliteLock(options.transaction, async () => {
      const [affectedCount] = await this.models.PaymosWebhookEventRecord.update(
        {
          status: "failed",
        },
        {
          where: {
            event_id: cleanEventId,
            owner_token: cleanOwnerToken,
            status: "processing",
          },
          ...(options.transaction !== undefined ? { transaction: options.transaction } : {}),
        },
      );
      return affectedCount === 1;
    });
  }

  /**
   * Deletes an uncommitted `"processing"` claim ONLY if `ownerToken` matches the row's
   * `owner_token`, allowing Paymos to retry delivery without ever deleting another worker's
   * claim or an already-`"processed"` event.
   */
  async rollbackClaim(
    eventId: string,
    ownerToken: string,
    options: ClaimMutationOptions = {},
  ): Promise<boolean> {
    const cleanEventId = assertValidEventId(eventId);
    const cleanOwnerToken = assertValidOwnerToken(ownerToken);

    return this.withSqliteLock(options.transaction, async () => {
      const deletedCount = await this.models.PaymosWebhookEventRecord.destroy({
        where: {
          event_id: cleanEventId,
          owner_token: cleanOwnerToken,
          status: "processing",
        },
        ...(options.transaction !== undefined ? { transaction: options.transaction } : {}),
      });
      return deletedCount === 1;
    });
  }

  /**
   * Deletes expired webhook deduplication claims (`expires_at <= now`) and returns the
   * count of removed rows.
   */
  async pruneExpired(
    now: Date = this.clock(),
    options: ClaimMutationOptions = {},
  ): Promise<number> {
    if (!(now instanceof Date) || Number.isNaN(now.getTime())) {
      throw new RangeError("now must be a valid Date instance.");
    }
    return this.withSqliteLock(options.transaction, () =>
      this.models.PaymosWebhookEventRecord.destroy({
        where: {
          expires_at: {
            [Op.lte]: now,
          },
        },
        ...(options.transaction !== undefined ? { transaction: options.transaction } : {}),
      }),
    );
  }

  /**
   * Projects a verified Paymos invoice webhook event into `PaymosInvoiceRecord` inside a
   * Sequelize transaction with strict monotonic terminal state protection and optimistic
   * locking (`version`).
   *
   * Late out-of-order non-terminal webhooks (e.g. `invoice.awaiting_payment` or
   * `invoice.confirming` arriving after `paid`, `paid_over`, `underpaid`, `expired`, or
   * `cancelled`) NEVER regress the stored invoice status.
   */
  async applyWebhookEvent(
    verifiedEvent: PaymosWebhookEvent<Record<string, unknown>>,
    options: ApplyWebhookEventOptions = {},
  ): Promise<ApplyWebhookEventResult> {
    if (!verifiedEvent || typeof verifiedEvent !== "object") {
      throw new TypeError("verifiedEvent must be a validated PaymosWebhookEvent object.");
    }
    if (
      typeof verifiedEvent.occurred_at !== "number" ||
      !Number.isSafeInteger(verifiedEvent.occurred_at) ||
      verifiedEvent.occurred_at < MIN_UNIX_TIMESTAMP_SECONDS ||
      verifiedEvent.occurred_at > MAX_UNIX_TIMESTAMP_SECONDS
    ) {
      throw new RangeError(
        `verifiedEvent.occurred_at must be a positive Unix timestamp integer (${MIN_UNIX_TIMESTAMP_SECONDS}..${MAX_UNIX_TIMESTAMP_SECONDS}).`,
      );
    }
    if (typeof verifiedEvent.event_type !== "string" || verifiedEvent.event_type.length === 0) {
      throw new TypeError("verifiedEvent.event_type must be a non-empty string.");
    }
    if (
      verifiedEvent.event_type.startsWith("invoice.") &&
      !INVOICE_WEBHOOK_EVENT_SET.has(verifiedEvent.event_type)
    ) {
      throw new RangeError(
        `Unknown invoice webhook event type "${verifiedEvent.event_type}".`,
      );
    }
    this.assertEventEnvironment(
      verifiedEvent,
      verifiedEvent.event_type.startsWith("invoice.") ||
        verifiedEvent.event_type.startsWith("payment_channel."),
    );
    if (!verifiedEvent.event_type.startsWith("invoice.")) {
      return Object.freeze({
        action: "unhandled_event_type" as const,
        eventType: verifiedEvent.event_type,
      });
    }
    assertValidEventId(verifiedEvent.event_id);

    const extracted = extractInvoiceFieldsFromEvent(verifiedEvent, options.defaults);
    const InvoiceModel = this.models.PaymosInvoiceRecord;

    return this.withTransaction(options.transaction, async (tx) => {
      let existing = await InvoiceModel.findByPk(extracted.invoiceId, { transaction: tx });

      if (existing === null) {
        const initialStatus: PaymosInvoiceStatus =
          extracted.targetStatus ?? (extracted.isPaidLate ? "expired" : "awaiting_client");
        if (
          extracted.externalOrderId === undefined ||
          extracted.amountDecimal === undefined ||
          extracted.currency === undefined
        ) {
          throw new RangeError(
            "Cannot insert new PaymosInvoiceRecord without external_order_id, amount_decimal, and currency (provide them in event.data or options.defaults).",
          );
        }

        try {
          const created = await this.sequelize.transaction({ transaction: tx }, async (spTx) =>
            InvoiceModel.create(
              {
                invoice_id: extracted.invoiceId,
                project_id: extracted.projectId ?? null,
                external_order_id: extracted.externalOrderId!,
                status: initialStatus,
                amount_decimal: extracted.amountDecimal!,
                currency: extracted.currency!,
                payment_url: extracted.paymentUrl ?? null,
                last_event_id: verifiedEvent.event_id,
                paid_late_at: extracted.isPaidLate
                  ? new Date(verifiedEvent.occurred_at * 1000)
                  : null,
                is_test: extracted.isTest,
              },
              { transaction: spTx },
            ),
          );
          return Object.freeze({
            action: "created" as const,
            invoice: created,
            previousStatus: null,
            currentStatus: created.status,
          });
        } catch (err) {
          if (!isUniqueConstraintFailure(err)) throw err;
          existing = await InvoiceModel.findByPk(extracted.invoiceId, { transaction: tx });
          if (existing === null) throw err;
        }
      }

      const previousStatus = existing.status;
      const existingIsTest = Boolean(existing.is_test);

      if (extracted.isTest !== existingIsTest) {
        throw new RangeError(
          `Webhook invoice environment mismatch: existing invoice is_test=${String(existingIsTest)}, event is_test=${String(extracted.isTest)}.`,
        );
      }
      if (
        this.expectedEnvironment !== undefined &&
        existingIsTest !== (this.expectedEnvironment === "sandbox")
      ) {
        throw new RangeError(
          `Webhook invoice environment mismatch: store expects ${this.expectedEnvironment}, existing invoice is_test=${String(existingIsTest)}.`,
        );
      }

      // Additive late-payment marker (`invoice.paid_late`) preserves terminal status semantics.
      if (extracted.isPaidLate) {
        const paidLateDate = new Date(verifiedEvent.occurred_at * 1000);
        if (existing.paid_late_at === null) {
          existing.paid_late_at = paidLateDate;
        }
        existing.last_event_id = verifiedEvent.event_id;
        await existing.save({ transaction: tx });
        return Object.freeze({
          action: "marked_paid_late" as const,
          invoice: existing,
          previousStatus,
          currentStatus: existing.status,
        });
      }

      const targetStatus = extracted.targetStatus;
      if (targetStatus === null) {
        throw new RangeError(
          `Cannot determine canonical invoice status for webhook event "${verifiedEvent.event_type}".`,
        );
      }

      if (!canTransitionInvoiceStatus(previousStatus, targetStatus)) {
        return Object.freeze({
          action: "ignored_regression" as const,
          invoice: existing,
          previousStatus,
          currentStatus: previousStatus,
          attemptedStatus: targetStatus,
        });
      }

      if (previousStatus === targetStatus) {
        if (existing.last_event_id !== verifiedEvent.event_id) {
          existing.last_event_id = verifiedEvent.event_id;
          if (extracted.paymentUrl !== undefined && existing.payment_url === null) {
            existing.payment_url = extracted.paymentUrl;
          }
          await existing.save({ transaction: tx });
        }
        return Object.freeze({
          action: "idempotent" as const,
          invoice: existing,
          previousStatus,
          currentStatus: existing.status,
        });
      }

      existing.status = targetStatus;
      existing.last_event_id = verifiedEvent.event_id;
      if (extracted.paymentUrl !== undefined && existing.payment_url === null) {
        existing.payment_url = extracted.paymentUrl;
      }
      if (extracted.projectId !== undefined && existing.project_id === null) {
        existing.project_id = extracted.projectId;
      }
      await existing.save({ transaction: tx });

      return Object.freeze({
        action: "updated" as const,
        invoice: existing,
        previousStatus,
        currentStatus: existing.status,
      });
    });
  }

  /**
   * Executes the full atomic claim-before-dispatch lifecycle for a verified Paymos webhook:
   * 1. Claims `event.event_id` with a fresh random `owner_token`.
   * 2. Skips `handler` cleanly if duplicate (`already_processed` or `in_progress`).
   * 3. Runs `handler`; marks the claim `"processed"` on success or rolls back ONLY the
   *    caller's claim on failure so Paymos can retry delivery.
   */
  async processVerifiedWebhook<TData extends Record<string, unknown>, TResult = void>(
    verifiedEvent: PaymosWebhookEvent<TData>,
    rawBodyOrSha256: string | Uint8Array,
    handler: (
      event: PaymosWebhookEvent<TData>,
      ctx: { readonly ownerToken: string; readonly store: SequelizePaymosWebhookStore },
    ) => Promise<TResult>,
    options: { readonly ttlSeconds?: number | undefined } = {},
  ): Promise<ProcessVerifiedWebhookResult<TResult>> {
    this.assertEventEnvironment(
      verifiedEvent,
      typeof verifiedEvent?.event_type === "string" &&
        (verifiedEvent.event_type.startsWith("invoice.") ||
          verifiedEvent.event_type.startsWith("payment_channel.")),
    );

    const payloadSha256 =
      typeof rawBodyOrSha256 === "string" && SHA256_LOWER_HEX_RE.test(rawBodyOrSha256)
        ? rawBodyOrSha256
        : computeWebhookPayloadSha256(rawBodyOrSha256);

    const claim = await this.tryAcquire(verifiedEvent.event_id, payloadSha256, undefined, {
      eventType: verifiedEvent.event_type,
      ttlSeconds: options.ttlSeconds,
    });

    if (!claim.acquired) {
      return Object.freeze({
        status: "duplicate" as const,
        eventId: claim.eventId,
        reason: claim.reason,
        existingStatus: claim.existingStatus,
        payloadMismatch: claim.payloadMismatch,
      });
    }

    let result: TResult;
    try {
      result = await handler(verifiedEvent, {
        ownerToken: claim.ownerToken,
        store: this,
      });
    } catch (handlerErr) {
      try {
        await this.rollbackClaim(verifiedEvent.event_id, claim.ownerToken);
      } catch {
        // Preserve the original handler error even if claim rollback fails.
      }
      throw handlerErr;
    }

    const marked = await this.markProcessed(verifiedEvent.event_id, claim.ownerToken);
    if (!marked) {
      throw new Error("Webhook claim ownership lost before markProcessed.");
    }

    return Object.freeze({
      status: "processed" as const,
      eventId: verifiedEvent.event_id,
      ownerToken: claim.ownerToken,
      result,
    });
  }
}
