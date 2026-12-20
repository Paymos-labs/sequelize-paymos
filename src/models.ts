import {
  DataTypes,
  Model,
  type CreationOptional,
  type InferAttributes,
  type InferCreationAttributes,
  type ModelStatic,
  type Sequelize,
  type SyncOptions,
} from "sequelize";
import {
  canTransitionInvoiceStatus,
  isPaymosCryptoAsset,
  isPaymosCurrency,
  isPaymosInvoiceStatus,
  isPaymosPaymentChannelNetwork,
  isPaymosWebhookEventType,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_CURRENCIES,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_PAYMENT_CHANNEL_NETWORKS,
  type PaymosCryptoAsset,
  type PaymosCurrency,
  type PaymosInvoiceStatus,
  type PaymosPaymentChannelNetwork,
} from "./catalog.js";
import { containsControlChar, containsLoneSurrogate } from "./redactor.js";
import {
  assertCheckoutUrl,
  validateDecimalAmount,
  validateExternalId,
  validateInvoiceId,
  validatePaymentChannelId,
  validateProjectId,
  validateSchemaName,
  validateTablePrefix,
} from "./url.js";

export type WebhookEventRecordStatus = "processing" | "processed" | "failed";

export const WEBHOOK_EVENT_RECORD_STATUSES = Object.freeze([
  "processing",
  "processed",
  "failed",
] as const);

const SHA256_LOWER_HEX_RE = /^[0-9a-f]{64}$/;
const OWNER_TOKEN_HEX_RE = /^[0-9a-f]{32}$/;
const EVENT_ID_RE = /^[\x21-\x7e]{1,128}$/;
const CUSTOM_EVENT_TYPE_RE = /^[a-z][a-z0-9_.-]{0,127}$/;
const ADDRESS_PRINTABLE_RE = /^[\x21-\x7e]{1,256}$/;

/**
 * Sequelize 6 model for atomic webhook deduplication claims (`paymos_webhook_events`).
 */
export class PaymosWebhookEventRecord extends Model<
  InferAttributes<PaymosWebhookEventRecord>,
  InferCreationAttributes<PaymosWebhookEventRecord>
> {
  declare event_id: string;
  declare event_type: string;
  declare payload_sha256: string;
  declare status: CreationOptional<WebhookEventRecordStatus>;
  declare owner_token: string;
  declare received_at: Date;
  declare processed_at: CreationOptional<Date | null>;
  declare expires_at: Date;
}

/**
 * Sequelize 6 model for Paymos invoice persistence (`paymos_invoices`) with
 * decimal-string amounts, strict Hosted Checkout URL validation, optimistic locking
 * (`version`), and monotonic terminal state protection.
 */
export class PaymosInvoiceRecord extends Model<
  InferAttributes<PaymosInvoiceRecord>,
  InferCreationAttributes<PaymosInvoiceRecord>
> {
  declare invoice_id: string;
  declare project_id: CreationOptional<string | null>;
  declare external_order_id: string;
  declare status: PaymosInvoiceStatus;
  declare amount_decimal: string;
  declare currency: PaymosCurrency;
  declare payment_url: CreationOptional<string | null>;
  declare last_event_id: CreationOptional<string | null>;
  declare paid_late_at: CreationOptional<Date | null>;
  declare is_test: CreationOptional<boolean>;
  declare version: CreationOptional<number>;
  declare created_at: CreationOptional<Date>;
  declare updated_at: CreationOptional<Date>;
}

/**
 * Sequelize 6 model for Paymos Payment Channels (`paymos_payment_channels`) restricted
 * strictly to the 11 supported withdrawal/channel networks (rejecting `NEAR` and `SUI`)
 * and the 5 Paymos crypto settlement assets (4 stablecoins + gold-backed `XAUT`).
 */
export class PaymosPaymentChannelRecord extends Model<
  InferAttributes<PaymosPaymentChannelRecord>,
  InferCreationAttributes<PaymosPaymentChannelRecord>
> {
  declare channel_id: string;
  declare project_id: string;
  declare external_id: string;
  declare network: PaymosPaymentChannelNetwork;
  declare asset: PaymosCryptoAsset;
  declare address: string;
  declare is_blocked: CreationOptional<boolean>;
  declare is_test: CreationOptional<boolean>;
  declare created_at: CreationOptional<Date>;
  declare updated_at: CreationOptional<Date>;
}

export interface InitPaymosModelsOptions {
  /**
   * Optional lowercase SQL table prefix matching `/^[a-z][a-z0-9_]{0,31}$/`
   * (for example `"billing_"` -> `"billing_paymos_invoices"`).
   */
  readonly tablePrefix?: string | undefined;
  /** Optional SQL schema name matching `/^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/`. */
  readonly schema?: string | undefined;
  /**
   * When `true`, `PaymosWebhookEventRecord.event_type` rejects any event type
   * outside the canonical 18-event Paymos catalog. Defaults to `false` (accepts
   * canonical 18 events plus validated lowercase `a-z0-9_.-` custom events).
   */
  readonly strictEventTypes?: boolean | undefined;
}

export interface PaymosTableNames {
  readonly webhookEvents: string;
  readonly invoices: string;
  readonly paymentChannels: string;
}

export interface PaymosModels {
  readonly PaymosWebhookEventRecord: ModelStatic<PaymosWebhookEventRecord>;
  readonly PaymosInvoiceRecord: ModelStatic<PaymosInvoiceRecord>;
  readonly PaymosPaymentChannelRecord: ModelStatic<PaymosPaymentChannelRecord>;
  readonly tableNames: PaymosTableNames;
  sync(options?: SyncOptions): Promise<void>;
}

function validateEventIdValue(value: unknown): void {
  if (
    typeof value !== "string" ||
    !EVENT_ID_RE.test(value) ||
    value.includes("/") ||
    value.includes("\\")
  ) {
    throw new RangeError("event_id must be a non-empty printable ASCII identifier (1-128 chars).");
  }
}

function validateEventTypeValue(value: unknown, strictEventTypes: boolean): void {
  if (typeof value !== "string" || value.length === 0 || value.length > 128) {
    throw new RangeError("event_type must be a non-empty string (1-128 chars).");
  }
  if (strictEventTypes) {
    if (!isPaymosWebhookEventType(value)) {
      throw new RangeError("event_type must be one of the 18 canonical Paymos webhook event types.");
    }
    return;
  }
  if (!isPaymosWebhookEventType(value) && !CUSTOM_EVENT_TYPE_RE.test(value)) {
    throw new RangeError(
      "event_type must be a canonical Paymos webhook event or match /^[a-z][a-z0-9_.-]{0,127}$/.",
    );
  }
}

/**
 * Initializes the 3 production Sequelize 6 Paymos models on the supplied `sequelize` instance
 * using isolated per-instance subclasses so multiple Sequelize instances or custom table prefixes
 * never collide.
 */
export function initPaymosModels(
  sequelize: Sequelize,
  options: InitPaymosModelsOptions = {},
): PaymosModels {
  if (
    sequelize === null ||
    sequelize === undefined ||
    typeof sequelize !== "object" ||
    typeof sequelize.transaction !== "function"
  ) {
    throw new TypeError("A valid Sequelize 6 instance is required.");
  }

  const prefix = validateTablePrefix(options.tablePrefix);
  const schema = validateSchemaName(options.schema);
  const strictEventTypes = options.strictEventTypes === true;

  const tableNames: PaymosTableNames = Object.freeze({
    webhookEvents: `${prefix}paymos_webhook_events`,
    invoices: `${prefix}paymos_invoices`,
    paymentChannels: `${prefix}paymos_payment_channels`,
  });

  const schemaOption = schema !== undefined ? { schema } : {};
  const modelPrefix = `${schema !== undefined ? `${schema}_` : ""}${prefix}`;

  class BoundPaymosWebhookEventRecord extends PaymosWebhookEventRecord {}
  class BoundPaymosInvoiceRecord extends PaymosInvoiceRecord {}
  class BoundPaymosPaymentChannelRecord extends PaymosPaymentChannelRecord {}

  BoundPaymosWebhookEventRecord.init(
    {
      event_id: {
        type: DataTypes.STRING(128),
        primaryKey: true,
        allowNull: false,
        validate: {
          isValidEventId(value: unknown) {
            validateEventIdValue(value);
          },
        },
      },
      event_type: {
        type: DataTypes.STRING(128),
        allowNull: false,
        validate: {
          isValidEventType(value: unknown) {
            validateEventTypeValue(value, strictEventTypes);
          },
        },
      },
      payload_sha256: {
        type: DataTypes.STRING(64),
        allowNull: false,
        validate: {
          isSha256Hex(value: unknown) {
            if (typeof value !== "string" || !SHA256_LOWER_HEX_RE.test(value)) {
              throw new RangeError("payload_sha256 must be a 64-character lowercase hex digest.");
            }
          },
        },
      },
      status: {
        type: DataTypes.STRING(16),
        allowNull: false,
        defaultValue: "processing",
        validate: {
          isIn: [[...WEBHOOK_EVENT_RECORD_STATUSES]],
        },
      },
      owner_token: {
        type: DataTypes.STRING(32),
        allowNull: false,
        validate: {
          isOwnerTokenHex(value: unknown) {
            if (typeof value !== "string" || !OWNER_TOKEN_HEX_RE.test(value)) {
              throw new RangeError("owner_token must be a 32-character lowercase hex token.");
            }
          },
        },
      },
      received_at: {
        type: DataTypes.DATE,
        allowNull: false,
      },
      processed_at: {
        type: DataTypes.DATE,
        allowNull: true,
        defaultValue: null,
      },
      expires_at: {
        type: DataTypes.DATE,
        allowNull: false,
      },
    },
    {
      sequelize,
      modelName: `${modelPrefix}PaymosWebhookEventRecord`,
      tableName: tableNames.webhookEvents,
      timestamps: false,
      underscored: true,
      ...schemaOption,
      indexes: [
        {
          name: `idx_${prefix}pwe_status_expires`,
          fields: ["status", "expires_at"],
        },
        {
          name: `idx_${prefix}pwe_event_type`,
          fields: ["event_type"],
        },
        {
          name: `idx_${prefix}pwe_expires_at`,
          fields: ["expires_at"],
        },
      ],
    },
  );

  BoundPaymosInvoiceRecord.init(
    {
      invoice_id: {
        type: DataTypes.STRING(128),
        primaryKey: true,
        allowNull: false,
        validate: {
          isCanonicalInvoiceId(value: unknown) {
            validateInvoiceId(value);
          },
        },
      },
      project_id: {
        type: DataTypes.STRING(128),
        allowNull: true,
        defaultValue: null,
        validate: {
          isOptionalProjectId(value: unknown) {
            if (value !== null && value !== undefined) {
              validateProjectId(value);
            }
          },
        },
      },
      external_order_id: {
        type: DataTypes.STRING(128),
        allowNull: false,
        validate: {
          isCanonicalExternalOrderId(value: unknown) {
            validateExternalId(value, "external_order_id");
          },
        },
      },
      status: {
        type: DataTypes.STRING(32),
        allowNull: false,
        validate: {
          isIn: [[...PAYMOS_INVOICE_STATUSES]],
        },
      },
      amount_decimal: {
        type: DataTypes.STRING(64),
        allowNull: false,
        validate: {
          isStringNotFloat(value: unknown) {
            if (typeof value !== "string" || value.length === 0) {
              throw new RangeError(
                "amount_decimal must be a canonical decimal string (never float).",
              );
            }
          },
        },
      },
      currency: {
        type: DataTypes.STRING(16),
        allowNull: false,
        validate: {
          isIn: [[...PAYMOS_CURRENCIES]],
        },
      },
      payment_url: {
        type: DataTypes.STRING(256),
        allowNull: true,
        defaultValue: null,
        validate: {
          isCanonicalCheckoutUrl(value: unknown) {
            if (value !== null && value !== undefined) {
              assertCheckoutUrl(value);
            }
          },
        },
      },
      last_event_id: {
        type: DataTypes.STRING(128),
        allowNull: true,
        defaultValue: null,
        validate: {
          isOptionalEventId(value: unknown) {
            if (value !== null && value !== undefined) {
              validateEventIdValue(value);
            }
          },
        },
      },
      paid_late_at: {
        type: DataTypes.DATE,
        allowNull: true,
        defaultValue: null,
      },
      is_test: {
        type: DataTypes.BOOLEAN,
        allowNull: false,
        defaultValue: false,
      },
      version: {
        type: DataTypes.INTEGER,
        allowNull: false,
        defaultValue: 0,
      },
      created_at: {
        type: DataTypes.DATE,
        allowNull: false,
      },
      updated_at: {
        type: DataTypes.DATE,
        allowNull: false,
      },
    },
    {
      sequelize,
      modelName: `${modelPrefix}PaymosInvoiceRecord`,
      tableName: tableNames.invoices,
      timestamps: true,
      createdAt: "created_at",
      updatedAt: "updated_at",
      underscored: true,
      version: true,
      ...schemaOption,
      validate: {
        validateAmountAndUrl(this: BoundPaymosInvoiceRecord) {
          // During Model.update(), Sequelize runs model-level validators on a partial
          // build(values) instance before loading rows for individualHooks; validate
          // whichever fields are present here, and enforce full cross-field invariants
          // again in beforeUpdate on every loaded instance.
          if (this.currency !== undefined && this.currency !== null) {
            if (!isPaymosCurrency(this.currency)) {
              throw new RangeError("Unsupported Paymos invoice currency.");
            }
            if (this.amount_decimal !== undefined && this.amount_decimal !== null) {
              validateDecimalAmount(this.amount_decimal, this.currency);
            }
          }
          if (this.payment_url !== null && this.payment_url !== undefined) {
            if (this.invoice_id !== undefined && this.invoice_id !== null) {
              assertCheckoutUrl(this.payment_url, this.invoice_id);
            } else {
              assertCheckoutUrl(this.payment_url);
            }
          }
        },
      },
      hooks: {
        beforeUpdate(instance) {
          if (instance.changed("status")) {
            const prev = instance.previous("status");
            if (isPaymosInvoiceStatus(prev) && !canTransitionInvoiceStatus(prev, instance.status)) {
              throw new RangeError(
                `Monotonic invoice state violation: cannot regress status from "${prev}" to "${instance.status}".`,
              );
            }
          }
          if (!isPaymosCurrency(instance.currency)) {
            throw new RangeError("Unsupported Paymos invoice currency.");
          }
          validateDecimalAmount(instance.amount_decimal, instance.currency);
          if (instance.payment_url !== null && instance.payment_url !== undefined) {
            assertCheckoutUrl(instance.payment_url, instance.invoice_id);
          }
        },
        beforeBulkUpdate(updateOptions) {
          if (updateOptions.validate === false) {
            throw new RangeError(
              "Disabling validation on PaymosInvoiceRecord bulk updates is disallowed.",
            );
          }
          updateOptions.individualHooks = true;
        },
        beforeUpsert() {
          throw new RangeError(
            "Direct upsert on PaymosInvoiceRecord is disallowed because it can bypass monotonic terminal state protection; use SequelizePaymosWebhookStore.applyWebhookEvent() or instance.save().",
          );
        },
        beforeBulkCreate(_instances, bulkOptions) {
          const updateCols = bulkOptions.updateOnDuplicate;
          if (
            updateCols !== undefined &&
            (!Array.isArray(updateCols) || updateCols.length > 0)
          ) {
            throw new RangeError(
              "bulkCreate with updateOnDuplicate on PaymosInvoiceRecord is disallowed because it can bypass monotonic terminal state protection; use SequelizePaymosWebhookStore.applyWebhookEvent() or instance.save().",
            );
          }
        },
      },
      indexes: [
        {
          name: `idx_${prefix}pi_external_order_id`,
          fields: ["external_order_id"],
        },
        {
          name: `idx_${prefix}pi_status`,
          fields: ["status"],
        },
        {
          name: `idx_${prefix}pi_last_event_id`,
          fields: ["last_event_id"],
        },
      ],
    },
  );

  BoundPaymosPaymentChannelRecord.init(
    {
      channel_id: {
        type: DataTypes.STRING(128),
        primaryKey: true,
        allowNull: false,
        validate: {
          isValidChannelId(value: unknown) {
            validatePaymentChannelId(value);
          },
        },
      },
      project_id: {
        type: DataTypes.STRING(128),
        allowNull: false,
        validate: {
          isCanonicalProjectId(value: unknown) {
            validateProjectId(value);
          },
        },
      },
      external_id: {
        type: DataTypes.STRING(128),
        allowNull: false,
        validate: {
          isCanonicalExternalId(value: unknown) {
            validateExternalId(value, "external_id");
          },
        },
      },
      network: {
        type: DataTypes.STRING(32),
        allowNull: false,
        validate: {
          isChannelNetwork(value: unknown) {
            if (!isPaymosPaymentChannelNetwork(value)) {
              throw new RangeError(
                `Unsupported Payment Channel network. Expected one of the 11 withdrawal/channel networks (${PAYMOS_PAYMENT_CHANNEL_NETWORKS.join(", ")}); NEAR and SUI are deposit-only.`,
              );
            }
          },
        },
      },
      asset: {
        type: DataTypes.STRING(16),
        allowNull: false,
        validate: {
          isSettlementAsset(value: unknown) {
            if (!isPaymosCryptoAsset(value)) {
              throw new RangeError(
                `Unsupported Payment Channel asset. Expected one of 4 stablecoins (USDT, USDC, USD1, DAI) or gold-backed XAUT (${PAYMOS_CRYPTO_ASSETS.join(", ")}).`,
              );
            }
          },
        },
      },
      address: {
        type: DataTypes.STRING(256),
        allowNull: false,
        validate: {
          isCleanAddress(value: unknown) {
            if (
              typeof value !== "string" ||
              !ADDRESS_PRINTABLE_RE.test(value) ||
              containsControlChar(value) ||
              containsLoneSurrogate(value)
            ) {
              throw new RangeError(
                "address must be a non-empty printable ASCII string without whitespace or controls.",
              );
            }
          },
        },
      },
      is_blocked: {
        type: DataTypes.BOOLEAN,
        allowNull: false,
        defaultValue: false,
      },
      is_test: {
        type: DataTypes.BOOLEAN,
        allowNull: false,
        defaultValue: false,
      },
      created_at: {
        type: DataTypes.DATE,
        allowNull: false,
      },
      updated_at: {
        type: DataTypes.DATE,
        allowNull: false,
      },
    },
    {
      sequelize,
      modelName: `${modelPrefix}PaymosPaymentChannelRecord`,
      tableName: tableNames.paymentChannels,
      timestamps: true,
      createdAt: "created_at",
      updatedAt: "updated_at",
      underscored: true,
      ...schemaOption,
      indexes: [
        {
          name: `uq_${prefix}ppc_project_external`,
          unique: true,
          fields: ["project_id", "external_id"],
        },
        {
          name: `idx_${prefix}ppc_address`,
          fields: ["address"],
        },
        {
          name: `idx_${prefix}ppc_network_asset`,
          fields: ["network", "asset"],
        },
        {
          name: `idx_${prefix}ppc_is_blocked`,
          fields: ["is_blocked"],
        },
      ],
    },
  );

  return Object.freeze({
    PaymosWebhookEventRecord: BoundPaymosWebhookEventRecord,
    PaymosInvoiceRecord: BoundPaymosInvoiceRecord,
    PaymosPaymentChannelRecord: BoundPaymosPaymentChannelRecord,
    tableNames,
    async sync(syncOptions?: SyncOptions): Promise<void> {
      await BoundPaymosWebhookEventRecord.sync(syncOptions);
      await BoundPaymosInvoiceRecord.sync(syncOptions);
      await BoundPaymosPaymentChannelRecord.sync(syncOptions);
    },
  });
}
