import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";
import { Sequelize } from "sequelize";
import {
  buildPaymosWebhookSignatureHeader,
  computeWebhookPayloadSha256,
  generateOwnerToken,
  initPaymosModels,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PaymosInvoiceRecord,
  PaymosPaymentChannelRecord,
  PaymosWebhookEventRecord,
  SequelizePaymosWebhookStore,
  verifyPaymosWebhook,
  verifyWebhookHttpRequest,
} from "../dist/esm/index.js";

async function createSqliteHarness(options = {}) {
  const sequelize = new Sequelize({
    dialect: "sqlite",
    storage: ":memory:",
    logging: false,
  });
  const models = initPaymosModels(sequelize, options);
  await models.sync({ force: true });
  return { sequelize, models };
}

test("Sequelize 6 models: custom prefix, strict decimal/currency/URL/network validations, and real SQLite CRUD", async () => {
  const { sequelize, models } = await createSqliteHarness({ tablePrefix: "billing_" });
  try {
    assert.equal(models.tableNames.webhookEvents, "billing_paymos_webhook_events");
    assert.equal(models.tableNames.invoices, "billing_paymos_invoices");
    assert.equal(models.tableNames.paymentChannels, "billing_paymos_payment_channels");

    // Invoice creation with canonical decimal strings (2dp USD, 0dp JPY, 3dp BHD, 6dp XAUT)
    const usdInv = await models.PaymosInvoiceRecord.create({
      invoice_id: "inv_orders_live_1",
      project_id: "prj_main_1",
      external_order_id: "ord-1001",
      status: "awaiting_client",
      amount_decimal: "47.00",
      currency: "USD",
      payment_url: "https://checkout.paymos.io/invoice/inv_orders_live_1",
      is_test: false,
    });
    assert.ok(usdInv instanceof PaymosInvoiceRecord);
    assert.equal(usdInv.amount_decimal, "47.00");
    assert.equal(usdInv.version, 0);

    const jpyInv = await models.PaymosInvoiceRecord.create({
      invoice_id: "inv_jpy_1",
      external_order_id: "ord-jpy-1",
      status: "awaiting_payment",
      amount_decimal: "5000",
      currency: "JPY",
      payment_url: "https://pay.paymos.io/i/inv_jpy_1",
    });
    assert.equal(jpyInv.amount_decimal, "5000");

    const xautInv = await models.PaymosInvoiceRecord.create({
      invoice_id: "inv_xaut_1",
      external_order_id: "ord-xaut-1",
      status: "confirming",
      amount_decimal: "0.123456",
      currency: "XAUT",
    });
    assert.equal(xautInv.amount_decimal, "0.123456");

    // Reject excess precision for JPY (0dp) and USD (2dp), mismatched payment_url, and untrusted URL
    await assert.rejects(() =>
      models.PaymosInvoiceRecord.create({
        invoice_id: "inv_bad_jpy",
        external_order_id: "ord-bad-1",
        status: "awaiting_client",
        amount_decimal: "100.50",
        currency: "JPY",
      }),
    );
    await assert.rejects(() =>
      models.PaymosInvoiceRecord.create({
        invoice_id: "inv_bad_url",
        external_order_id: "ord-bad-2",
        status: "awaiting_client",
        amount_decimal: "10.00",
        currency: "USD",
        payment_url: "https://checkout.paymos.io/invoice/inv_other",
      }),
    );
    await assert.rejects(() =>
      models.PaymosInvoiceRecord.create({
        invoice_id: "inv_bad_status",
        external_order_id: "ord-bad-3",
        status: "unknown_status",
        amount_decimal: "10.00",
        currency: "USD",
      }),
    );

    // Direct model hook prevents status regression once paid
    usdInv.status = "paid";
    await usdInv.save();
    assert.equal(usdInv.version, 1);

    usdInv.status = "awaiting_payment";
    await assert.rejects(() => usdInv.save(), /Monotonic invoice state violation/);

    // Payment Channels: valid 11 networks + 4 stablecoins + gold-backed XAUT
    const channel = await models.PaymosPaymentChannelRecord.create({
      channel_id: "pch_ton_1",
      project_id: "prj_main_1",
      external_id: "user-42-ton",
      network: "TON",
      asset: "USDT",
      address: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
      is_blocked: false,
    });
    assert.ok(channel instanceof PaymosPaymentChannelRecord);

    const xautChannel = await models.PaymosPaymentChannelRecord.create({
      channel_id: "pch_eth_xaut_1",
      project_id: "prj_main_1",
      external_id: "user-42-xaut",
      network: "ERC20",
      asset: "XAUT",
      address: "0x1111111111111111111111111111111111111111",
    });
    assert.equal(xautChannel.asset, "XAUT");

    // Reject duplicate (project_id, external_id)
    await assert.rejects(() =>
      models.PaymosPaymentChannelRecord.create({
        channel_id: "pch_ton_dup",
        project_id: "prj_main_1",
        external_id: "user-42-ton",
        network: "TON",
        asset: "USDT",
        address: "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
      }),
    );

    // Reject deposit-only networks NEAR and SUI on Payment Channels, and reject fiat USD
    for (const depositOnly of ["NEAR", "SUI"]) {
      await assert.rejects(
        () =>
          models.PaymosPaymentChannelRecord.create({
            channel_id: `pch_bad_${depositOnly}`,
            project_id: "prj_main_1",
            external_id: `ext-${depositOnly}`,
            network: depositOnly,
            asset: "USDT",
            address: "addr_demo",
          }),
        /deposit-only/,
      );
    }
    await assert.rejects(() =>
      models.PaymosPaymentChannelRecord.create({
        channel_id: "pch_bad_fiat",
        project_id: "prj_main_1",
        external_id: "ext-fiat",
        network: "TRC20",
        asset: "USD",
        address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
      }),
    );
  } finally {
    await sequelize.close();
  }
});

test("SequelizePaymosWebhookStore: atomic claim-before-dispatch, owner_token isolation, reclaim, and pruneExpired", async () => {
  let currentMs = 1_700_000_000_000;
  const { sequelize, models } = await createSqliteHarness();
  try {
    const store = new SequelizePaymosWebhookStore(sequelize, models, {
      claimTtlSeconds: 600,
      processingTimeoutSeconds: 60,
      clock: () => new Date(currentMs),
    });

    const hashA = computeWebhookPayloadSha256('{"event_id":"evt_claim_1"}');
    const hashB = computeWebhookPayloadSha256('{"event_id":"evt_claim_1","tampered":true}');
    const ownerA = generateOwnerToken();
    const ownerB = generateOwnerToken();

    // Reject null/blank eventId and malformed hashes/tokens
    await assert.rejects(() => store.tryAcquire("", hashA, ownerA));
    await assert.rejects(() => store.tryAcquire("   ", hashA, ownerA));
    await assert.rejects(() => store.tryAcquire("evt_bad_hash", "not-sha256", ownerA));
    await assert.rejects(() => store.tryAcquire("evt_bad_owner", hashA, "short"));

    // First acquire succeeds
    const acq1 = await store.tryAcquire("evt_claim_1", hashA, ownerA, {
      eventType: "invoice.paid",
    });
    assert.equal(acq1.acquired, true);
    assert.equal(acq1.ownerToken, ownerA);
    assert.equal(acq1.reclaimed, false);

    const storedClaim = await models.PaymosWebhookEventRecord.findByPk("evt_claim_1");
    assert.ok(storedClaim instanceof PaymosWebhookEventRecord);
    assert.equal(storedClaim.status, "processing");

    // Duplicate while in progress returns acquired: false + detects payload mismatch
    const dupInProgress = await store.tryAcquire("evt_claim_1", hashB, ownerB, {
      eventType: "invoice.paid",
    });
    assert.equal(dupInProgress.acquired, false);
    assert.equal(dupInProgress.reason, "in_progress");
    assert.equal(dupInProgress.payloadMismatch, true);

    // Wrong owner_token CANNOT rollback or markProcessed or markFailed!
    assert.equal(await store.rollbackClaim("evt_claim_1", ownerB), false);
    assert.equal(await store.markProcessed("evt_claim_1", ownerB), false);
    assert.equal(await store.markFailed("evt_claim_1", ownerB), false);

    // Correct owner rolls back its own claim -> next worker can acquire immediately
    assert.equal(await store.rollbackClaim("evt_claim_1", ownerA), true);
    const acqAfterRollback = await store.tryAcquire("evt_claim_1", hashA, ownerB, {
      eventType: "invoice.paid",
    });
    assert.equal(acqAfterRollback.acquired, true);
    assert.equal(acqAfterRollback.ownerToken, ownerB);

    // Owner B marks processed -> rollback MUST NOT remove a processed event
    assert.equal(await store.markProcessed("evt_claim_1", ownerB), true);
    assert.equal(await store.rollbackClaim("evt_claim_1", ownerB), false);

    const dupProcessed = await store.tryAcquire("evt_claim_1", hashA, ownerA, {
      eventType: "invoice.paid",
    });
    assert.equal(dupProcessed.acquired, false);
    assert.equal(dupProcessed.reason, "already_processed");
    assert.equal(dupProcessed.payloadMismatch, false);

    // Stale processing claim reclaim after processingTimeoutSeconds
    const staleOwner = generateOwnerToken();
    const acqStale = await store.tryAcquire("evt_stale_1", hashA, staleOwner, {
      eventType: "invoice.confirming",
    });
    assert.equal(acqStale.acquired, true);

    currentMs += 65_000; // > 60s processingTimeoutSeconds
    const reclaimer = generateOwnerToken();
    const reclaimed = await store.tryAcquire("evt_stale_1", hashA, reclaimer, {
      eventType: "invoice.confirming",
    });
    assert.equal(reclaimed.acquired, true);
    assert.equal(reclaimed.reclaimed, true);
    assert.equal(reclaimed.ownerToken, reclaimer);
    // Original stale owner can no longer markProcessed
    assert.equal(await store.markProcessed("evt_stale_1", staleOwner), false);
    assert.equal(await store.markProcessed("evt_stale_1", reclaimer), true);

    // pruneExpired deletes ONLY expired claims
    const freshOwner = generateOwnerToken();
    await store.tryAcquire("evt_fresh_1", hashA, freshOwner, {
      eventType: "invoice.paid",
      ttlSeconds: 3_600,
    });
    currentMs += 700_000; // evt_claim_1 and evt_stale_1 (600s TTL) are now expired; evt_fresh_1 is not
    const pruned = await store.pruneExpired();
    assert.equal(pruned, 2);
    assert.equal(await models.PaymosWebhookEventRecord.findByPk("evt_claim_1"), null);
    assert.ok((await models.PaymosWebhookEventRecord.findByPk("evt_fresh_1")) !== null);
  } finally {
    await sequelize.close();
  }
});

test("SequelizePaymosWebhookStore: monotonic invoice projection and end-to-end verified webhook lifecycle", async () => {
  const secret = "whsec_e2e_sequelize_secret";
  const { sequelize, models } = await createSqliteHarness();
  try {
    const store = new SequelizePaymosWebhookStore(sequelize, models);

    const makeVerified = (eventObj) => {
      const rawBody = JSON.stringify(eventObj);
      const header = buildPaymosWebhookSignatureHeader({
        secret,
        timestamp: 1700000000,
        rawBody,
      });
      const verified = verifyPaymosWebhook({
        secret,
        signatureHeader: header,
        rawBody,
        nowSeconds: 1700000000,
        strictEventType: true,
      });
      assert.equal(verified.ok, true);
      return { verified, rawBody };
    };

    // 1. invoice.awaiting_payment creates invoice row
    const e1 = makeVerified({
      event_id: "evt_seq_1",
      event_type: "invoice.awaiting_payment",
      version: 1,
      occurred_at: 1700000000,
      data: {
        invoice_id: "inv_seq_1",
        project_id: "prj_seq_1",
        status: "awaiting_payment",
        payment_url: "https://checkout.paymos.io/invoice/inv_seq_1",
        is_test: true,
        order: { external_id: "order-seq-1", amount: "99.50", currency: "USD" },
      },
    });
    const res1 = await store.processVerifiedWebhook(e1.verified.event, e1.rawBody, async (evt) =>
      store.applyWebhookEvent(evt),
    );
    assert.equal(res1.status, "processed");
    assert.equal(res1.result.action, "created");
    assert.equal(res1.result.currentStatus, "awaiting_payment");

    // 2. Duplicate delivery of evt_seq_1 skips handler cleanly
    let handlerCalls = 0;
    const dup1 = await store.processVerifiedWebhook(e1.verified.event, e1.rawBody, async () => {
      handlerCalls += 1;
    });
    assert.equal(dup1.status, "duplicate");
    assert.equal(dup1.reason, "already_processed");
    assert.equal(handlerCalls, 0);

    // 3. Handler failure rolls back claim so retry succeeds
    const e2 = makeVerified({
      event_id: "evt_seq_2",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000010,
      data: {
        invoice_id: "inv_seq_1",
        status: "paid",
        is_test: true,
      },
    });
    await assert.rejects(
      () =>
        store.processVerifiedWebhook(e2.verified.event, e2.rawBody, async () => {
          throw new Error("transient_downstream_error");
        }),
      /transient_downstream_error/,
    );
    // Claim was rolled back, so retry succeeds and transitions invoice to paid!
    const res2 = await store.processVerifiedWebhook(e2.verified.event, e2.rawBody, async (evt) =>
      store.applyWebhookEvent(evt),
    );
    assert.equal(res2.status, "processed");
    assert.equal(res2.result.action, "updated");
    assert.equal(res2.result.previousStatus, "awaiting_payment");
    assert.equal(res2.result.currentStatus, "paid");

    // 4. Out-of-order late webhooks MUST NEVER regress terminal "paid" status
    for (const [idx, staleType, staleStatus] of [
      [3, "invoice.awaiting_payment", "awaiting_payment"],
      [4, "invoice.confirming", "confirming"],
      [5, "invoice.expired", "expired"],
      [6, "invoice.cancelled", "cancelled"],
    ]) {
      const stale = makeVerified({
        event_id: `evt_seq_stale_${idx}`,
        event_type: staleType,
        version: 1,
        occurred_at: 1700000005,
        data: { invoice_id: "inv_seq_1", status: staleStatus, is_test: true },
      });
      const proj = await store.applyWebhookEvent(stale.verified.event);
      assert.equal(proj.action, "ignored_regression");
      assert.equal(proj.currentStatus, "paid");
      assert.equal(proj.attemptedStatus, staleStatus);
    }

    const finalInvoice = await models.PaymosInvoiceRecord.findByPk("inv_seq_1");
    assert.ok(finalInvoice !== null);
    assert.equal(finalInvoice.status, "paid");
    assert.equal(finalInvoice.last_event_id, "evt_seq_2");
    assert.equal(finalInvoice.version, 1);

    // 5. Additive invoice.paid_late preserves terminal "expired" status while recording paid_late_at
    const exp = makeVerified({
      event_id: "evt_exp_1",
      event_type: "invoice.expired",
      version: 1,
      occurred_at: 1700000100,
      data: {
        invoice_id: "inv_late_1",
        status: "expired",
        is_test: false,
        order: { external_id: "order-late-1", amount: "25.00", currency: "USDT" },
      },
    });
    await store.applyWebhookEvent(exp.verified.event);

    const late = makeVerified({
      event_id: "evt_late_1",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: 1700000200,
      data: { invoice_id: "inv_late_1", status: "expired", is_test: false },
    });
    const lateRes = await store.applyWebhookEvent(late.verified.event);
    assert.equal(lateRes.action, "marked_paid_late");
    assert.equal(lateRes.currentStatus, "expired");
    assert.equal(lateRes.invoice.paid_late_at?.getTime(), 1700000200 * 1000);
  } finally {
    await sequelize.close();
  }
});

test("dual CJS bundle loads cleanly and mirrors ESM exports", async () => {
  const require = createRequire(import.meta.url);
  const cjs = require("../dist/cjs/index.js");
  assert.equal(typeof cjs.initPaymosModels, "function");
  assert.equal(typeof cjs.SequelizePaymosWebhookStore, "function");
  assert.equal(typeof cjs.verifyPaymosWebhook, "function");
  assert.equal(typeof cjs.signPaymosRequest, "function");
  assert.equal(typeof cjs.redactSecrets, "function");
  assert.equal(cjs.PAYMOS_API_BASE_URL, "https://api.paymos.io");

  const sequelize = new Sequelize({
    dialect: "sqlite",
    storage: ":memory:",
    logging: false,
  });
  try {
    const models = cjs.initPaymosModels(sequelize);
    await models.sync({ force: true });
    const store = new cjs.SequelizePaymosWebhookStore(sequelize, models);
    const hash = cjs.computeWebhookPayloadSha256('{"event_id":"evt_cjs_1"}');
    const res = await store.tryAcquire("evt_cjs_1", hash);
    assert.equal(res.acquired, true);
    assert.equal(await store.markProcessed("evt_cjs_1", res.ownerToken), true);
  } finally {
    await sequelize.close();
  }
});

test("Sequelize 6 optimistic locking conflict, concurrent tryAcquire race, and multi-instance isolation", async () => {
  const { sequelize: seqA, models: modelsA } = await createSqliteHarness({ tablePrefix: "a_" });
  const { sequelize: seqB, models: modelsB } = await createSqliteHarness({ tablePrefix: "b_" });
  try {
    assert.equal(modelsA.tableNames.invoices, "a_paymos_invoices");
    assert.equal(modelsB.tableNames.invoices, "b_paymos_invoices");

    // Optimistic locking conflict on concurrent stale save
    await modelsA.PaymosInvoiceRecord.create({
      invoice_id: "inv_lock_1",
      external_order_id: "ord-lock-1",
      status: "awaiting_client",
      amount_decimal: "50.00",
      currency: "USD",
    });
    const copy1 = await modelsA.PaymosInvoiceRecord.findByPk("inv_lock_1");
    const copy2 = await modelsA.PaymosInvoiceRecord.findByPk("inv_lock_1");
    assert.ok(copy1 !== null && copy2 !== null);

    copy1.status = "awaiting_payment";
    await copy1.save();
    assert.equal(copy1.version, 1);

    copy2.status = "confirming";
    await assert.rejects(() => copy2.save(), /OptimisticLockError|Attempting to update a stale model/);

    // Concurrent tryAcquire race: strictly ONE worker wins the claim
    const storeB = new SequelizePaymosWebhookStore(seqB, modelsB);
    const hash = computeWebhookPayloadSha256('{"event_id":"evt_race_1"}');
    const results = await Promise.all([
      storeB.tryAcquire("evt_race_1", hash, generateOwnerToken(), { eventType: "invoice.paid" }),
      storeB.tryAcquire("evt_race_1", hash, generateOwnerToken(), { eventType: "invoice.paid" }),
      storeB.tryAcquire("evt_race_1", hash, generateOwnerToken(), { eventType: "invoice.paid" }),
    ]);
    const winners = results.filter((r) => r.acquired);
    const losers = results.filter((r) => !r.acquired);
    assert.equal(winners.length, 1);
    assert.equal(losers.length, 2);
  } finally {
    await seqA.close();
    await seqB.close();
  }
});

test("Round-1 Audit Regressions (CRIT-2, HIGH-1, HIGH-8, HIGH-9, MED-4, LOW-2, LOW-4): hooks, reclaim safety, claim-loss handling, event invariants, and SQLite serialization", async () => {
  let currentMs = 1_700_000_000_000;
  const { sequelize, models } = await createSqliteHarness();
  try {
    const store = new SequelizePaymosWebhookStore(sequelize, models, {
      claimTtlSeconds: 600,
      processingTimeoutSeconds: 60,
      clock: () => new Date(currentMs),
    });

    // LOW-2: Multi-schema modelName disambiguation on the same Sequelize instance
    const schemaSeq = new Sequelize({ dialect: "sqlite", storage: ":memory:", logging: false });
    try {
      const m1 = initPaymosModels(schemaSeq, { schema: "tenant_a" });
      const m2 = initPaymosModels(schemaSeq, { schema: "tenant_b" });
      assert.equal(m1.PaymosInvoiceRecord.name, "tenant_a_PaymosInvoiceRecord");
      assert.equal(m2.PaymosInvoiceRecord.name, "tenant_b_PaymosInvoiceRecord");
      assert.notEqual(m1.PaymosInvoiceRecord, m2.PaymosInvoiceRecord);
      assert.ok(schemaSeq.models.tenant_a_PaymosInvoiceRecord);
      assert.ok(schemaSeq.models.tenant_b_PaymosInvoiceRecord);
    } finally {
      await schemaSeq.close();
    }

    // HIGH-1: Bulk update enforces individualHooks + rejects validate:false; upsert & bulkCreate(updateOnDuplicate) fail closed
    const inv = await models.PaymosInvoiceRecord.create({
      invoice_id: "inv_hooks_1",
      external_order_id: "ord-hooks-1",
      status: "paid",
      amount_decimal: "47.00",
      currency: "USD",
    });
    assert.equal(inv.status, "paid");

    await assert.rejects(
      () =>
        models.PaymosInvoiceRecord.update(
          { status: "awaiting_payment" },
          { where: { invoice_id: "inv_hooks_1" }, individualHooks: false },
        ),
      /Monotonic invoice state violation/,
    );
    // Cross-field bulk update (wrong decimal precision or mismatched payment_url) is also caught on loaded row
    await assert.rejects(
      () =>
        models.PaymosInvoiceRecord.update(
          { amount_decimal: "47.123" },
          { where: { invoice_id: "inv_hooks_1" } },
        ),
      RangeError,
    );
    await assert.rejects(
      () =>
        models.PaymosInvoiceRecord.update(
          { payment_url: "https://checkout.paymos.io/invoice/inv_wrong_target" },
          { where: { invoice_id: "inv_hooks_1" } },
        ),
      RangeError,
    );
    // Valid forward bulk update succeeds cleanly
    const openInv = await models.PaymosInvoiceRecord.create({
      invoice_id: "inv_hooks_open",
      external_order_id: "ord-hooks-open",
      status: "awaiting_payment",
      amount_decimal: "15.00",
      currency: "USD",
    });
    assert.equal(openInv.status, "awaiting_payment");
    await models.PaymosInvoiceRecord.update(
      { status: "paid" },
      { where: { invoice_id: "inv_hooks_open" } },
    );
    const reloadedOpen = await models.PaymosInvoiceRecord.findByPk("inv_hooks_open");
    assert.equal(reloadedOpen?.status, "paid");
    await assert.rejects(
      () =>
        models.PaymosInvoiceRecord.update(
          { status: "paid" },
          { where: { invoice_id: "inv_hooks_1" }, validate: false },
        ),
      /Disabling validation/,
    );
    await assert.rejects(
      () =>
        models.PaymosInvoiceRecord.upsert({
          invoice_id: "inv_hooks_1",
          external_order_id: "ord-hooks-1",
          status: "awaiting_payment",
          amount_decimal: "47.00",
          currency: "USD",
        }),
      /Direct upsert on PaymosInvoiceRecord is disallowed/,
    );
    await assert.rejects(
      () =>
        models.PaymosInvoiceRecord.bulkCreate(
          [
            {
              invoice_id: "inv_hooks_1",
              external_order_id: "ord-hooks-1",
              status: "awaiting_payment",
              amount_decimal: "47.00",
              currency: "USD",
            },
          ],
          { updateOnDuplicate: ["status"] },
        ),
      /bulkCreate with updateOnDuplicate/,
    );

    // CRIT-2 (a): processVerifiedWebhook throws when claim ownership is lost before markProcessed (no rollbackClaim called)
    const rawEventLost = JSON.stringify({
      event_id: "evt_crit2_lost",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_crit2_1", status: "paid", is_test: true },
    });
    let rollbackCalledOnLost = false;
    const origRollback = store.rollbackClaim.bind(store);
    store.rollbackClaim = async (...args) => {
      rollbackCalledOnLost = true;
      return origRollback(...args);
    };
    try {
      await assert.rejects(
        () =>
          store.processVerifiedWebhook(JSON.parse(rawEventLost), rawEventLost, async (evt) => {
            // Simulate another worker stealing/updating owner_token while handler ran
            await models.PaymosWebhookEventRecord.update(
              { owner_token: generateOwnerToken() },
              { where: { event_id: evt.event_id } },
            );
            return "side-effect-done";
          }),
        /Webhook claim ownership lost before markProcessed/,
      );
      assert.equal(rollbackCalledOnLost, false);
    } finally {
      store.rollbackClaim = origRollback;
    }

    // CRIT-2 (b): processVerifiedWebhook preserves original handler error even if rollbackClaim throws
    const rawEventFail = JSON.stringify({
      event_id: "evt_crit2_fail",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_crit2_2", status: "paid", is_test: true },
    });
    store.rollbackClaim = async () => {
      throw new Error("secondary_db_disconnect_during_rollback");
    };
    try {
      await assert.rejects(
        () =>
          store.processVerifiedWebhook(JSON.parse(rawEventFail), rawEventFail, async () => {
            throw new Error("primary_business_handler_error");
          }),
        /primary_business_handler_error/,
      );
    } finally {
      store.rollbackClaim = origRollback;
    }

    // HIGH-8: Refuse reclaim of unexpired failed / stale processing on payloadMismatch or same ownerToken,
    // and re-fetch accurate state when reclaim loses a race (affectedCount === 0)
    const hash1 = computeWebhookPayloadSha256('{"event_id":"evt_h8_1","v":1}');
    const hash2 = computeWebhookPayloadSha256('{"event_id":"evt_h8_1","v":2}');
    const owner1 = generateOwnerToken();
    const owner2 = generateOwnerToken();

    await store.tryAcquire("evt_h8_failed", hash1, owner1, { eventType: "invoice.paid" });
    assert.equal(await store.markFailed("evt_h8_failed", owner1), true);

    // Same ownerToken refused
    const sameOwnerReclaim = await store.tryAcquire("evt_h8_failed", hash1, owner1, {
      eventType: "invoice.paid",
    });
    assert.equal(sameOwnerReclaim.acquired, false);
    assert.equal(sameOwnerReclaim.existingStatus, "failed");

    // Different payload on unexpired failed row refused
    const mismatchFailedReclaim = await store.tryAcquire("evt_h8_failed", hash2, owner2, {
      eventType: "invoice.paid",
    });
    assert.equal(mismatchFailedReclaim.acquired, false);
    assert.equal(mismatchFailedReclaim.existingStatus, "failed");
    assert.equal(mismatchFailedReclaim.payloadMismatch, true);

    // Matching payload + distinct ownerToken succeeds
    const validFailedReclaim = await store.tryAcquire("evt_h8_failed", hash1, owner2, {
      eventType: "invoice.paid",
    });
    assert.equal(validFailedReclaim.acquired, true);
    assert.equal(validFailedReclaim.reclaimed, true);

    // Stale processing with payloadMismatch refused
    const ownerStale = generateOwnerToken();
    await store.tryAcquire("evt_h8_stale", hash1, ownerStale, { eventType: "invoice.confirming" });
    currentMs += 65_000;
    const mismatchStaleReclaim = await store.tryAcquire(
      "evt_h8_stale",
      hash2,
      generateOwnerToken(),
      { eventType: "invoice.confirming" },
    );
    assert.equal(mismatchStaleReclaim.acquired, false);
    assert.equal(mismatchStaleReclaim.existingStatus, "processing");
    assert.equal(mismatchStaleReclaim.payloadMismatch, true);

    // Lost reclaim race (affectedCount === 0 because original worker marked processed right before update)
    const origUpdate = models.PaymosWebhookEventRecord.update.bind(models.PaymosWebhookEventRecord);
    let intercepted = false;
    models.PaymosWebhookEventRecord.update = async (values, opts) => {
      if (!intercepted && opts?.where?.event_id === "evt_h8_stale") {
        intercepted = true;
        // Simulate concurrent completion on the row right before the reclaimer's conditional UPDATE runs
        await origUpdate(
          { status: "processed", processed_at: new Date(currentMs) },
          { where: { event_id: "evt_h8_stale" }, transaction: opts.transaction },
        );
        return [0];
      }
      return origUpdate(values, opts);
    };
    try {
      const lostRace = await store.tryAcquire("evt_h8_stale", hash1, generateOwnerToken(), {
        eventType: "invoice.confirming",
      });
      assert.equal(lostRace.acquired, false);
      assert.equal(lostRace.reason, "already_processed");
      assert.equal(lostRace.existingStatus, "processed");
      assert.equal(lostRace.payloadMismatch, false);
    } finally {
      models.PaymosWebhookEventRecord.update = origUpdate;
    }

    // HIGH-9 & LOW-4: is_test mismatch, unknown invoice.* event, conflicting data.status, paired (amount, currency), occurred_at bounds
    await store.applyWebhookEvent({
      event_id: "evt_h9_init",
      event_type: "invoice.awaiting_payment",
      known_event_type: true,
      version: 1,
      occurred_at: 1700000000,
      data: {
        invoice_id: "inv_h9_1",
        status: "awaiting_payment",
        is_test: true,
        order: { external_id: "ord-h9-1", amount: "40.00", currency: "USD" },
      },
    });

    // is_test mismatch rejected
    await assert.rejects(
      () =>
        store.applyWebhookEvent({
          event_id: "evt_h9_env",
          event_type: "invoice.paid",
          known_event_type: true,
          version: 1,
          occurred_at: 1700000010,
          data: { invoice_id: "inv_h9_1", status: "paid", is_test: false },
        }),
      /environment mismatch/,
    );

    // Unknown invoice.* event rejected (whereas withdrawal.* remains unhandled_event_type)
    await assert.rejects(
      () =>
        store.applyWebhookEvent({
          event_id: "evt_h9_unk",
          event_type: "invoice.invented_event",
          known_event_type: false,
          version: 1,
          occurred_at: 1700000010,
          data: { invoice_id: "inv_h9_1" },
        }),
      /Unknown invoice webhook event type/,
    );
    const nonInv = await store.applyWebhookEvent({
      event_id: "evt_h9_wd",
      event_type: "withdrawal.completed",
      known_event_type: true,
      version: 1,
      occurred_at: 1700000010,
      data: { withdrawal_id: "wd_1" },
    });
    assert.equal(nonInv.action, "unhandled_event_type");

    // Conflicting data.status vs event_type rejected
    await assert.rejects(
      () =>
        store.applyWebhookEvent({
          event_id: "evt_h9_conflict",
          event_type: "invoice.paid",
          known_event_type: true,
          version: 1,
          occurred_at: 1700000010,
          data: { invoice_id: "inv_h9_1", status: "confirming", is_test: true },
        }),
      /conflicting data\.status/,
    );

    // Paired (amount, currency) NEVER mixes order.amount with payment.currency
    await assert.rejects(
      () =>
        store.applyWebhookEvent({
          event_id: "evt_h9_mix_fail",
          event_type: "invoice.awaiting_payment",
          known_event_type: true,
          version: 1,
          occurred_at: 1700000010,
          data: {
            invoice_id: "inv_h9_mix_fail",
            is_test: true,
            order: { external_id: "ord-mix-1", amount: "100.00" },
            payment: { currency: "USDT" },
          },
        }),
      /Cannot insert new PaymosInvoiceRecord/,
    );

    const pairedFromPayment = await store.applyWebhookEvent({
      event_id: "evt_h9_pair_pay",
      event_type: "invoice.awaiting_payment",
      known_event_type: true,
      version: 1,
      occurred_at: 1700000010,
      data: {
        invoice_id: "inv_h9_pair_pay",
        is_test: true,
        order: { external_id: "ord-pair-1", amount: "100.00" },
        payment: { expected: "99.50", currency: "USDT" },
      },
    });
    assert.equal(pairedFromPayment.action, "created");
    assert.equal(pairedFromPayment.invoice.amount_decimal, "99.50");
    assert.equal(pairedFromPayment.invoice.currency, "USDT");

    // LOW-4: occurred_at bounds check
    for (const badTs of [0, -5, 1.5, Number.NaN, 1_000_000_000_000]) {
      await assert.rejects(
        () =>
          store.applyWebhookEvent({
            event_id: "evt_low4_bad",
            event_type: "invoice.paid",
            known_event_type: true,
            version: 1,
            occurred_at: badTs,
            data: { invoice_id: "inv_h9_1", status: "paid", is_test: true },
          }),
        RangeError,
      );
    }

    // MED-4: Concurrent mix of tryAcquire, markProcessed, markFailed, rollbackClaim, pruneExpired on SQLite
    const med4Tokens = Array.from({ length: 4 }, () => generateOwnerToken());
    await store.tryAcquire("evt_med4_proc", hash1, med4Tokens[0], { eventType: "invoice.paid" });
    await store.tryAcquire("evt_med4_fail", hash1, med4Tokens[1], { eventType: "invoice.paid" });
    await store.tryAcquire("evt_med4_roll", hash1, med4Tokens[2], { eventType: "invoice.paid" });

    const [rAcq, rProc, rFail, rRoll, rPrune] = await Promise.all([
      store.tryAcquire("evt_med4_new", hash1, med4Tokens[3], { eventType: "invoice.paid" }),
      store.markProcessed("evt_med4_proc", med4Tokens[0]),
      store.markFailed("evt_med4_fail", med4Tokens[1]),
      store.rollbackClaim("evt_med4_roll", med4Tokens[2]),
      store.pruneExpired(new Date(currentMs)),
    ]);
    assert.equal(rAcq.acquired, true);
    assert.equal(rProc, true);
    assert.equal(rFail, true);
    assert.equal(rRoll, true);
    assert.equal(typeof rPrune, "number");

    // MED-R2-1: Explicit JSON null on optional fields (data.status, order/payment/data amount+currency)
    // treated as absent: falls through from null order to valid payment AND allows updating existing invoices
    const nullOrderFallthrough = await store.applyWebhookEvent({
      event_id: "evt_r2_null_create",
      event_type: "invoice.awaiting_payment",
      known_event_type: true,
      version: 1,
      occurred_at: 1700000020,
      data: {
        invoice_id: "inv_r2_null_1",
        status: null,
        is_test: false,
        amount: null,
        currency: null,
        order: { external_id: "ord-r2-null-1", amount: null, currency: null },
        payment: { expected: "25.00", currency: "USDT" },
      },
    });
    assert.equal(nullOrderFallthrough.action, "created");
    assert.equal(nullOrderFallthrough.currentStatus, "awaiting_payment");
    assert.equal(nullOrderFallthrough.invoice.amount_decimal, "25.00");
    assert.equal(nullOrderFallthrough.invoice.currency, "USDT");

    const nullFieldsUpdate = await store.applyWebhookEvent({
      event_id: "evt_r2_null_update",
      event_type: "invoice.paid",
      known_event_type: true,
      version: 1,
      occurred_at: 1700000030,
      data: {
        invoice_id: "inv_r2_null_1",
        status: null,
        is_test: false,
        amount: null,
        currency: null,
        order: { amount: null, currency: null },
        payment: { expected: null, currency: null },
      },
    });
    assert.equal(nullFieldsUpdate.action, "updated");
    assert.equal(nullFieldsUpdate.previousStatus, "awaiting_payment");
    assert.equal(nullFieldsUpdate.currentStatus, "paid");

    // invoice.paid_late with data.status: null also works cleanly
    const nullPaidLate = await store.applyWebhookEvent({
      event_id: "evt_r2_null_late",
      event_type: "invoice.paid_late",
      known_event_type: true,
      version: 1,
      occurred_at: 1700000040,
      data: { invoice_id: "inv_r2_null_1", status: null, is_test: false },
    });
    assert.equal(nullPaidLate.action, "marked_paid_late");
    assert.equal(nullPaidLate.currentStatus, "paid");

    // Half-null sources still NEVER mix across sources, and non-null invalid status still throws
    await assert.rejects(
      () =>
        store.applyWebhookEvent({
          event_id: "evt_r2_half_null",
          event_type: "invoice.awaiting_payment",
          known_event_type: true,
          version: 1,
          occurred_at: 1700000050,
          data: {
            invoice_id: "inv_r2_half_null",
            is_test: false,
            order: { external_id: "ord-r2-half", amount: "100.00", currency: null },
            payment: { expected: null, currency: "USDT" },
          },
        }),
      /Cannot insert new PaymosInvoiceRecord/,
    );
    for (const badStatus of [123, "bogus"]) {
      await assert.rejects(
        () =>
          store.applyWebhookEvent({
            event_id: "evt_r2_bad_status",
            event_type: "invoice.paid",
            known_event_type: true,
            version: 1,
            occurred_at: 1700000060,
            data: { invoice_id: "inv_r2_null_1", status: badStatus, is_test: false },
          }),
        RangeError,
      );
    }
  } finally {
    await sequelize.close();
  }
});

test("Environment isolation: strict boolean is_test and expectedEnvironment fail-closed in webhook verifier and Sequelize store", async () => {
  const secret = "whsec_env_isolation_seq";
  const now = 1700000000;
  const signRaw = (payload) => {
    const rawBody = JSON.stringify(payload);
    const sig = buildPaymosWebhookSignatureHeader({ secret, timestamp: now, rawBody });
    return { rawBody, sig };
  };

  // 1. verifyPaymosWebhook & verifyWebhookHttpRequest with expectedEnvironment: 'live' reject sandbox invoice.paid
  const sandboxPaid = signRaw({
    event_id: "evt_sbx_in_live",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: now,
    data: {
      invoice_id: "inv_sbx_live_1",
      status: "paid",
      is_test: true,
      order: { external_id: "ord-sbx-1", amount: "50.00", currency: "USDT" },
    },
  });
  const directMismatch = verifyPaymosWebhook({
    secret,
    signatureHeader: sandboxPaid.sig,
    rawBody: sandboxPaid.rawBody,
    nowSeconds: now,
    strictEventType: true,
    expectedEnvironment: "live",
  });
  assert.equal(directMismatch.ok, false);
  assert.equal(directMismatch.stage, "payload");
  assert.equal(directMismatch.reason, "environment_mismatch");

  const httpMismatch = verifyWebhookHttpRequest({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: sandboxPaid.sig,
    },
    rawBody: sandboxPaid.rawBody,
    secret,
    nowSeconds: now,
    strictEventType: true,
    expectedEnvironment: "live",
  });
  assert.equal(httpMismatch.ok, false);
  assert.equal(httpMismatch.response.status, 403);
  assert.equal(httpMismatch.response.problem.code, "environment_mismatch");

  // 2. Missing, null, string, or numeric is_test fails closed with 400 invalid_is_test
  for (const [label, extra] of [
    ["missing", {}],
    ["null", { is_test: null }],
    ["string_false", { is_test: "false" }],
    ["string_true", { is_test: "true" }],
    ["num_zero", { is_test: 0 }],
    ["num_one", { is_test: 1 }],
  ]) {
    const bad = signRaw({
      event_id: `evt_bad_istest_${label}`,
      event_type: "invoice.paid",
      version: 1,
      occurred_at: now,
      data: {
        invoice_id: "inv_bad_flag_1",
        status: "paid",
        order: { external_id: "ord-bad-1", amount: "10.00", currency: "USDT" },
        ...extra,
      },
    });
    const res = verifyWebhookHttpRequest({
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: bad.sig,
      },
      rawBody: bad.rawBody,
      secret,
      nowSeconds: now,
      strictEventType: true,
      expectedEnvironment: "live",
    });
    assert.equal(res.ok, false, `Expected failure for ${label}`);
    assert.equal(res.response.status, 400, `Expected 400 for ${label}`);
    assert.equal(res.response.problem.code, "invalid_is_test", `Expected invalid_is_test for ${label}`);
  }

  // 3. Valid live invoice.paid (is_test: false) passes verifyWebhookHttpRequest with expectedEnvironment: 'live'
  const livePaid = signRaw({
    event_id: "evt_live_ok_1",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: now,
    data: {
      invoice_id: "inv_live_ok_1",
      status: "paid",
      is_test: false,
      order: { external_id: "ord-live-ok-1", amount: "50.00", currency: "USDT" },
    },
  });
  const httpOk = verifyWebhookHttpRequest({
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: livePaid.sig,
    },
    rawBody: livePaid.rawBody,
    secret,
    nowSeconds: now,
    strictEventType: true,
    expectedEnvironment: "live",
  });
  assert.equal(httpOk.ok, true);

  // 4. SequelizePaymosWebhookStore enforces strict boolean is_test (no ?? false fallback) and expectedEnvironment: 'live'
  const { sequelize, models } = await createSqliteHarness();
  try {
    assert.throws(
      () => new SequelizePaymosWebhookStore(sequelize, models, { expectedEnvironment: "production" }),
      RangeError,
    );

    const liveStore = new SequelizePaymosWebhookStore(sequelize, models, {
      expectedEnvironment: "live",
    });
    const unpinnedStore = new SequelizePaymosWebhookStore(sequelize, models);

    // Missing or non-boolean is_test MUST fail closed even on an unpinned store (no silent is_test: false!)
    for (const badIsTest of [undefined, null, "false", 0, 1]) {
      const badData =
        badIsTest === undefined
          ? {
              invoice_id: "inv_no_istest_1",
              status: "paid",
              order: { external_id: "ord-no-istest-1", amount: "10.00", currency: "USDT" },
            }
          : {
              invoice_id: "inv_no_istest_1",
              status: "paid",
              is_test: badIsTest,
              order: { external_id: "ord-no-istest-1", amount: "10.00", currency: "USDT" },
            };
      await assert.rejects(
        () =>
          unpinnedStore.applyWebhookEvent({
            event_id: "evt_no_istest_1",
            event_type: "invoice.paid",
            known_event_type: true,
            version: 1,
            occurred_at: now,
            data: badData,
          }),
        RangeError,
      );
    }
    assert.equal(await models.PaymosInvoiceRecord.findByPk("inv_no_istest_1"), null);

    // Live store rejects sandbox invoice.paid in both applyWebhookEvent and processVerifiedWebhook
    const sandboxEventObj = JSON.parse(sandboxPaid.rawBody);
    await assert.rejects(
      () => liveStore.applyWebhookEvent({ ...sandboxEventObj, known_event_type: true }),
      /environment mismatch/i,
    );
    let handlerInvoked = false;
    await assert.rejects(
      () =>
        liveStore.processVerifiedWebhook(
          { ...sandboxEventObj, known_event_type: true },
          sandboxPaid.rawBody,
          async () => {
            handlerInvoked = true;
          },
        ),
      /environment mismatch/i,
    );
    assert.equal(handlerInvoked, false);
    assert.equal(await models.PaymosInvoiceRecord.findByPk("inv_sbx_live_1"), null);
    assert.equal(await models.PaymosWebhookEventRecord.findByPk("evt_sbx_in_live"), null);

    // payment_channel.* missing is_test also fails closed
    await assert.rejects(
      () =>
        unpinnedStore.applyWebhookEvent({
          event_id: "evt_pch_no_istest",
          event_type: "payment_channel.deposit.confirmed",
          known_event_type: true,
          version: 1,
          occurred_at: now,
          data: { id: "pcd_1", status: "confirmed" },
        }),
      RangeError,
    );

    // Live store accepts genuine live invoice.paid (is_test: false) and persists is_test === false
    const appliedLive = await liveStore.applyWebhookEvent(httpOk.event);
    assert.equal(appliedLive.action, "created");
    assert.equal(appliedLive.currentStatus, "paid");
    assert.equal(Boolean(appliedLive.invoice.is_test), false);
  } finally {
    await sequelize.close();
  }
});
