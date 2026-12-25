import assert from "node:assert/strict";
import test from "node:test";

import worker, {
  deriveIngestSignature,
  deriveWebhookSecret,
  parseCallbackData,
} from "../src/index.js";

function makeEnv() {
  const values = new Map();
  return {
    TELEGRAM_BOT_TOKEN: "test-token",
    ALLOWED_TELEGRAM_CHAT_ID: "12345",
    REPORT_CACHE: {
      values,
      async get(key) {
        return values.get(key) || null;
      },
      async put(key, value) {
        values.set(key, value);
      },
    },
  };
}

test("parseCallbackData accepts dated ticker callbacks only", () => {
  assert.deepEqual(parseCallbackData("s:2026-12-25:AMZN"), {
    reportDate: "2026-12-25",
    code: "AMZN",
  });
  assert.equal(parseCallbackData("s:2026-02-30:AMZN"), null);
  assert.equal(parseCallbackData("https://example.com"), null);
});

test("derived secrets ignore surrounding token whitespace", async () => {
  assert.equal(
    await deriveWebhookSecret(" test-token\n"),
    await deriveWebhookSecret("test-token"),
  );
});

test("setup returns a sanitized error when Telegram rejects the token", async () => {
  const env = makeEnv();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    Response.json(
      { ok: false, description: "Unauthorized" },
      { status: 401 },
    );
  try {
    const response = await worker.fetch(
      new Request("https://worker.example/setup", { method: "POST" }),
      env,
    );
    assert.equal(response.status, 502);
    const body = await response.json();
    assert.equal(body.error, "telegram_setup_failed");
    assert.match(body.detail, /Unauthorized/);
    assert.doesNotMatch(JSON.stringify(body), /test-token/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("ingest requires a valid signature and stores dated entries", async () => {
  const env = makeEnv();
  const payload = {
    report_date: "2026-12-25",
    generated_at: "2026-12-25 07:15:00",
    entries: [{ code: "AMZN", parse_mode: "HTML", chunks: ["<b>AMZN</b>"] }],
  };
  const body = JSON.stringify(payload);
  const timestamp = String(Math.floor(Date.now() / 1000));

  const rejected = await worker.fetch(
    new Request("https://worker.example/ingest", {
      method: "POST",
      headers: { "x-dsa-timestamp": timestamp, "x-dsa-signature": "bad" },
      body,
    }),
    env,
  );
  assert.equal(rejected.status, 401);

  const signature = await deriveIngestSignature(env.TELEGRAM_BOT_TOKEN, timestamp, body);
  const accepted = await worker.fetch(
    new Request("https://worker.example/ingest", {
      method: "POST",
      headers: { "x-dsa-timestamp": timestamp, "x-dsa-signature": signature },
      body,
    }),
    env,
  );
  assert.equal(accepted.status, 200);
  assert.deepEqual((await accepted.json()).stored, ["AMZN"]);
  assert.match(env.REPORT_CACHE.values.get("report:2026-12-25:AMZN"), /AMZN/);
  assert.deepEqual(
    JSON.parse(env.REPORT_CACHE.values.get("report:2026-12-25:index")),
    ["AMZN"],
  );
});

test("webhook verifies secret and allowlist before sending cached chunks", async () => {
  const env = makeEnv();
  env.REPORT_CACHE.values.set(
    "report:2026-12-25:AMZN",
    JSON.stringify({ parse_mode: "HTML", chunks: ["<b>AMZN 分析</b>"] }),
  );
  env.REPORT_CACHE.values.set(
    "report:2026-12-25:index",
    JSON.stringify(["AMZN", "TSLA", "VOO", "GOOGL"]),
  );
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    calls.push({ url, payload: JSON.parse(options.body) });
    return Response.json({ ok: true, result: { message_id: 555 } });
  };
  try {
    const secret = await deriveWebhookSecret(env.TELEGRAM_BOT_TOKEN);
    const update = {
      callback_query: {
        id: "callback-1",
        data: "s:2026-12-25:AMZN",
        from: { id: 999 },
        message: { chat: { id: 12345 } },
      },
    };
    const response = await worker.fetch(
      new Request("https://worker.example/telegram-webhook", {
        method: "POST",
        headers: { "x-telegram-bot-api-secret-token": secret },
        body: JSON.stringify(update),
      }),
      env,
    );
    assert.equal(response.status, 200);
    assert.equal(calls.length, 2);
    assert.match(calls[0].url, /answerCallbackQuery$/);
    assert.match(calls[1].url, /sendMessage$/);
    assert.equal(calls[1].payload.text, "<b>AMZN 分析</b>");
    assert.deepEqual(calls[1].payload.reply_markup, {
      inline_keyboard: [
        [
          { text: "AMZN", callback_data: "s:2026-12-25:AMZN" },
          { text: "TSLA", callback_data: "s:2026-12-25:TSLA" },
          { text: "VOO", callback_data: "s:2026-12-25:VOO" },
        ],
        [{ text: "GOOGL", callback_data: "s:2026-12-25:GOOGL" }],
      ],
    });

    assert.deepEqual(
      JSON.parse(env.REPORT_CACHE.values.get("messages:12345")).map((e) => e.id),
      [555],
    );

    const rejected = await worker.fetch(
      new Request("https://worker.example/telegram-webhook", {
        method: "POST",
        headers: { "x-telegram-bot-api-secret-token": "bad" },
        body: JSON.stringify(update),
      }),
      env,
    );
    assert.equal(rejected.status, 401);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("messages endpoint deletes the previous tracked batch only on cleanup", async () => {
  const env = makeEnv();
  env.REPORT_CACHE.values.set(
    "messages:12345",
    JSON.stringify([
      { id: 101, report_date: "2026-12-25", sent_at: Date.now() },
      { id: 102, report_date: "2026-12-25", sent_at: Date.now() },
    ]),
  );
  const calls = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    calls.push({ url, payload: JSON.parse(options.body) });
    return Response.json({ ok: true, result: true });
  };
  try {
    const payload = {
      report_date: "2026-12-26",
      chat_id: "12345",
      message_ids: [201, 202],
      cleanup_previous: true,
    };
    const body = JSON.stringify(payload);
    const timestamp = String(Math.floor(Date.now() / 1000));
    const signature = await deriveIngestSignature(env.TELEGRAM_BOT_TOKEN, timestamp, body);
    const response = await worker.fetch(
      new Request("https://worker.example/messages", {
        method: "POST",
        headers: { "x-dsa-timestamp": timestamp, "x-dsa-signature": signature },
        body,
      }),
      env,
    );
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { ok: true, tracked: 2, deleted: 2 });
    assert.equal(calls.length, 1);
    assert.match(calls[0].url, /deleteMessages$/);
    assert.deepEqual(calls[0].payload.message_ids, [101, 102]);
    assert.deepEqual(
      JSON.parse(env.REPORT_CACHE.values.get("messages:12345")).map((e) => e.id),
      [201, 202],
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});
