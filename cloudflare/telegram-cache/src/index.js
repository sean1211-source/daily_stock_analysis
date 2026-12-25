const CACHE_TTL_SECONDS = 14 * 24 * 60 * 60;
const MAX_INGEST_BYTES = 1_000_000;
const MAX_ENTRIES = 50;
const MAX_CHUNKS_PER_ENTRY = 20;
const MAX_TELEGRAM_UTF16 = 4096;
const CODE_RE = /^[A-Z][A-Z0-9.-]{0,14}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const CALLBACK_RE = /^s:(\d{4}-\d{2}-\d{2}):([A-Z][A-Z0-9.-]{0,14})$/;
const SETUP_KEY = "meta:setup-complete";

const encoder = new TextEncoder();

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

function bytesToHex(bytes) {
  return [...new Uint8Array(bytes)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256Bytes(text) {
  return crypto.subtle.digest("SHA-256", encoder.encode(text));
}

async function hmacHex(keyBytes, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return bytesToHex(signature);
}

function normalizeBotToken(botToken) {
  return String(botToken || "").trim();
}

export async function deriveIngestSignature(botToken, timestamp, bodyText) {
  const key = await sha256Bytes(
    `daily-stock-analysis:telegram-cache:v1\0${normalizeBotToken(botToken)}`,
  );
  return hmacHex(key, `${timestamp}.${bodyText}`);
}

export async function deriveWebhookSecret(botToken) {
  const key = await sha256Bytes(
    `daily-stock-analysis:telegram-webhook:v1\0${normalizeBotToken(botToken)}`,
  );
  return hmacHex(key, "telegram-webhook");
}

function timingSafeEqual(left, right) {
  const a = encoder.encode(String(left || ""));
  const b = encoder.encode(String(right || ""));
  let diff = a.length ^ b.length;
  const length = Math.max(a.length, b.length);
  for (let i = 0; i < length; i += 1) {
    diff |= (a[i] || 0) ^ (b[i] || 0);
  }
  return diff === 0;
}

export function parseCallbackData(data) {
  const match = CALLBACK_RE.exec(String(data || ""));
  if (!match || !isValidDate(match[1])) return null;
  return { reportDate: match[1], code: match[2] };
}

function isValidDate(value) {
  if (!DATE_RE.test(value)) return false;
  const date = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function cacheKey(reportDate, code) {
  return `report:${reportDate}:${code}`;
}

function indexKey(reportDate) {
  return `report:${reportDate}:index`;
}

const TRACKED_MESSAGES_TTL_SECONDS = 3 * 24 * 60 * 60;
const DELETE_WINDOW_MS = 47 * 60 * 60 * 1000;
const MAX_TRACKED_MESSAGES = 500;

function messagesKey(chatId) {
  return `messages:${chatId}`;
}

async function loadTrackedMessages(env, chatId) {
  try {
    const text = await env.REPORT_CACHE.get(messagesKey(chatId), { cacheTtl: 30 });
    const entries = JSON.parse(text || "[]");
    if (!Array.isArray(entries)) return [];
    const cutoff = Date.now() - DELETE_WINDOW_MS;
    return entries.filter(
      (entry) =>
        Number.isInteger(entry?.id) &&
        entry.id > 0 &&
        Number.isFinite(entry?.sent_at) &&
        entry.sent_at >= cutoff,
    );
  } catch {
    return [];
  }
}

async function saveTrackedMessages(env, chatId, entries) {
  await env.REPORT_CACHE.put(
    messagesKey(chatId),
    JSON.stringify(entries.slice(-MAX_TRACKED_MESSAGES)),
    { expirationTtl: TRACKED_MESSAGES_TTL_SECONDS },
  );
}

async function deleteTrackedMessages(env, chatId, entries) {
  const deleted = new Set();
  for (let i = 0; i < entries.length; i += 100) {
    const batch = entries.slice(i, i + 100);
    try {
      await telegramApi(env, "deleteMessages", {
        chat_id: chatId,
        message_ids: batch.map((entry) => entry.id),
      });
      batch.forEach((entry) => deleted.add(entry.id));
    } catch {
      for (const entry of batch) {
        try {
          await telegramApi(env, "deleteMessage", {
            chat_id: chatId,
            message_id: entry.id,
          });
          deleted.add(entry.id);
        } catch (error) {
          if (/not found/i.test(error.message)) deleted.add(entry.id);
          else console.error(`Failed to delete Telegram message: ${error.message}`);
        }
      }
    }
  }
  return deleted;
}

async function verifySignedRequest(request, env) {
  const timestamp = request.headers.get("x-dsa-timestamp") || "";
  const signature = request.headers.get("x-dsa-signature") || "";
  const timestampNumber = Number(timestamp);
  if (
    !Number.isInteger(timestampNumber) ||
    Math.abs(Math.floor(Date.now() / 1000) - timestampNumber) > 300
  ) {
    return { error: jsonResponse({ ok: false, error: "stale_timestamp" }, 401) };
  }
  const bodyText = await request.text();
  if (encoder.encode(bodyText).length > MAX_INGEST_BYTES) {
    return { error: jsonResponse({ ok: false, error: "payload_too_large" }, 413) };
  }
  const expected = await deriveIngestSignature(env.TELEGRAM_BOT_TOKEN, timestamp, bodyText);
  if (!timingSafeEqual(signature, expected)) {
    return { error: jsonResponse({ ok: false, error: "bad_signature" }, 401) };
  }
  try {
    return { payload: JSON.parse(bodyText) };
  } catch {
    return { error: jsonResponse({ ok: false, error: "invalid_json" }, 400) };
  }
}

async function handleMessages(request, env) {
  if (!isConfigured(env)) {
    return jsonResponse({ ok: false, error: "worker_not_configured" }, 503);
  }
  const verified = await verifySignedRequest(request, env);
  if (verified.error) return verified.error;
  const payload = verified.payload;
  const reportDate = String(payload.report_date || "");
  const chatId = String(payload.chat_id || "");
  const messageIds = Array.isArray(payload.message_ids) ? payload.message_ids : [];
  if (
    !isValidDate(reportDate) ||
    !timingSafeEqual(chatId, String(env.ALLOWED_TELEGRAM_CHAT_ID || "").trim()) ||
    messageIds.length === 0 ||
    messageIds.length > 100 ||
    messageIds.some((id) => !Number.isInteger(id) || id <= 0)
  ) {
    return jsonResponse({ ok: false, error: "invalid_payload" }, 400);
  }

  const now = Date.now();
  const previous = await loadTrackedMessages(env, chatId);
  const newEntries = [...new Set(messageIds)].map((id) => ({
    id,
    report_date: reportDate,
    sent_at: now,
  }));
  const newIds = new Set(newEntries.map((entry) => entry.id));
  let kept = previous.filter((entry) => !newIds.has(entry.id));
  let deletedCount = 0;
  if (payload.cleanup_previous === true && kept.length > 0) {
    const deleted = await deleteTrackedMessages(env, chatId, kept);
    deletedCount = deleted.size;
    kept = kept.filter((entry) => !deleted.has(entry.id));
  }
  await saveTrackedMessages(env, chatId, [...kept, ...newEntries]);
  return jsonResponse({ ok: true, tracked: newEntries.length, deleted: deletedCount });
}

export function buildStockKeyboard(reportDate, codes) {
  const rows = [];
  for (let i = 0; i < codes.length; i += 3) {
    rows.push(
      codes.slice(i, i + 3).map((code) => ({
        text: code,
        callback_data: `s:${reportDate}:${code}`,
      })),
    );
  }
  return rows.length ? { inline_keyboard: rows } : null;
}

async function telegramApi(env, method, payload) {
  const response = await fetch(
    `https://api.telegram.org/bot${normalizeBotToken(env.TELEGRAM_BOT_TOKEN)}/${method}`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    },
  );
  let body = null;
  try {
    body = await response.json();
  } catch {
    body = null;
  }
  if (!response.ok || !body?.ok) {
    const description = body?.description || `HTTP ${response.status}`;
    throw new Error(`Telegram ${method} failed: ${description}`);
  }
  return body.result;
}

function stripHtml(text) {
  return String(text || "")
    .replace(/<[^>]+>/g, "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&")
    .trim();
}

function isConfigured(env) {
  return Boolean(
    normalizeBotToken(env.TELEGRAM_BOT_TOKEN) &&
      String(env.ALLOWED_TELEGRAM_CHAT_ID || "").trim() &&
      env.REPORT_CACHE,
  );
}

async function handleSetup(request, env) {
  if (!isConfigured(env)) {
    return jsonResponse({ ok: false, error: "worker_not_configured" }, 503);
  }
  try {
    if (await env.REPORT_CACHE.get(SETUP_KEY)) {
      return jsonResponse({ ok: false, error: "setup_already_completed" }, 409);
    }

    const webhookUrl = new URL("/telegram-webhook", request.url).toString();
    const current = await telegramApi(env, "getWebhookInfo", {});
    if (current?.url && current.url !== webhookUrl) {
      return jsonResponse({ ok: false, error: "webhook_already_set_elsewhere" }, 409);
    }

    await telegramApi(env, "setWebhook", {
      url: webhookUrl,
      secret_token: await deriveWebhookSecret(env.TELEGRAM_BOT_TOKEN),
      allowed_updates: ["callback_query"],
      drop_pending_updates: true,
    });
    await env.REPORT_CACHE.put(SETUP_KEY, new Date().toISOString());
    return jsonResponse({ ok: true, webhook_url: webhookUrl });
  } catch (error) {
    const token = normalizeBotToken(env.TELEGRAM_BOT_TOKEN);
    const detail = String(error?.message || "setup failed")
      .split(token)
      .join("[redacted]")
      .slice(0, 200);
    console.error(detail);
    return jsonResponse(
      { ok: false, error: "telegram_setup_failed", detail },
      502,
    );
  }
}

function validateEntry(entry) {
  if (!entry || typeof entry !== "object") return null;
  const code = String(entry.code || "").trim().toUpperCase();
  const chunks = Array.isArray(entry.chunks) ? entry.chunks : [];
  if (!CODE_RE.test(code)) return null;
  if (chunks.length === 0 || chunks.length > MAX_CHUNKS_PER_ENTRY) return null;
  if (
    chunks.some(
      (chunk) =>
        typeof chunk !== "string" ||
        chunk.length === 0 ||
        chunk.length > MAX_TELEGRAM_UTF16,
    )
  ) {
    return null;
  }
  return {
    code,
    parse_mode: entry.parse_mode === "HTML" ? "HTML" : null,
    chunks,
  };
}

async function handleIngest(request, env) {
  if (!isConfigured(env)) {
    return jsonResponse({ ok: false, error: "worker_not_configured" }, 503);
  }

  const timestamp = request.headers.get("x-dsa-timestamp") || "";
  const signature = request.headers.get("x-dsa-signature") || "";
  const timestampNumber = Number(timestamp);
  if (
    !Number.isInteger(timestampNumber) ||
    Math.abs(Math.floor(Date.now() / 1000) - timestampNumber) > 300
  ) {
    return jsonResponse({ ok: false, error: "stale_timestamp" }, 401);
  }

  const bodyText = await request.text();
  if (encoder.encode(bodyText).length > MAX_INGEST_BYTES) {
    return jsonResponse({ ok: false, error: "payload_too_large" }, 413);
  }
  const expected = await deriveIngestSignature(
    env.TELEGRAM_BOT_TOKEN,
    timestamp,
    bodyText,
  );
  if (!timingSafeEqual(signature, expected)) {
    return jsonResponse({ ok: false, error: "bad_signature" }, 401);
  }

  let payload;
  try {
    payload = JSON.parse(bodyText);
  } catch {
    return jsonResponse({ ok: false, error: "invalid_json" }, 400);
  }

  const reportDate = String(payload.report_date || "");
  const generatedAt = String(payload.generated_at || "").slice(0, 64);
  const entries = Array.isArray(payload.entries) ? payload.entries : [];
  if (!isValidDate(reportDate) || entries.length === 0 || entries.length > MAX_ENTRIES) {
    return jsonResponse({ ok: false, error: "invalid_payload" }, 400);
  }

  const unique = new Map();
  for (const rawEntry of entries) {
    const entry = validateEntry(rawEntry);
    if (entry && !unique.has(entry.code)) unique.set(entry.code, entry);
  }
  if (unique.size === 0) {
    return jsonResponse({ ok: false, error: "no_valid_entries" }, 400);
  }

  const results = await Promise.allSettled(
    [...unique.values()].map(async (entry) => {
      await env.REPORT_CACHE.put(
        cacheKey(reportDate, entry.code),
        JSON.stringify({
          report_date: reportDate,
          generated_at: generatedAt,
          code: entry.code,
          parse_mode: entry.parse_mode,
          chunks: entry.chunks,
        }),
        { expirationTtl: CACHE_TTL_SECONDS },
      );
      return entry.code;
    }),
  );
  const stored = [];
  const failed = [];
  results.forEach((result, index) => {
    const code = [...unique.keys()][index];
    if (result.status === "fulfilled") stored.push(code);
    else failed.push(code);
  });

  if (stored.length > 0) {
    try {
      await env.REPORT_CACHE.put(indexKey(reportDate), JSON.stringify(stored), {
        expirationTtl: CACHE_TTL_SECONDS,
      });
    } catch (error) {
      console.error(`Failed to store report index: ${error.message}`);
    }
  }

  return jsonResponse(
    { ok: stored.length > 0, report_date: reportDate, stored, failed },
    stored.length > 0 ? 200 : 502,
  );
}

async function answerCallback(env, callbackQueryId, text) {
  if (!callbackQueryId) return;
  try {
    await telegramApi(env, "answerCallbackQuery", {
      callback_query_id: callbackQueryId,
      text,
    });
  } catch (error) {
    console.error(error.message);
  }
}

async function handleWebhook(request, env) {
  if (!isConfigured(env)) {
    return jsonResponse({ ok: false, error: "worker_not_configured" }, 503);
  }
  const providedSecret =
    request.headers.get("x-telegram-bot-api-secret-token") || "";
  const expectedSecret = await deriveWebhookSecret(env.TELEGRAM_BOT_TOKEN);
  if (!timingSafeEqual(providedSecret, expectedSecret)) {
    return jsonResponse({ ok: false, error: "bad_webhook_secret" }, 401);
  }

  let update;
  try {
    update = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "invalid_json" }, 400);
  }

  const callback = update.callback_query;
  if (!callback) return jsonResponse({ ok: true, ignored: true });

  const chatId = String(callback.message?.chat?.id ?? "");
  const userId = String(callback.from?.id ?? "");
  const allowedChat = timingSafeEqual(
    chatId,
    String(env.ALLOWED_TELEGRAM_CHAT_ID || "").trim(),
  );
  const allowedUserId = String(env.ALLOWED_TELEGRAM_USER_ID || "").trim();
  const allowedUser = !allowedUserId || timingSafeEqual(userId, allowedUserId);
  if (!allowedChat || !allowedUser) {
    await answerCallback(env, callback.id, "無權限使用此按鈕");
    return jsonResponse({ ok: true, ignored: true });
  }

  const parsed = parseCallbackData(callback.data);
  if (!parsed) {
    await answerCallback(env, callback.id, "按鈕資料無效");
    return jsonResponse({ ok: true, ignored: true });
  }

  const cachedText = await env.REPORT_CACHE.get(
    cacheKey(parsed.reportDate, parsed.code),
    { cacheTtl: 30 },
  );
  if (!cachedText) {
    await answerCallback(
      env,
      callback.id,
      "快取同步中或已過期，請稍後再點或看當日完整報告",
    );
    return jsonResponse({ ok: true, cache_miss: true });
  }

  let cached;
  try {
    cached = JSON.parse(cachedText);
  } catch {
    await answerCallback(env, callback.id, "快取資料損壞，請看當日完整報告");
    return jsonResponse({ ok: true, cache_invalid: true });
  }

  await answerCallback(env, callback.id, `${parsed.code} · ${parsed.reportDate}`);
  let keyboard = null;
  try {
    const indexText = await env.REPORT_CACHE.get(indexKey(parsed.reportDate), {
      cacheTtl: 30,
    });
    const codes = JSON.parse(indexText || "[]");
    if (Array.isArray(codes)) {
      keyboard = buildStockKeyboard(
        parsed.reportDate,
        codes.filter((code) => CODE_RE.test(String(code || ""))),
      );
    }
  } catch (error) {
    console.error(`Failed to load report index: ${error.message}`);
  }

  const threadId = callback.message?.message_thread_id;
  const chunks = cached.chunks || [];
  const sentMessageIds = [];
  for (const [index, chunk] of chunks.entries()) {
    const payload = {
      chat_id: chatId,
      text: chunk,
      disable_web_page_preview: true,
    };
    if (cached.parse_mode) payload.parse_mode = cached.parse_mode;
    if (threadId) payload.message_thread_id = threadId;
    if (keyboard && index === chunks.length - 1) {
      payload.reply_markup = keyboard;
    }
    try {
      const sent = await telegramApi(env, "sendMessage", payload);
      if (sent?.message_id) sentMessageIds.push(sent.message_id);
    } catch (error) {
      if (!cached.parse_mode) {
        console.error(error.message);
        break;
      }
      try {
        const plainPayload = { ...payload, text: stripHtml(chunk) };
        delete plainPayload.parse_mode;
        const sent = await telegramApi(env, "sendMessage", plainPayload);
        if (sent?.message_id) sentMessageIds.push(sent.message_id);
      } catch (fallbackError) {
        console.error(fallbackError.message);
        break;
      }
    }
  }
  if (sentMessageIds.length > 0) {
    try {
      const tracked = await loadTrackedMessages(env, chatId);
      const now = Date.now();
      await saveTrackedMessages(env, chatId, [
        ...tracked,
        ...sentMessageIds.map((id) => ({
          id,
          report_date: parsed.reportDate,
          sent_at: now,
        })),
      ]);
    } catch (error) {
      console.error(`Failed to track Telegram reply: ${error.message}`);
    }
  }
  return jsonResponse({ ok: true });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse({ ok: true, configured: isConfigured(env) });
    }
    if (request.method === "POST" && url.pathname === "/setup") {
      return handleSetup(request, env);
    }
    if (request.method === "POST" && url.pathname === "/ingest") {
      return handleIngest(request, env);
    }
    if (request.method === "POST" && url.pathname === "/messages") {
      return handleMessages(request, env);
    }
    if (request.method === "POST" && url.pathname === "/telegram-webhook") {
      return handleWebhook(request, env);
    }
    return jsonResponse({ ok: false, error: "not_found" }, 404);
  },
};
