# Telegram report cache Worker

Optional Cloudflare Worker + KV companion for the scheduled Telegram report.

- `POST /ingest` receives dated per-ticker Telegram HTML chunks from GitHub Actions.
- `POST /messages` tracks sent report message IDs and, after a new batch is fully sent, deletes the previous tracked batch (report chunks plus opened ticker replies) within Telegram's 48-hour deletion window.
- `POST /telegram-webhook` answers Inline Keyboard callback queries from KV and repeats the ticker buttons at the end of each cached reply.
- `POST /setup` performs the one-time Telegram `setWebhook` call after secrets exist.
- `GET /health` reports only whether required bindings and secrets are present.

Required Worker secrets:

- `TELEGRAM_BOT_TOKEN`
- `ALLOWED_TELEGRAM_CHAT_ID`
- Optional: `ALLOWED_TELEGRAM_USER_ID`

Required KV binding:

- `REPORT_CACHE`

The ingest signature and Telegram webhook secret are derived from the bot token
with separate domain labels; the token itself is never sent to `/ingest`.
Cached reports expire after 14 days. Cache or Worker failures do not block the
scheduled Email or Telegram report: the sender omits callback buttons when the
cache publish step fails.

Rollback: delete the Telegram webhook, revert the Telegram sender change, then
disable or delete this Worker and its KV namespace. The daily workflow schedule
and Email configuration are not part of this deployment.
