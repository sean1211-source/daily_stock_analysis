# -*- coding: utf-8 -*-
"""Publish dated Telegram report chunks to the optional Cloudflare KV cache."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
from typing import Any, Iterable, Optional, Set

import requests


logger = logging.getLogger(__name__)

TELEGRAM_CACHE_INGEST_URL = (
    "https://daily-stock-telegram-cache.natural-streetcar.workers.dev/ingest"
)


def _ingest_signature(bot_token: str, timestamp: str, body: bytes) -> str:
    key = hashlib.sha256(
        b"daily-stock-analysis:telegram-cache:v1\x00"
        + bot_token.strip().encode("utf-8")
    ).digest()
    message = timestamp.encode("ascii") + b"." + body
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def publish_telegram_stock_cache(
    *,
    bot_token: str,
    report_date: str,
    generated_at: str,
    entries: Iterable[dict[str, Any]],
    ingest_url: str = TELEGRAM_CACHE_INGEST_URL,
    timeout_seconds: float = 5.0,
    session: Optional[Any] = None,
) -> Set[str]:
    """Publish cache entries and return ticker codes confirmed as stored.

    This is an optional enhancement to Telegram delivery. Every failure is
    contained here so the scheduled report can still be sent without buttons.
    """
    entry_list = list(entries)
    if not bot_token.strip() or not report_date or not entry_list:
        return set()

    payload = {
        "report_date": report_date,
        "generated_at": generated_at,
        "entries": entry_list,
    }
    body = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    timestamp = str(int(time.time()))
    headers = {
        "content-type": "application/json",
        "user-agent": "daily-stock-analysis-telegram-cache/1.0",
        "x-dsa-timestamp": timestamp,
        "x-dsa-signature": _ingest_signature(bot_token, timestamp, body),
    }

    try:
        poster = session.post if session is not None else requests.post
        response = poster(
            ingest_url,
            data=body,
            headers=headers,
            timeout=timeout_seconds,
        )
        if response.status_code != 200:
            logger.warning(
                "Telegram cache publish failed with HTTP %s; sending report without buttons",
                response.status_code,
            )
            return set()
        result = response.json()
    except Exception as exc:
        logger.warning(
            "Telegram cache publish failed (%s); sending report without buttons",
            type(exc).__name__,
        )
        return set()

    stored = result.get("stored") if isinstance(result, dict) else None
    if not isinstance(stored, list):
        logger.warning("Telegram cache publish returned an invalid response")
        return set()
    return {str(code).upper() for code in stored}


TELEGRAM_CACHE_MESSAGES_URL = (
    "https://daily-stock-telegram-cache.natural-streetcar.workers.dev/messages"
)


def register_telegram_messages(
    *,
    bot_token: str,
    report_date: str,
    chat_id: str,
    message_ids: Iterable[int],
    cleanup_previous: bool,
    messages_url: str = TELEGRAM_CACHE_MESSAGES_URL,
    timeout_seconds: float = 5.0,
    session: Optional[Any] = None,
) -> bool:
    """Track sent report messages so the Worker can delete the previous batch.

    Fail-open like cache publishing: cleanup problems must never fail or
    resend the report itself.
    """
    ids = [int(message_id) for message_id in message_ids if int(message_id) > 0]
    if not bot_token.strip() or not report_date or not chat_id or not ids:
        return False

    payload = {
        "report_date": report_date,
        "chat_id": str(chat_id),
        "message_ids": ids,
        "cleanup_previous": bool(cleanup_previous),
    }
    body = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    timestamp = str(int(time.time()))
    headers = {
        "content-type": "application/json",
        "user-agent": "daily-stock-analysis-telegram-cache/1.0",
        "x-dsa-timestamp": timestamp,
        "x-dsa-signature": _ingest_signature(bot_token, timestamp, body),
    }
    try:
        poster = session.post if session is not None else requests.post
        response = poster(
            messages_url,
            data=body,
            headers=headers,
            timeout=timeout_seconds,
        )
        if response.status_code != 200:
            logger.warning(
                "Telegram message tracking failed with HTTP %s; previous batch kept",
                response.status_code,
            )
            return False
        result = response.json()
    except Exception as exc:
        logger.warning(
            "Telegram message tracking failed (%s); previous batch kept",
            type(exc).__name__,
        )
        return False
    return bool(isinstance(result, dict) and result.get("ok"))
