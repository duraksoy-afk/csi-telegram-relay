# -*- coding: utf-8 -*-
"""Async Telegram Bot API client (send, edit ACK, callback answer, setWebhook)."""

import logging
import os

import httpx

logger = logging.getLogger("csi_tg_relay.telegram")


class TelegramClient:
    def __init__(self, bot_token: str | None = None):
        self._bot_token = bot_token

    @property
    def bot_token(self) -> str:
        if self._bot_token is not None:
            return self._bot_token.strip()
        return os.getenv("TELEGRAM_BOT_TOKEN", "").strip()

    @property
    def is_configured(self) -> bool:
        return len(self.bot_token) > 10

    def _url(self, method: str) -> str:
        return f"https://api.telegram.org/bot{self.bot_token}/{method}"

    async def send_message(
        self,
        chat_id: int,
        text: str,
        reply_markup: dict | None = None,
        parse_mode: str = "HTML",
    ) -> int | None:
        if not self.is_configured:
            logger.warning("TELEGRAM_BOT_TOKEN tanimli degil; send_message atlandi.")
            return None
        payload: dict = {"chat_id": chat_id, "text": text, "parse_mode": parse_mode}
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                r = await client.post(self._url("sendMessage"), json=payload)
                data = r.json()
                if r.status_code == 200 and data.get("ok"):
                    return int(data["result"]["message_id"])
                logger.warning("Telegram sendMessage hata (%s): %s", r.status_code, data)
        except Exception as exc:
            logger.warning("Telegram sendMessage istisnasi: %s", exc)
        return None

    async def edit_message_text(
        self,
        chat_id: int,
        message_id: int,
        text: str,
        reply_markup: dict | None = None,
        parse_mode: str = "HTML",
    ) -> bool:
        if not self.is_configured or not message_id:
            return False
        payload: dict = {
            "chat_id": chat_id,
            "message_id": message_id,
            "text": text,
            "parse_mode": parse_mode,
        }
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                r = await client.post(self._url("editMessageText"), json=payload)
                if r.status_code == 200 and r.json().get("ok"):
                    return True
                logger.warning("Telegram editMessageText hata (%s): %s", r.status_code, r.text)
        except Exception as exc:
            logger.warning("Telegram editMessageText istisnasi: %s", exc)
        return False

    async def answer_callback_query(
        self,
        callback_query_id: str,
        text: str | None = None,
        show_alert: bool = False,
    ) -> bool:
        if not self.is_configured or not callback_query_id:
            return False
        payload: dict = {"callback_query_id": callback_query_id, "show_alert": show_alert}
        if text:
            payload["text"] = text
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                r = await client.post(self._url("answerCallbackQuery"), json=payload)
                return r.status_code == 200 and bool(r.json().get("ok"))
        except Exception as exc:
            logger.warning("Telegram answerCallbackQuery istisnasi: %s", exc)
            return False

    async def set_webhook(self, url: str, secret_token: str | None = None) -> tuple[bool, str]:
        if not self.is_configured:
            return False, "TELEGRAM_BOT_TOKEN eksik"
        payload: dict = {"url": url, "allowed_updates": ["message", "callback_query"]}
        if secret_token:
            payload["secret_token"] = secret_token
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                r = await client.post(self._url("setWebhook"), json=payload)
                return (r.status_code == 200 and bool(r.json().get("ok"))), r.text
        except Exception as exc:
            return False, str(exc)

    async def set_my_commands(self, commands: list[dict]) -> tuple[bool, str]:
        if not self.is_configured:
            return False, "TELEGRAM_BOT_TOKEN eksik"
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                r = await client.post(self._url("setMyCommands"), json={"commands": commands})
                return (r.status_code == 200 and bool(r.json().get("ok"))), r.text
        except Exception as exc:
            return False, str(exc)


telegram_client = TelegramClient()
