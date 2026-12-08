# -*- coding: utf-8 -*-
"""Render FastAPI + PostgreSQL + Telegram Webhook + Persistent WebSocket Hub."""

import asyncio
import hashlib
import hmac
import html
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import db as db_mod
import telegram_api
from db import Device, DeviceUser, InviteToken, MotionEvent, RelayCommand, get_db, init_db, utcnow

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s %(message)s")
logger = logging.getLogger("csi_tg_relay.app")

_cmd_seq_lock = asyncio.Lock()
_last_cmd_id = 0


async def next_cmd_id() -> int:
    global _last_cmd_id
    async with _cmd_seq_lock:
        cand = int(time.time() * 1000)
        if cand <= _last_cmd_id:
            cand = _last_cmd_id + 1
        _last_cmd_id = cand
        return cand


def epoch_ms() -> int:
    return int(time.time() * 1000)


def sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def get_ack_timeout_sec() -> float:
    return float(os.getenv("ACK_TIMEOUT_SEC", "5.0"))


def get_offline_watchdog_sec() -> int:
    return int(os.getenv("OFFLINE_WATCHDOG_SEC", "180"))


def get_bot_username() -> str:
    return os.getenv("TELEGRAM_BOT_USERNAME", "BiosturkCsiBot").strip().lstrip("@")


def verify_admin_key(x_admin_key: str | None = Header(default=None)):
    expected = os.getenv("ADMIN_API_KEY", "").strip()
    if not expected:
        raise HTTPException(status_code=503, detail="ADMIN_API_KEY yapilandirilmamis")
    if not x_admin_key or not hmac.compare_digest(x_admin_key.strip(), expected):
        raise HTTPException(status_code=401, detail="Gecersiz yonetici anahtari")


# =====================================================================
# WEBSOCKET BAGLANTI YONETICISI VE ACK TAKIPCISI
# =====================================================================
class ConnectionManager:
    def __init__(self):
        self.active: dict[str, WebSocket] = {}
        self.ack_tasks: dict[int, asyncio.Task] = {}

    def is_connected(self, device_id: str) -> bool:
        return device_id in self.active

    async def register(self, device_id: str, ws: WebSocket):
        old = self.active.get(device_id)
        if old and old is not ws:
            try:
                await old.close(code=1000)
            except Exception:
                pass
        self.active[device_id] = ws

    def unregister(self, device_id: str, ws: WebSocket):
        if self.active.get(device_id) is ws:
            self.active.pop(device_id, None)

    async def send_json(self, device_id: str, payload: dict) -> bool:
        ws = self.active.get(device_id)
        if not ws:
            return False
        try:
            await ws.send_json(payload)
            return True
        except Exception as exc:
            logger.warning("WS send_json hatasi (%s): %s", device_id, exc)
            self.unregister(device_id, ws)
            return False

    def cancel_ack_timer(self, cmd_id: int):
        t = self.ack_tasks.pop(cmd_id, None)
        if t and not t.done():
            t.cancel()

    def start_ack_timer(self, cmd_id: int, timeout_sec: float):
        self.cancel_ack_timer(cmd_id)

        async def _watcher():
            try:
                await asyncio.sleep(timeout_sec)
                with db_mod.SessionLocal() as s:
                    cmd = s.query(RelayCommand).filter(RelayCommand.cmd_id == cmd_id).first()
                    if not cmd or cmd.status != "pending":
                        return
                    cmd.status = "timeout"
                    s.commit()
                    chat_id, msg_id = cmd.chat_id, cmd.message_id
                if msg_id:
                    await telegram_api.telegram_client.edit_message_text(
                        chat_id,
                        msg_id,
                        "⚠️ <b>Cihaz yanıt vermedi</b> (zaman aşımı — elektrik veya Wi-Fi kesik olabilir).",
                    )
            except asyncio.CancelledError:
                return
            except Exception as exc:
                logger.warning("ACK timeout watcher hatasi: %s", exc)
            finally:
                self.ack_tasks.pop(cmd_id, None)

        self.ack_tasks[cmd_id] = asyncio.create_task(_watcher())


ws_manager = ConnectionManager()


# =====================================================================
# TELEGRAM MESAJ & INLINE KLAVYE OLUSTURUCULAR
# =====================================================================
def sensitivity_label(val: int) -> str:
    if val <= 2:
        return "Çok Düşük"
    if val <= 4:
        return "Düşük"
    if val <= 6:
        return "Orta"
    if val <= 8:
        return "Yüksek"
    return "Çok Yüksek"


def device_config_payload(dev: Device) -> dict:
    snooze_sec = int(dev.snooze_until.replace(tzinfo=None).timestamp()) if dev.snooze_until else 0
    # Python timestamp() naive datetime'i yerel saat yorumlar; UTC'den cevir:
    if dev.snooze_until:
        snooze_sec = int((dev.snooze_until - datetime(1970, 1, 1)).total_seconds())
    return {
        "type": "config",
        "server_epoch_ms": epoch_ms(),
        "armed": bool(dev.armed),
        "sensitivity": int(dev.sensitivity),
        "relay_mode": dev.relay_mode,
        "pulse_sec": int(dev.relay_pulse_sec),
        "auto_relay": bool(dev.auto_relay_on_csi),
        "snooze_until": snooze_sec,
    }


BOT_COMMANDS = [
    {"command": "durum", "description": "Cihaz ve röle durumunu göster"},
    {"command": "hassasiyet", "description": "Hareket hassasiyetini ayarla (1-10)"},
    {"command": "ayarlar", "description": "Hassasiyet ve röle ayarları"},
    {"command": "davet", "description": "Aile üyesi davet linki oluştur"},
]


def build_motion_keyboard(dev: Device) -> dict:
    on_action = "latch" if dev.relay_mode == "latch" else "pulse"
    on_label = "🚨 Röleyi Aç" if dev.relay_mode == "latch" else f"🚨 Röle ({dev.relay_pulse_sec}sn)"
    arm_label = "🏠 Sistemi Kapat" if dev.armed else "🛡️ Sistemi Kur"
    arm_val = "0" if dev.armed else "1"
    return {
        "inline_keyboard": [
            [
                {"text": on_label, "callback_data": f"rel:{dev.device_id}:{on_action}"},
                {"text": "🔕 Röleyi Kapat", "callback_data": f"rel:{dev.device_id}:off"},
            ],
            [
                {"text": "⏸️ 30 dk Sustur", "callback_data": f"snz:{dev.device_id}:30"},
                {"text": arm_label, "callback_data": f"arm:{dev.device_id}:{arm_val}"},
            ],
            [
                {"text": f"🎚️ Hassasiyet ({dev.sensitivity}/10)", "callback_data": f"cfg:{dev.device_id}:sens"},
            ],
        ]
    }


def build_status_text_and_kb(dev: Device) -> tuple[str, dict]:
    safe_name = html.escape(dev.name)
    online = ws_manager.is_connected(dev.device_id)
    net_txt = "🟢 Çevrimiçi" if online else "🔴 Çevrimdışı"
    slave_txt = "🟢 Bağlı (ESP-NOW)" if dev.slave_online else "⚠️ Yanıt Yok / Eşleşmedi"
    relay_txt = "🚨 AKTİF" if dev.relay_state else "⚪ Kapalı"
    arm_txt = "🛡️ Kurulu" if dev.armed else "🏠 Devre Dışı (Ev Modu)"
    mode_txt = "Kalıcı" if dev.relay_mode == "latch" else f"Darbe ({dev.relay_pulse_sec} sn)"
    snooze_txt = ""
    if dev.snooze_until and dev.snooze_until > utcnow():
        mins = max(1, int((dev.snooze_until - utcnow()).total_seconds() // 60))
        snooze_txt = f"\n⏸️ <b>Susturma:</b> {mins} dk kaldı"

    txt = (
        f"📡 <b>{safe_name}</b> (<code>{dev.device_id}</code>)\n"
        f"• <b>Ana Cihaz:</b> {net_txt}\n"
        f"• <b>PSF-B01 Röle:</b> {slave_txt}\n"
        f"• <b>Röle Durumu:</b> {relay_txt} ({mode_txt})\n"
        f"• <b>Alarm:</b> {arm_txt}\n"
        f"• <b>Hassasiyet:</b> {dev.sensitivity}/10 ({sensitivity_label(dev.sensitivity)})"
        f"{snooze_txt}"
    )
    kb = {
        "inline_keyboard": [
            [
                {"text": "🚨 Röle Aç" if dev.relay_mode == "latch" else f"🚨 Darbe ({dev.relay_pulse_sec}sn)",
                 "callback_data": f"rel:{dev.device_id}:{'latch' if dev.relay_mode == 'latch' else 'pulse'}"},
                {"text": "🔕 Röle Kapat", "callback_data": f"rel:{dev.device_id}:off"},
            ],
            [
                {"text": "🏠 Sistemi Kapat" if dev.armed else "🛡️ Sistemi Kur",
                 "callback_data": f"arm:{dev.device_id}:{'0' if dev.armed else '1'}"},
                {"text": "🎚️ Hassasiyet", "callback_data": f"cfg:{dev.device_id}:sens"},
                {"text": "⚙️ Ayarlar", "callback_data": f"cfg:{dev.device_id}:open"},
            ],
        ]
    }
    return txt, kb


def build_sensitivity_text_and_kb(dev: Device, synced_live: bool | None = None) -> tuple[str, dict]:
    safe_name = html.escape(dev.name)
    sync_line = ""
    if synced_live is True:
        sync_line = "\n⚡ <i>Yeni hassasiyet ESP32 cihazına anında iletildi.</i>"
    elif synced_live is False:
        sync_line = "\n⏳ <i>Kaydedildi — cihaz çevrimiçi olduğunda uygulanacak.</i>"

    txt = (
        f"🎚️ <b>Hareket Hassasiyeti — {safe_name}</b>\n"
        f"• <b>Seviye:</b> <b>{dev.sensitivity}/10 ({sensitivity_label(dev.sensitivity)})</b>\n"
        f"<i>1: En az hassas (sadece büyük hareketler) • 10: En hassas</i>"
        f"{sync_line}"
    )

    def btn(n: int) -> dict:
        lbl = f"✅ {n}" if dev.sensitivity == n else str(n)
        return {"text": lbl, "callback_data": f"sens:{dev.device_id}:{n}"}

    kb = {
        "inline_keyboard": [
            [
                {"text": "Düşük (3)", "callback_data": f"sens:{dev.device_id}:3"},
                {"text": "Orta (5)", "callback_data": f"sens:{dev.device_id}:5"},
                {"text": "Yüksek (8)", "callback_data": f"sens:{dev.device_id}:8"},
            ],
            [btn(1), btn(2), btn(3), btn(4), btn(5)],
            [btn(6), btn(7), btn(8), btn(9), btn(10)],
            [
                {"text": "⚙️ Tüm Ayarlar", "callback_data": f"cfg:{dev.device_id}:open"},
                {"text": "◀️ Durum", "callback_data": f"cfg:{dev.device_id}:status"},
            ],
        ]
    }
    return txt, kb


def build_settings_text_and_kb(dev: Device) -> tuple[str, dict]:
    safe_name = html.escape(dev.name)
    mode_lbl = "Kalıcı (Max 15 dk)" if dev.relay_mode == "latch" else f"Darbe ({dev.relay_pulse_sec} sn)"
    auto_lbl = "Açık ⚡" if dev.auto_relay_on_csi else "Kapalı"
    txt = (
        f"⚙️ <b>Ayarlar — {safe_name}</b>\n"
        f"• <b>Hassasiyet:</b> {dev.sensitivity}/10 ({sensitivity_label(dev.sensitivity)})\n"
        f"• <b>Röle Modu:</b> {mode_lbl}\n"
        f"• <b>Harekette Otomatik Röle:</b> {auto_lbl}"
    )
    kb = {
        "inline_keyboard": [
            [
                {"text": "Düşük (3)", "callback_data": f"sens:{dev.device_id}:3"},
                {"text": "Orta (5)", "callback_data": f"sens:{dev.device_id}:5"},
                {"text": "Yüksek (8)", "callback_data": f"sens:{dev.device_id}:8"},
            ],
            [
                {"text": "➖ Hassasiyet", "callback_data": f"sens:{dev.device_id}:{max(1, dev.sensitivity - 1)}"},
                {"text": "➕ Hassasiyet", "callback_data": f"sens:{dev.device_id}:{min(10, dev.sensitivity + 1)}"},
            ],
            [
                {"text": "⚡ Darbe Modu (3 sn)", "callback_data": f"rmode:{dev.device_id}:pulse"},
                {"text": "🔒 Kalıcı Mod", "callback_data": f"rmode:{dev.device_id}:latch"},
            ],
            [
                {"text": f"Oto-Röle: {'Kapat' if dev.auto_relay_on_csi else 'Aç'}",
                 "callback_data": f"auto:{dev.device_id}:{'0' if dev.auto_relay_on_csi else '1'}"},
                {"text": "◀️ Durum", "callback_data": f"cfg:{dev.device_id}:status"},
            ],
        ]
    }
    return txt, kb


async def notify_device_users(db: Session, device_id: str, text: str, reply_markup: dict | None = None) -> int:
    users = db.query(DeviceUser).filter(DeviceUser.device_id == device_id).all()
    sent = 0
    for u in users:
        mid = await telegram_api.telegram_client.send_message(u.chat_id, text, reply_markup=reply_markup)
        if mid is not None:
            sent += 1
    return sent


# =====================================================================
# 3 DAKIKA CEVRIMDISI WATCHDOG
# =====================================================================
async def run_offline_watchdog_once():
    cutoff = utcnow() - timedelta(seconds=get_offline_watchdog_sec())
    alerts: list[tuple[int, str]] = []

    with db_mod.SessionLocal() as s:
        stale = (
            s.query(Device)
            .filter(
                Device.claimed.is_(True),
                Device.offline_alert_sent.is_(False),
                Device.last_seen_at.isnot(None),
                Device.last_seen_at < cutoff,
            )
            .all()
        )
        for dev in stale:
            if ws_manager.is_connected(dev.device_id):
                continue
            dev.offline_alert_sent = True
            safe_name = html.escape(dev.name)
            msg = (
                f"⚠️ <b>{safe_name} çevrimdışı!</b>\n"
                f"Son 3 dakikadır cihazdan sinyal alınamıyor (elektrik veya Wi-Fi kesilmiş olabilir)."
            )
            for u in s.query(DeviceUser).filter(DeviceUser.device_id == dev.device_id).all():
                alerts.append((u.chat_id, msg))
        s.commit()

    for chat_id, msg in alerts:
        await telegram_api.telegram_client.send_message(chat_id, msg)


async def watchdog_loop():
    while True:
        try:
            await asyncio.sleep(30)
            await run_offline_watchdog_once()
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.warning("Watchdog hatasi: %s", exc)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    logger.info("DB hazir (sqlite=%s), Telegram=%s", db_mod.IS_SQLITE, telegram_api.telegram_client.is_configured)
    if telegram_api.telegram_client.is_configured:
        try:
            await telegram_api.telegram_client.set_my_commands(BOT_COMMANDS)
        except Exception as exc:
            logger.warning("set_my_commands hatasi: %s", exc)
    task = asyncio.create_task(watchdog_loop())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(title="BIOSTURK CSI Telegram Relay Hub", version="1.0.0", lifespan=lifespan)


# =====================================================================
# PYDANTIC MODELLERI
# =====================================================================
class ProvisionRequest(BaseModel):
    device_id: str = Field(..., min_length=4, max_length=32)
    device_secret: str = Field(..., min_length=16, max_length=128)
    claim_token: str = Field(..., min_length=16, max_length=128)
    name: str = Field(default="CSI Güvenlik", min_length=1, max_length=80)
    sensitivity: int = Field(default=5, ge=1, le=10)
    relay_mode: str = Field(default="pulse", pattern="^(pulse|latch)$")
    relay_pulse_sec: int = Field(default=3, ge=1, le=900)


# =====================================================================
# SAGLIK & FABRIKA PROVISIONING UCLARI
# =====================================================================
@app.get("/health")
async def health():
    return {
        "status": "ok",
        "db": "sqlite" if db_mod.IS_SQLITE else "postgres",
        "telegram_configured": telegram_api.telegram_client.is_configured,
        "online_devices": len(ws_manager.active),
    }


@app.post("/api/admin/provision", dependencies=[Depends(verify_admin_key)])
async def admin_provision(body: ProvisionRequest, db: Session = Depends(get_db)):
    dev = db.query(Device).filter(Device.device_id == body.device_id.strip()).first()
    if dev:
        dev.device_secret_hash = sha256_hex(body.device_secret.strip())
        dev.claim_token_hash = sha256_hex(body.claim_token.strip())
        dev.name = body.name.strip()
        dev.sensitivity = body.sensitivity
        dev.relay_mode = body.relay_mode
        dev.relay_pulse_sec = body.relay_pulse_sec
    else:
        dev = Device(
            device_id=body.device_id.strip(),
            device_secret_hash=sha256_hex(body.device_secret.strip()),
            claim_token_hash=sha256_hex(body.claim_token.strip()),
            name=body.name.strip(),
            sensitivity=body.sensitivity,
            relay_mode=body.relay_mode,
            relay_pulse_sec=body.relay_pulse_sec,
        )
        db.add(dev)
    db.commit()
    bot_user = get_bot_username()
    return {
        "status": "provisioned",
        "device_id": dev.device_id,
        "telegram_qr_url": f"https://t.me/{bot_user}?start=c_{body.claim_token.strip()}",
    }


@app.post("/api/admin/setup-webhook", dependencies=[Depends(verify_admin_key)])
async def admin_setup_webhook():
    base_url = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if not base_url:
        raise HTTPException(status_code=400, detail="PUBLIC_BASE_URL tanimli degil")
    secret = os.getenv("TELEGRAM_WEBHOOK_SECRET", "").strip() or None
    ok, detail = await telegram_api.telegram_client.set_webhook(f"{base_url}/api/telegram/webhook", secret)
    if not ok:
        raise HTTPException(status_code=502, detail=detail)
    cmd_ok, cmd_detail = await telegram_api.telegram_client.set_my_commands(BOT_COMMANDS)
    return {"status": "ok", "webhook_url": f"{base_url}/api/telegram/webhook", "commands_updated": cmd_ok, "commands_detail": cmd_detail}


# =====================================================================
# KALICI WEBSOCKET TUNELI (ESP32-S3 <-> RENDER)
# =====================================================================
@app.websocket("/ws/device/{device_id}")
async def device_ws_endpoint(websocket: WebSocket, device_id: str):
    sec_hdr = websocket.headers.get("x-device-secret") or websocket.query_params.get("secret") or ""
    did = device_id.strip()

    with db_mod.SessionLocal() as s:
        dev = s.query(Device).filter(Device.device_id == did).first()
        if not dev or not sec_hdr or not hmac.compare_digest(dev.device_secret_hash, sha256_hex(sec_hdr.strip())):
            await websocket.close(code=1008)
            return

    await websocket.accept()
    await ws_manager.register(did, websocket)
    logger.info("WS baglandi: %s", did)

    try:
        while True:
            data = await websocket.receive_json()
            msg_type = str(data.get("type") or "")
            now = utcnow()

            if msg_type == "hello":
                recovery_chats: list[tuple[int, str]] = []
                with db_mod.SessionLocal() as s:
                    dev = s.query(Device).filter(Device.device_id == did).first()
                    if not dev:
                        break
                    was_offline_alerted = bool(dev.offline_alert_sent)
                    dev.offline_alert_sent = False
                    dev.last_seen_at = now
                    if data.get("fw"):
                        dev.fw_version = str(data["fw"])[:40]
                    if "slave_online" in data:
                        dev.slave_online = bool(data["slave_online"])
                    if "relay_state" in data:
                        dev.relay_state = int(data["relay_state"])
                    if isinstance(data.get("rssi"), int):
                        dev.last_rssi = int(data["rssi"])
                    if was_offline_alerted and dev.claimed:
                        safe_name = html.escape(dev.name)
                        for u in s.query(DeviceUser).filter(DeviceUser.device_id == did).all():
                            recovery_chats.append((u.chat_id, f"🟢 <b>{safe_name} tekrar çevrimiçi.</b>"))
                    cfg_payload = device_config_payload(dev)
                    s.commit()

                await ws_manager.send_json(did, cfg_payload)
                for cid, txt in recovery_chats:
                    await telegram_api.telegram_client.send_message(cid, txt)

            elif msg_type == "ping":
                with db_mod.SessionLocal() as s:
                    dev = s.query(Device).filter(Device.device_id == did).first()
                    if dev:
                        dev.last_seen_at = now
                        dev.offline_alert_sent = False
                        if "slave_online" in data:
                            dev.slave_online = bool(data["slave_online"])
                        if "relay_state" in data:
                            dev.relay_state = int(data["relay_state"])
                        if isinstance(data.get("rssi"), int):
                            dev.last_rssi = int(data["rssi"])
                        s.commit()
                await ws_manager.send_json(did, {"type": "pong", "server_epoch_ms": epoch_ms()})

            elif msg_type == "unclaim":
                reset_epoch = int(data.get("reset_epoch") or 0)
                notify_old: list[tuple[int, str]] = []
                accepted = False
                with db_mod.SessionLocal() as s:
                    dev = s.query(Device).filter(Device.device_id == did).first()
                    if dev and reset_epoch > dev.last_reset_epoch:
                        accepted = True
                        safe_name = html.escape(dev.name)
                        old_users = s.query(DeviceUser).filter(DeviceUser.device_id == did).all()
                        for u in old_users:
                            notify_old.append(
                                (u.chat_id, f"🔓 <b>{safe_name}</b> üzerindeki 5 sn fiziksel butonla sıfırlandı ve hesabınızdan ayrıldı.")
                            )
                        s.query(DeviceUser).filter(DeviceUser.device_id == did).delete()
                        s.query(InviteToken).filter(InviteToken.device_id == did).delete()
                        dev.claimed = False
                        dev.last_reset_epoch = reset_epoch
                        dev.pairing_open_until = now + timedelta(minutes=15)
                        s.commit()
                if accepted:
                    await ws_manager.send_json(did, {"type": "unclaim_ack", "reset_epoch": reset_epoch})
                    for cid, txt in notify_old:
                        await telegram_api.telegram_client.send_message(cid, txt)

            elif msg_type == "motion_event":
                score = max(0, min(100, int(data.get("score") or 0)))
                manual = bool(data.get("manual"))
                auto_relay = bool(data.get("auto_relay"))
                alert_targets: list[tuple[int, str, dict]] = []

                with db_mod.SessionLocal() as s:
                    dev = s.query(Device).filter(Device.device_id == did).first()
                    if dev:
                        dev.last_seen_at = now
                        if "slave_online" in data:
                            dev.slave_online = bool(data["slave_online"])
                        if "relay_state" in data:
                            dev.relay_state = int(data["relay_state"])

                        snoozed = bool(dev.snooze_until and dev.snooze_until > now)
                        if dev.claimed and (manual or (dev.armed and not snoozed)):
                            safe_name = html.escape(dev.name)
                            hdr = "🧪 <b>Test Hareket Bildirimi</b>" if manual else "🚨 <b>Hareket Algılandı!</b>"
                            extra = "\n⚡ Otomatik röle tetiklendi." if auto_relay else ""
                            msg_txt = (
                                f"{hdr} — <b>{safe_name}</b>\n"
                                f"• Şiddet Skoru: <b>{score}/100</b>{extra}"
                            )
                            kb = build_motion_keyboard(dev)
                            for u in s.query(DeviceUser).filter(DeviceUser.device_id == did).all():
                                alert_targets.append((u.chat_id, msg_txt, kb))

                        ev = MotionEvent(
                            device_id=did,
                            score=score,
                            manual=manual,
                            auto_relay=auto_relay,
                            notified_count=len(alert_targets),
                            created_at=now,
                        )
                        s.add(ev)
                        s.commit()

                for cid, txt, kb in alert_targets:
                    await telegram_api.telegram_client.send_message(cid, txt, reply_markup=kb)

            elif msg_type == "relay_ack":
                cmd_id = int(data.get("cmd_id") or 0)
                ack_status = str(data.get("status") or "ok")
                r_state = int(data.get("relay_state") or 0)
                s_online = bool(data.get("slave_online", True))
                if cmd_id > 0:
                    ws_manager.cancel_ack_timer(cmd_id)

                edit_info: tuple[int, int, str] | None = None
                with db_mod.SessionLocal() as s:
                    dev = s.query(Device).filter(Device.device_id == did).first()
                    if dev:
                        dev.last_seen_at = now
                        dev.relay_state = r_state
                        dev.slave_online = s_online
                    cmd = s.query(RelayCommand).filter(RelayCommand.cmd_id == cmd_id).first() if cmd_id else None
                    if cmd:
                        cmd.status = ack_status
                        if cmd.message_id:
                            if ack_status == "ok":
                                lbl = "✅ <b>Röle Aktif Edildi</b>" if r_state else "✅ <b>Röle Kapatıldı</b>"
                                text = f"{lbl} ({dev.name if dev else did})"
                            elif ack_status == "expired":
                                text = "⏱️ <b>Bayat komut reddedildi</b> (20 sn TTL aşıldı — lütfen tekrar deneyin)."
                            elif ack_status == "no_slave_paired":
                                text = "⚠️ <b>Kayıtlı PSF-B01 röle modülü bulunamadı.</b>"
                            else:
                                text = "⚠️ <b>PSF-B01 röle modülünden yanıt alınamadı</b> (zaman aşımı)."
                            edit_info = (cmd.chat_id, cmd.message_id, text)
                    s.commit()

                if edit_info:
                    await telegram_api.telegram_client.edit_message_text(edit_info[0], edit_info[1], edit_info[2])

    except WebSocketDisconnect:
        logger.info("WS kapandi: %s", did)
    except Exception as exc:
        logger.warning("WS hata (%s): %s", did, exc)
    finally:
        ws_manager.unregister(did, websocket)


# =====================================================================
# TELEGRAM WEBHOOK HANDLERS (/start, /durum, /ayarlar, /davet, CALLBACK)
# =====================================================================
async def handle_start_command(chat_id: int, arg: str, db: Session):
    if arg.startswith("c_"):
        token = arg[2:].strip()
        dev = db.query(Device).filter(Device.claim_token_hash == sha256_hex(token)).first()
        if not dev:
            await telegram_api.telegram_client.send_message(chat_id, "❌ Geçersiz veya tanınmayan cihaz QR kodu.")
            return

        now = utcnow()
        # First-Claim Lock + 15 dk fiziksel reset penceresi kontrolu
        if dev.claimed:
            already = db.query(DeviceUser).filter(
                DeviceUser.device_id == dev.device_id, DeviceUser.chat_id == chat_id
            ).first()
            if already:
                txt, kb = build_status_text_and_kb(dev)
                await telegram_api.telegram_client.send_message(
                    chat_id, f"ℹ️ Bu cihaz zaten hesabınıza bağlı:\n\n{txt}", reply_markup=kb
                )
            else:
                await telegram_api.telegram_client.send_message(
                    chat_id,
                    "🔒 <b>Bu cihaz başka bir Telegram hesabına kilitli.</b>\n"
                    "Sahibi değiştirmek için cihaz üzerindeki butona 5 sn basılı tutup yeniden eşleştirin veya sahibinden /davet isteyin.",
                )
            return

        if dev.last_reset_epoch > 0 and (not dev.pairing_open_until or now > dev.pairing_open_until):
            await telegram_api.telegram_client.send_message(
                chat_id,
                "⏳ <b>Eşleştirme penceresi kapalı.</b> Lütfen cihaz üzerindeki butona 5 sn basılı tutup yeni ağa bağlandıktan sonraki 15 dakika içinde QR'ı tekrar okutun.",
            )
            return

        dev.claimed = True
        dev.pairing_open_until = None
        db.add(DeviceUser(device_id=dev.device_id, chat_id=chat_id, role="owner"))
        db.commit()
        txt, kb = build_status_text_and_kb(dev)
        await telegram_api.telegram_client.send_message(
            chat_id,
            f"✅ <b>Cihaz hesabınıza başarıyla bağlandı!</b>\n\n{txt}\n\n"
            f"Komutlar: /durum • /ayarlar • /davet",
            reply_markup=kb,
        )
        return

    if arg.startswith("inv_"):
        inv_tok = arg[4:].strip()
        inv = db.query(InviteToken).filter(InviteToken.token_hash == sha256_hex(inv_tok)).first()
        if not inv or inv.used or inv.expires_at < utcnow():
            await telegram_api.telegram_client.send_message(chat_id, "❌ Davet bağlantısı geçersiz veya süresi dolmuş.")
            return
        dev = db.query(Device).filter(Device.device_id == inv.device_id).first()
        if not dev or not dev.claimed:
            await telegram_api.telegram_client.send_message(chat_id, "❌ Davet edilen cihaz aktif değil.")
            return
        exists = db.query(DeviceUser).filter(
            DeviceUser.device_id == dev.device_id, DeviceUser.chat_id == chat_id
        ).first()
        if not exists:
            db.add(DeviceUser(device_id=dev.device_id, chat_id=chat_id, role="member"))
        inv.used = True
        db.commit()
        txt, kb = build_status_text_and_kb(dev)
        await telegram_api.telegram_client.send_message(
            chat_id, f"✅ <b>Aile üyesi olarak eklendiniz!</b>\n\n{txt}", reply_markup=kb
        )
        return

    await telegram_api.telegram_client.send_message(
        chat_id,
        "👋 <b>BIOSTURK CSI Güvenlik Botu</b>\n"
        "Cihazınızı bağlamak için kutu üzerindeki QR kodu okutun.\n"
        "Bağlı cihazlarınız için: /durum • /ayarlar • /davet",
    )


async def handle_callback_query(cq: dict, db: Session):
    cq_id = str(cq.get("id") or "")
    msg = cq.get("message") or {}
    chat_id = int((cq.get("from") or {}).get("id") or (msg.get("chat") or {}).get("id") or 0)
    message_id = int(msg.get("message_id") or 0)
    data = str(cq.get("data") or "")

    parts = data.split(":", 2)
    if len(parts) != 3:
        await telegram_api.telegram_client.answer_callback_query(cq_id, "Geçersiz komut")
        return

    kind, did, val = parts
    du = db.query(DeviceUser).filter(DeviceUser.device_id == did, DeviceUser.chat_id == chat_id).first()
    dev = db.query(Device).filter(Device.device_id == did).first()
    if not du or not dev:
        await telegram_api.telegram_client.answer_callback_query(cq_id, "Yetkisiz işlem", show_alert=True)
        return

    if kind == "rel":
        if val not in ("pulse", "latch", "off"):
            await telegram_api.telegram_client.answer_callback_query(cq_id, "Bilinmeyen röle komutu")
            return
        if not ws_manager.is_connected(did):
            await telegram_api.telegram_client.answer_callback_query(
                cq_id, "Cihaz şu an çevrimdışı", show_alert=True
            )
            return

        await telegram_api.telegram_client.answer_callback_query(cq_id, "Komut gönderiliyor...")
        cmd_id = await next_cmd_id()
        now_ms = epoch_ms()
        wait_msg_id = await telegram_api.telegram_client.send_message(
            chat_id, "⏳ <b>Komut PSF-B01 röle modülüne iletiliyor...</b>"
        )
        cmd_row = RelayCommand(
            cmd_id=cmd_id,
            device_id=did,
            chat_id=chat_id,
            message_id=wait_msg_id,
            action=val,
            pulse_sec=dev.relay_pulse_sec,
            status="pending",
        )
        db.add(cmd_row)
        db.commit()

        sent = await ws_manager.send_json(
            did,
            {
                "type": "relay_cmd",
                "cmd_id": cmd_id,
                "action": val,
                "pulse_sec": int(dev.relay_pulse_sec),
                "ts_ms": now_ms,
                "server_epoch_ms": now_ms,
            },
        )
        if not sent:
            cmd_row.status = "timeout"
            db.commit()
            if wait_msg_id:
                await telegram_api.telegram_client.edit_message_text(
                    chat_id, wait_msg_id, "⚠️ <b>Cihaza ulaşılamadı</b> (bağlantı koptu)."
                )
            return

        ws_manager.start_ack_timer(cmd_id, get_ack_timeout_sec())
        return

    if kind == "arm":
        dev.armed = (val == "1")
        if dev.armed:
            dev.snooze_until = None
        db.commit()
        await ws_manager.send_json(did, device_config_payload(dev))
        await telegram_api.telegram_client.answer_callback_query(
            cq_id, "Alarm Kuruldu 🛡️" if dev.armed else "Ev Modu (Devre Dışı) 🏠"
        )
        if message_id:
            txt, kb = build_status_text_and_kb(dev)
            await telegram_api.telegram_client.edit_message_text(chat_id, message_id, txt, reply_markup=kb)
        return

    if kind == "snz":
        mins = max(1, min(240, int(val)))
        dev.snooze_until = utcnow() + timedelta(minutes=mins)
        db.commit()
        await ws_manager.send_json(did, device_config_payload(dev))
        await telegram_api.telegram_client.answer_callback_query(cq_id, f"Bildirimler {mins} dk susturuldu ⏸️")
        return

    if kind == "sens":
        dev.sensitivity = max(1, min(10, int(val)))
        db.commit()
        pushed = await ws_manager.send_json(did, device_config_payload(dev))
        await telegram_api.telegram_client.answer_callback_query(cq_id, f"Hassasiyet: {dev.sensitivity}/10")
        if message_id:
            txt, kb = build_sensitivity_text_and_kb(dev, synced_live=pushed)
            await telegram_api.telegram_client.edit_message_text(chat_id, message_id, txt, reply_markup=kb)
        return

    if kind == "rmode":
        dev.relay_mode = "latch" if val == "latch" else "pulse"
        db.commit()
        await ws_manager.send_json(did, device_config_payload(dev))
        await telegram_api.telegram_client.answer_callback_query(
            cq_id, "Röle modu: Kalıcı" if dev.relay_mode == "latch" else f"Röle modu: Darbe ({dev.relay_pulse_sec}sn)"
        )
        if message_id:
            txt, kb = build_settings_text_and_kb(dev)
            await telegram_api.telegram_client.edit_message_text(chat_id, message_id, txt, reply_markup=kb)
        return

    if kind == "auto":
        dev.auto_relay_on_csi = (val == "1")
        db.commit()
        await ws_manager.send_json(did, device_config_payload(dev))
        await telegram_api.telegram_client.answer_callback_query(
            cq_id, "Harekette Otomatik Röle: Açık" if dev.auto_relay_on_csi else "Otomatik Röle: Kapalı"
        )
        if message_id:
            txt, kb = build_settings_text_and_kb(dev)
            await telegram_api.telegram_client.edit_message_text(chat_id, message_id, txt, reply_markup=kb)
        return

    if kind == "cfg":
        await telegram_api.telegram_client.answer_callback_query(cq_id)
        if message_id:
            if val == "open":
                txt, kb = build_settings_text_and_kb(dev)
            elif val == "sens":
                txt, kb = build_sensitivity_text_and_kb(dev)
            else:
                txt, kb = build_status_text_and_kb(dev)
            await telegram_api.telegram_client.edit_message_text(chat_id, message_id, txt, reply_markup=kb)


@app.post("/api/telegram/webhook")
async def telegram_webhook(
    request: Request,
    x_telegram_bot_api_secret_token: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    expected_secret = os.getenv("TELEGRAM_WEBHOOK_SECRET", "").strip()
    if expected_secret:
        if not x_telegram_bot_api_secret_token or not hmac.compare_digest(
            x_telegram_bot_api_secret_token.strip(), expected_secret
        ):
            raise HTTPException(status_code=401, detail="Gecersiz Telegram webhook imzasi")

    update = await request.json()

    if "callback_query" in update:
        await handle_callback_query(update["callback_query"], db)
        return {"ok": True}

    msg = update.get("message")
    if not msg or "text" not in msg:
        return {"ok": True}

    chat_id = int((msg.get("chat") or {}).get("id") or 0)
    text = str(msg.get("text") or "").strip()
    if not chat_id:
        return {"ok": True}

    if text.startswith("/start"):
        parts = text.split(maxsplit=1)
        arg = parts[1].strip() if len(parts) > 1 else ""
        await handle_start_command(chat_id, arg, db)
    elif text.startswith("/durum"):
        links = db.query(DeviceUser).filter(DeviceUser.chat_id == chat_id).all()
        if not links:
            await telegram_api.telegram_client.send_message(chat_id, "Henüz hesabınıza bağlı bir cihaz yok.")
        for l in links:
            dev = db.query(Device).filter(Device.device_id == l.device_id).first()
            if dev:
                st_txt, st_kb = build_status_text_and_kb(dev)
                await telegram_api.telegram_client.send_message(chat_id, st_txt, reply_markup=st_kb)
    elif text.startswith("/hassasiyet"):
        links = db.query(DeviceUser).filter(DeviceUser.chat_id == chat_id).all()
        if not links:
            await telegram_api.telegram_client.send_message(chat_id, "Henüz hesabınıza bağlı bir cihaz yok.")
        else:
            parts = text.split(maxsplit=1)
            direct_val: int | None = None
            if len(parts) > 1:
                try:
                    cand = int(parts[1].strip())
                    if 1 <= cand <= 10:
                        direct_val = cand
                    else:
                        await telegram_api.telegram_client.send_message(
                            chat_id, "⚠️ Hassasiyet 1 ile 10 arasında olmalıdır (örn: <code>/hassasiyet 7</code>)."
                        )
                        return {"ok": True}
                except ValueError:
                    await telegram_api.telegram_client.send_message(
                        chat_id, "⚠️ Geçerli bir sayı girin: <code>/hassasiyet 1..10</code>"
                    )
                    return {"ok": True}

            for l in links:
                dev = db.query(Device).filter(Device.device_id == l.device_id).first()
                if dev:
                    synced_live: bool | None = None
                    if direct_val is not None:
                        dev.sensitivity = direct_val
                        db.commit()
                        synced_live = await ws_manager.send_json(dev.device_id, device_config_payload(dev))
                    s_txt, s_kb = build_sensitivity_text_and_kb(dev, synced_live=synced_live)
                    await telegram_api.telegram_client.send_message(chat_id, s_txt, reply_markup=s_kb)
    elif text.startswith("/ayarlar"):
        links = db.query(DeviceUser).filter(DeviceUser.chat_id == chat_id).all()
        if not links:
            await telegram_api.telegram_client.send_message(chat_id, "Henüz hesabınıza bağlı bir cihaz yok.")
        for l in links:
            dev = db.query(Device).filter(Device.device_id == l.device_id).first()
            if dev:
                cfg_txt, cfg_kb = build_settings_text_and_kb(dev)
                await telegram_api.telegram_client.send_message(chat_id, cfg_txt, reply_markup=cfg_kb)
    elif text.startswith("/davet"):
        owners = db.query(DeviceUser).filter(DeviceUser.chat_id == chat_id, DeviceUser.role == "owner").all()
        if not owners:
            await telegram_api.telegram_client.send_message(
                chat_id, "⚠️ Yalnızca birincil cihaz sahibi (/owner) aile daveti oluşturabilir."
            )
        else:
            bot_user = get_bot_username()
            for own in owners:
                dev = db.query(Device).filter(Device.device_id == own.device_id).first()
                raw_inv = secrets.token_urlsafe(16)
                db.add(
                    InviteToken(
                        token_hash=sha256_hex(raw_inv),
                        device_id=own.device_id,
                        expires_at=utcnow() + timedelta(minutes=10),
                        used=False,
                    )
                )
                db.commit()
                link = f"https://t.me/{bot_user}?start=inv_{raw_inv}"
                safe_name = html.escape(dev.name if dev else own.device_id)
                await telegram_api.telegram_client.send_message(
                    chat_id,
                    f"👨‍👩‍👧 <b>{safe_name} — Aile Paylaşım Daveti</b>\n"
                    f"10 dakika geçerli tek kullanımlık bağlantı:\n<code>{link}</code>",
                )
    else:
        await telegram_api.telegram_client.send_message(
            chat_id, "Komutlar: /durum • /hassasiyet • /ayarlar • /davet"
        )

    return {"ok": True}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "10000")))
