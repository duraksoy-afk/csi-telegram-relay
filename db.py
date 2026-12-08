# -*- coding: utf-8 -*-
"""Database models and schema initialization (PostgreSQL / SQLite)."""

import os
import re
from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    MetaData,
    String,
    UniqueConstraint,
    create_engine,
    inspect,
    text,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def normalize_database_url(raw_url: str | None) -> str:
    url = (raw_url or "").strip()
    if not url:
        return "sqlite:///./local_telegram_csi.db"
    if url.startswith("postgres://"):
        url = "postgresql+psycopg://" + url[len("postgres://") :]
    elif url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


DATABASE_URL = normalize_database_url(os.getenv("DATABASE_URL"))
IS_SQLITE = DATABASE_URL.startswith("sqlite:")

_raw_schema = os.getenv("DB_SCHEMA", "").strip()
if _raw_schema and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", _raw_schema):
    raise ValueError(f"Gecersiz DB_SCHEMA adi: {_raw_schema!r}")
ACTIVE_SCHEMA: str | None = _raw_schema if (_raw_schema and not IS_SQLITE) else None

Base = declarative_base(metadata=MetaData(schema=ACTIVE_SCHEMA))


def _fk(target: str) -> str:
    return f"{ACTIVE_SCHEMA}.{target}" if ACTIVE_SCHEMA else target

_engine_kwargs: dict = {"pool_pre_ping": True}
if IS_SQLITE:
    _engine_kwargs["connect_args"] = {"check_same_thread": False}

engine = create_engine(DATABASE_URL, **_engine_kwargs)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Device(Base):
    __tablename__ = "devices"

    device_id = Column(String(32), primary_key=True, index=True)
    device_secret_hash = Column(String(64), nullable=False)
    claim_token_hash = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(80), default="CSI Güvenlik", nullable=False)
    fw_version = Column(String(40), nullable=True)

    claimed = Column(Boolean, default=False, nullable=False)
    pairing_open_until = Column(DateTime, nullable=True)
    last_reset_epoch = Column(Integer, default=0, nullable=False)

    armed = Column(Boolean, default=True, nullable=False)
    snooze_until = Column(DateTime, nullable=True)
    sensitivity = Column(Integer, default=5, nullable=False)
    relay_mode = Column(String(16), default="pulse", nullable=False)  # pulse | latch
    relay_pulse_sec = Column(Integer, default=3, nullable=False)
    auto_relay_on_csi = Column(Boolean, default=False, nullable=False)

    relay_state = Column(Integer, default=0, nullable=False)  # 0=off, 1=on, 2=pulse
    slave_online = Column(Boolean, default=False, nullable=False)
    last_rssi = Column(Integer, nullable=True)
    last_seen_at = Column(DateTime, nullable=True)
    offline_alert_sent = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)

    users = relationship("DeviceUser", back_populates="device", cascade="all, delete-orphan")


class DeviceUser(Base):
    __tablename__ = "device_users"
    __table_args__ = (UniqueConstraint("device_id", "chat_id", name="uq_device_chat"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(String(32), ForeignKey(_fk("devices.device_id"), ondelete="CASCADE"), nullable=False, index=True)
    chat_id = Column(BigInteger, nullable=False, index=True)
    role = Column(String(16), default="owner", nullable=False)  # owner | member
    created_at = Column(DateTime, default=utcnow, nullable=False)

    device = relationship("Device", back_populates="users")


class InviteToken(Base):
    __tablename__ = "invite_tokens"

    token_hash = Column(String(64), primary_key=True)
    device_id = Column(String(32), ForeignKey(_fk("devices.device_id"), ondelete="CASCADE"), nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False)
    used = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)


class RelayCommand(Base):
    __tablename__ = "relay_commands"

    cmd_id = Column(BigInteger, primary_key=True)
    device_id = Column(String(32), ForeignKey(_fk("devices.device_id"), ondelete="CASCADE"), nullable=False, index=True)
    chat_id = Column(BigInteger, nullable=False)
    message_id = Column(BigInteger, nullable=True)
    action = Column(String(16), nullable=False)  # on | off | pulse
    pulse_sec = Column(Integer, default=3, nullable=False)
    status = Column(String(24), default="pending", nullable=False)  # pending | ok | timeout | expired | no_slave_paired
    created_at = Column(DateTime, default=utcnow, nullable=False)


class MotionEvent(Base):
    __tablename__ = "motion_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(String(32), ForeignKey(_fk("devices.device_id"), ondelete="CASCADE"), nullable=False, index=True)
    score = Column(Integer, default=0, nullable=False)
    manual = Column(Boolean, default=False, nullable=False)
    auto_relay = Column(Boolean, default=False, nullable=False)
    notified_count = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)


def ensure_schema_migrations():
    """Safely upgrade existing tables if columns are added in future releases."""
    insp = inspect(engine)
    if "devices" in insp.get_table_names(schema=ACTIVE_SCHEMA):
        cols = {c["name"] for c in insp.get_columns("devices", schema=ACTIVE_SCHEMA)}
        if "last_rssi" not in cols:
            tbl = f'"{ACTIVE_SCHEMA}"."devices"' if ACTIVE_SCHEMA else "devices"
            with engine.begin() as conn:
                conn.execute(text(f"ALTER TABLE {tbl} ADD COLUMN last_rssi INTEGER"))


def init_db():
    if ACTIVE_SCHEMA:
        with engine.begin() as conn:
            conn.execute(text(f'CREATE SCHEMA IF NOT EXISTS "{ACTIVE_SCHEMA}"'))
    Base.metadata.create_all(bind=engine)
    ensure_schema_migrations()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
