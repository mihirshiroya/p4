"""Local role principals, administration and shared request quotas."""
import hashlib
import os
import secrets
import time
from functools import lru_cache
from threading import Lock
from typing import Literal

import redis
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, Field, SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Mapped, Session, mapped_column

from .store import Base, database, now

security = HTTPBasic()
BUILTIN = {"admin", "analyst", "lead", "ml", "metrics"}
_lock = Lock()
_windows = {}


class User(Base):
    __tablename__ = "users"
    name: Mapped[str] = mapped_column(primary_key=True)
    role: Mapped[str]
    digest: Mapped[str]
    enabled: Mapped[bool]


class SystemLog(Base):
    __tablename__ = "system_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    created: Mapped[str] = mapped_column(default=now)
    actor: Mapped[str]
    action: Mapped[str]


@lru_cache(maxsize=1)
def cache(url):
    return redis.Redis.from_url(url, socket_connect_timeout=1, socket_timeout=1)


def quota(key, maximum):
    window = int(time.time() // 60)
    url = os.getenv("REDIS_URL")
    if url:
        try:
            bucket = f"guard:{window}:{key}"
            count, _ = cache(url).pipeline().incr(bucket).expire(bucket, 120).execute()
        except redis.RedisError:
            raise HTTPException(503, "Quota store unavailable") from None
    else:
        with _lock:
            if window not in _windows:
                _windows.clear()
                _windows[window] = {}
            counters = _windows[window]
            count = counters[key] = counters.get(key, 0) + 1
    if count > maximum:
        raise HTTPException(429, "Request limit reached", headers={"Retry-After": "60"})


def derive(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32).hex()


def authenticate(request: Request, credentials: HTTPBasicCredentials = Depends(security)):
    name, password = credentials.username, credentials.password
    peer = request.client.host if request.client else "local"
    quota("http:" + peer, 600)
    role = None
    if name in BUILTIN:
        expected = os.getenv(name.upper() + "_PASSWORD")
        if expected and secrets.compare_digest(expected.encode(), password.encode()):
            role = name
    elif len(name) <= 40 and len(password) <= 256:
        with Session(database()) as db:
            user = db.get(User, name)
            if user and user.enabled:
                salt, digest = user.digest.split(":")
                if secrets.compare_digest(derive(password, bytes.fromhex(salt)), digest):
                    role = user.role
    if not role:
        quota("failed:" + peer, 20)
        raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Basic"})
    endpoint = request.scope["endpoint"].__name__
    if role == "metrics" and endpoint != "expose":
        raise HTTPException(403, "Metrics only")
    if role == "ml" and endpoint not in {"models", "me"}:
        raise HTTPException(403, "Model access only")
    if endpoint in {"copilot", "import_csv", "ingest_batch", "reputation"}:
        quota(endpoint + ":" + name, 12)
    request.state.role = role
    return name


def admin(request: Request, name: str = Depends(authenticate)):
    if request.state.role != "admin":
        raise HTTPException(403, "Administrator required")
    return name


class Account(BaseModel):
    name: str = Field(pattern=r"^[a-z][a-z0-9_.-]{1,39}$")
    role: Literal["ml", "analyst", "lead", "admin"]
    password: SecretStr | None = Field(None, min_length=14, max_length=256)
    enabled: bool = True


routes = APIRouter()


@routes.get("/me")
def me(request: Request, name: str = Depends(authenticate)):
    return {"name": name, "role": request.state.role}


@routes.get("/users")
def users(actor: str = Depends(admin)):
    with Session(database()) as db:
        return [dict(name=u.name, role=u.role, enabled=u.enabled) for u in db.scalars(select(User))]


@routes.post("/users")
def manage(body: Account, actor: str = Depends(admin)):
    if body.name in BUILTIN or body.name == actor:
        raise HTTPException(409, "Cannot edit bootstrap account or self")
    with Session(database()) as db, db.begin():
        user = db.get(User, body.name, with_for_update=True)
        if user is None:
            if not body.password:
                raise HTTPException(422, "Password required")
            user = User(name=body.name)
            db.add(user)
        if body.password:
            salt = secrets.token_bytes(16)
            user.digest = salt.hex() + ":" + derive(body.password.get_secret_value(), salt)
        user.role, user.enabled = body.role, body.enabled
        action = f"Set {user.name} role={user.role} enabled={user.enabled} rotated={bool(body.password)}"
        db.add(SystemLog(actor=actor, action=action))
    return {"updated": body.name}


@routes.get("/system-log")
def system_log(actor: str = Depends(admin)):
    with Session(database()) as db:
        return list(db.scalars(select(SystemLog).order_by(SystemLog.id.desc()).limit(100)))
