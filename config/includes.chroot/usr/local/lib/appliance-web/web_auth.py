"""
Session & authentication subsystem: RAM-backed session store, cookie token lifecycle, login backoff and root password verification.
"""

import ctypes
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path


SESSION_TTL_SEC = 4 * 3600

SESSION_ABS_TTL_SEC = 24 * 3600

MAX_SESSIONS = 64

SESSION_STORE = Path("/run/appliance-web/sessions.json")

SESSION_LOCK = threading.Lock()

SESSIONS = {}

_LAST_SESSION_FLUSH = 0.0

AUTH_LOCK = threading.Lock()

FAILED_ATTEMPTS = {}

MAX_FAILED_ATTEMPT_IPS = 1024

LOGIN_BACKOFF_STEPS = (15.0, 30.0, 60.0, 120.0, 300.0)

try:
    _LIBCRYPT = ctypes.CDLL("libcrypt.so.1")
    _LIBCRYPT.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    _LIBCRYPT.crypt.restype = ctypes.c_char_p
except OSError:
    _LIBCRYPT = None

def verify_root_password(password: str) -> bool:
    if not password or _LIBCRYPT is None:
        return False
    shadow_hash = ""
    try:
        for line in Path("/etc/shadow").read_text(encoding="utf-8").splitlines():
            parts = line.split(":")
            if parts and parts[0] == "root" and len(parts) > 1:
                shadow_hash = parts[1]
                break
    except OSError:
        return False
    if not shadow_hash or shadow_hash in ("*", "!", "!*", "!!"):
        return False
    with AUTH_LOCK:
        computed = _LIBCRYPT.crypt(password.encode("utf-8"), shadow_hash.encode("utf-8"))
    if not computed:
        return False
    return hmac.compare_digest(computed.decode("utf-8", errors="ignore"), shadow_hash)

def _load_sessions_unlocked():
    if SESSIONS or not SESSION_STORE.is_file():
        return
    try:
        data = json.loads(SESSION_STORE.read_text(encoding="utf-8"))
        now = time.time()
        if isinstance(data, dict):
            for tok, exp in data.items():
                if not isinstance(tok, str):
                    continue
                if isinstance(exp, (int, float)) and not isinstance(exp, bool):
                    # legacy format: single idle expiry; absolute cap derived from now
                    idle = float(exp)
                    absolute = min(idle, now + SESSION_ABS_TTL_SEC)
                elif isinstance(exp, dict):
                    try:
                        idle = float(exp.get("idle"))
                        absolute = float(exp.get("abs"))
                    except (TypeError, ValueError):
                        continue
                else:
                    continue
                if idle > now and absolute > now:
                    SESSIONS[tok] = {"idle": idle, "abs": absolute}
    except Exception:
        pass

def _save_sessions_unlocked(force: bool = True):
    global _LAST_SESSION_FLUSH
    now = time.time()
    if not force and (now - _LAST_SESSION_FLUSH) < 30.0:
        return
    try:
        SESSION_STORE.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(SESSION_STORE.parent, 0o700)
        tmp = SESSION_STORE.with_suffix(".tmp")
        tmp.write_text(json.dumps(SESSIONS), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, SESSION_STORE)
        _LAST_SESSION_FLUSH = now
    except OSError:
        pass

def create_session() -> str:
    token = secrets.token_urlsafe(32)
    now = time.time()
    with SESSION_LOCK:
        _load_sessions_unlocked()
        for k in [k for k, e in SESSIONS.items() if e["idle"] <= now or e["abs"] <= now]:
            SESSIONS.pop(k, None)
        while len(SESSIONS) >= MAX_SESSIONS:
            oldest = min(SESSIONS, key=lambda k: SESSIONS[k]["idle"])
            SESSIONS.pop(oldest, None)
        SESSIONS[token] = {"idle": now + SESSION_TTL_SEC, "abs": now + SESSION_ABS_TTL_SEC}
        _save_sessions_unlocked(force=True)
    return token

def check_session(token: str) -> bool:
    if not token:
        return False
    now = time.time()
    with SESSION_LOCK:
        _load_sessions_unlocked()
        ent = SESSIONS.get(token)
        if ent is None:
            return False
        if now >= ent["abs"] or now >= ent["idle"]:
            SESSIONS.pop(token, None)
            _save_sessions_unlocked(force=True)
            return False
        ent["idle"] = min(now + SESSION_TTL_SEC, ent["abs"])
        _save_sessions_unlocked(force=False)
        return True

def revoke_session(token: str):
    if token:
        with SESSION_LOCK:
            _load_sessions_unlocked()
            SESSIONS.pop(token, None)
            _save_sessions_unlocked(force=True)

def revoke_all_sessions():
    with SESSION_LOCK:
        _load_sessions_unlocked()
        SESSIONS.clear()
        _save_sessions_unlocked(force=True)
