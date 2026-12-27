"""Вход по SSH-ключу: одноразовые ссылки, сессии и самоподписанный TLS-сертификат.

Ссылку выдаёт `alibi-login`, который запускается через ssh — значит, ссылку
получит только тот, кто вошёл на хост по SSH. Токены и сессии лежат в STATE
в виде файлов с именем sha256(токен): сами токены нигде не хранятся.
"""
import hashlib
import json
import os
import secrets
import subprocess
import time
from pathlib import Path

STATE = Path(os.environ.get("ALIBI_STATE", Path.home() / ".alibi-viewer"))
TOKENS = STATE / "tokens"
SESSIONS = STATE / "sessions"
CERT = STATE / "cert.pem"
KEY = STATE / "key.pem"
RUNTIME = STATE / "runtime.json"

TOKEN_TTL = 5 * 60            # одноразовая ссылка живёт 5 минут
SESSION_TTL = 30 * 24 * 3600  # сессия браузера живёт 30 дней
COOKIE = "alibi_s"


def _init():
    for d in (STATE, TOKENS, SESSIONS):
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(d, 0o700)


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _touch(p: Path):
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)


def _age(p: Path):
    try:
        return time.time() - p.stat().st_mtime
    except FileNotFoundError:
        return None


def new_login_token() -> str:
    _init()
    cleanup()
    t = secrets.token_urlsafe(32)
    _touch(TOKENS / _h(t))
    return t


def consume_login_token(t: str) -> bool:
    if not t:
        return False
    p = TOKENS / _h(t)
    age = _age(p)
    try:
        p.unlink()  # одноразовость: кто первый удалил, тот и вошёл
    except FileNotFoundError:
        return False
    return age is not None and age < TOKEN_TTL


def new_session() -> str:
    _init()
    s = secrets.token_urlsafe(32)
    _touch(SESSIONS / _h(s))
    return s


def check_session(s: str) -> bool:
    if not s:
        return False
    p = SESSIONS / _h(s)
    age = _age(p)
    if age is None:
        return False
    if age >= SESSION_TTL:
        p.unlink(missing_ok=True)
        return False
    return True


def drop_session(s: str):
    if s:
        (SESSIONS / _h(s)).unlink(missing_ok=True)


def revoke_all() -> int:
    _init()
    n = 0
    for p in SESSIONS.iterdir():
        p.unlink(missing_ok=True)
        n += 1
    return n


def cleanup():
    for d, ttl in ((TOKENS, TOKEN_TTL), (SESSIONS, SESSION_TTL)):
        if d.is_dir():
            for p in d.iterdir():
                a = _age(p)
                if a is not None and a >= ttl:
                    p.unlink(missing_ok=True)


def ensure_cert():
    _init()
    if CERT.exists() and KEY.exists():
        return
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-days", "3650", "-subj", "/CN=alibi-viewer",
         "-keyout", str(KEY), "-out", str(CERT)],
        check=True, capture_output=True,
    )
    os.chmod(KEY, 0o600)


def cert_fingerprint() -> str:
    r = subprocess.run(["openssl", "x509", "-in", str(CERT), "-noout", "-fingerprint", "-sha256"],
                       capture_output=True, text=True)
    return r.stdout.strip().split("=", 1)[-1]


def write_runtime(info: dict):
    _init()
    RUNTIME.write_text(json.dumps(info))


def read_runtime() -> dict:
    try:
        return json.loads(RUNTIME.read_text())
    except (OSError, ValueError):
        return {}
