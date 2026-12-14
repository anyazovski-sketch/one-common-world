"""Email verification and encrypted ONE ID recovery-file delivery.

The mail service never receives private keys or guardian passphrases. Recovery
attachments must already be encrypted by the browser before they reach this API.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import threading
import time
from email.message import EmailMessage
from pathlib import Path
from typing import Callable, Any


_EMAIL_RE = re.compile(r"^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,63}$")


class SMTPMailer:
    def __init__(self, host: str, port: int, username: str, password: str,
                 sender: str, starttls: bool = True):
        self.host, self.port = host, port
        self.username, self.password, self.sender = username, password, sender
        self.starttls = starttls

    @classmethod
    def from_env(cls):
        host = os.environ.get("OCW_SMTP_HOST", "").strip()
        username = os.environ.get("OCW_SMTP_USERNAME", "")
        password = os.environ.get("OCW_SMTP_PASSWORD", "")
        sender = os.environ.get("OCW_SMTP_FROM", "").strip()
        if not all((host, username, password, sender)):
            return None
        return cls(host, int(os.environ.get("OCW_SMTP_PORT", "587")),
                   username, password, sender,
                   os.environ.get("OCW_SMTP_STARTTLS", "1") != "0")

    def send(self, message: EmailMessage) -> None:
        context = ssl.create_default_context()
        with smtplib.SMTP(self.host, self.port, timeout=15) as smtp:
            smtp.ehlo()
            if self.starttls:
                smtp.starttls(context=context)
                smtp.ehlo()
            smtp.login(self.username, self.password)
            smtp.send_message(message)


class IdentityEmailService:
    CODE_TTL = 600
    DELIVERY_TTL = 1200
    RESEND_SECONDS = 60
    MAX_ATTEMPTS = 5

    def __init__(self, mailer: Any, database_path: str | None = None,
                 clock: Callable[[], float] = time.time):
        if mailer is None or not callable(getattr(mailer, "send", None)):
            raise ValueError("email delivery provider is required")
        self.mailer = mailer
        self.clock = clock
        self.database_path = database_path or os.environ.get(
            "OCW_IDENTITY_EMAIL_DB", "/var/lib/ocw/identity-email.sqlite3")
        Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with self._connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS email_challenges (
                email TEXT PRIMARY KEY, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL,
                last_sent_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
                delivery_token_hash TEXT, delivery_expires_at INTEGER
            )""")

    def _connect(self):
        db = sqlite3.connect(self.database_path, timeout=10)
        db.execute("PRAGMA journal_mode=WAL")
        return db

    @staticmethod
    def _email(value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("email_invalid")
        email = value.strip().lower()
        if len(email) > 254 or not _EMAIL_RE.fullmatch(email):
            raise ValueError("email_invalid")
        return email

    @staticmethod
    def _hash(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    def request_code(self, email_value: Any) -> dict[str, Any]:
        email = self._email(email_value)
        now = int(self.clock())
        code = f"{secrets.randbelow(1_000_000):06d}"
        with self._lock, self._connect() as db:
            row = db.execute(
                "SELECT last_sent_at FROM email_challenges WHERE email=?", (email,)
            ).fetchone()
            if row and now - row[0] < self.RESEND_SECONDS:
                raise RuntimeError("email_rate_limited")
            db.execute("""INSERT INTO email_challenges
                (email, code_hash, expires_at, last_sent_at, attempts, delivery_token_hash, delivery_expires_at)
                VALUES (?, ?, ?, ?, 0, NULL, NULL)
                ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash,
                expires_at=excluded.expires_at, last_sent_at=excluded.last_sent_at,
                attempts=0, delivery_token_hash=NULL, delivery_expires_at=NULL""",
                (email, self._hash(code), now + self.CODE_TTL, now))
        message = EmailMessage()
        message["Subject"] = "Подтверждение электронной почты ONE COMMON WORLD"
        message["From"] = self.mailer.sender
        message["To"] = email
        message.set_content(
            "Код подтверждения ONE COMMON WORLD: " + code +
            "\n\nКод действует 10 минут. Если вы не начинали регистрацию, проигнорируйте письмо.")
        self.mailer.send(message)
        return {"sent": True, "expires_in": self.CODE_TTL}

    def verify_code(self, email_value: Any, code_value: Any) -> dict[str, Any]:
        email = self._email(email_value)
        if not isinstance(code_value, str) or not re.fullmatch(r"\d{6}", code_value):
            raise ValueError("email_code_invalid")
        now = int(self.clock())
        with self._lock, self._connect() as db:
            row = db.execute("""SELECT code_hash, expires_at, attempts
                FROM email_challenges WHERE email=?""", (email,)).fetchone()
            if not row or row[1] < now or row[2] >= self.MAX_ATTEMPTS:
                raise PermissionError("email_code_rejected")
            if not hmac.compare_digest(row[0], self._hash(code_value)):
                db.execute("UPDATE email_challenges SET attempts=attempts+1 WHERE email=?", (email,))
                db.commit()
                raise PermissionError("email_code_rejected")
            token = secrets.token_urlsafe(32)
            db.execute("""UPDATE email_challenges SET delivery_token_hash=?,
                delivery_expires_at=?, code_hash='', expires_at=0 WHERE email=?""",
                (self._hash(token), now + self.DELIVERY_TTL, email))
        return {"verified": True, "delivery_token": token, "expires_in": self.DELIVERY_TTL}

    def send_recovery_files(self, email_value: Any, token_value: Any,
                            one_id: Any, files_value: Any) -> dict[str, Any]:
        email = self._email(email_value)
        if not isinstance(token_value, str) or not 32 <= len(token_value) <= 128:
            raise PermissionError("email_verification_required")
        if not isinstance(one_id, str) or not re.fullmatch(r"one:[a-z2-7]{20,100}", one_id):
            raise ValueError("one_id_invalid")
        if not isinstance(files_value, list) or len(files_value) != 3:
            raise ValueError("three_recovery_files_required")
        attachments = []
        seen = set()
        total = 0
        for item in files_value:
            if not isinstance(item, dict):
                raise ValueError("recovery_file_invalid")
            name, encoded = item.get("filename"), item.get("content_base64")
            if (not isinstance(name, str) or not re.fullmatch(
                    r"one-id-guardian-[123]\.guardian\.json", name)
                    or name in seen or not isinstance(encoded, str)):
                raise ValueError("recovery_file_invalid")
            try:
                raw = base64.b64decode(encoded, validate=True)
            except Exception as exc:
                raise ValueError("recovery_file_invalid") from exc
            if not raw or len(raw) > 64 * 1024:
                raise ValueError("recovery_file_size_invalid")
            total += len(raw)
            seen.add(name)
            attachments.append((name, raw))
        if total > 160 * 1024 or len(seen) != 3:
            raise ValueError("recovery_file_size_invalid")
        now = int(self.clock())
        with self._lock, self._connect() as db:
            row = db.execute("""SELECT delivery_token_hash, delivery_expires_at
                FROM email_challenges WHERE email=?""", (email,)).fetchone()
            if (not row or not row[0] or row[1] is None or row[1] < now
                    or not hmac.compare_digest(row[0], self._hash(token_value))):
                raise PermissionError("email_verification_required")
            db.execute("DELETE FROM email_challenges WHERE email=?", (email,))
        message = EmailMessage()
        message["Subject"] = "Зашифрованные ключи восстановления ONE ID"
        message["From"] = self.mailer.sender
        message["To"] = email
        message.set_content(
            "ONE ID: " + one_id + "\n\nВо вложении находятся три зашифрованных файла восстановления. "
            "Они были зашифрованы в вашем браузере; сервер электронной почты не получает закрытые ключи "
            "или пароль. Не храните все копии в одном месте: передайте файлы трём независимым хранителям. "
            "Пароль, использованный для шифрования, сохраните отдельно. "
            "Почта не является средством восстановления ONE ID сама по себе.")
        for filename, raw in attachments:
            message.add_attachment(raw, maintype="application", subtype="json", filename=filename)
        self.mailer.send(message)
        return {"sent": True, "attachments": 3}
