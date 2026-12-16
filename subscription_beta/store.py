"""Transactional, file-backed entitlement store for the isolated subscription beta.

The install secret is the account credential; SSAID is only a one-trial marker,
not proof of identity. A reinstall retaining the secret retains access. If the
secret is lost, the same SSAID cannot open another trial or recover the old
entitlement; a new install may still redeem a fresh code. SSAID reported by the
client is not attested and cannot prevent deliberate identifier spoofing.
"""

from contextlib import closing, contextmanager
import hashlib
import os
import re
import secrets
import sqlite3
import time

DAY_SECONDS = 86_400
PLAN_DAYS = (30, 90, 180)
_HEX = re.compile(r"[0-9a-fA-F]+", re.ASCII)


class TrialConflict(Exception):
    """The device or install secret has previously been bound elsewhere."""


def _digest(hex_value):
    return hashlib.sha256(bytes.fromhex(hex_value)).hexdigest()


def _token_hash(token):
    if not isinstance(token, str) or len(token) != 64 or not _HEX.fullmatch(token):
        raise ValueError("invalid install secret")
    return _digest(token)


def _device_hash(device_id):
    if not isinstance(device_id, str) or len(device_id) > 64:
        raise ValueError("invalid device identifier")
    normalized = device_id.strip(" \t\r\n")
    if not 1 <= len(normalized) <= 16 or not _HEX.fullmatch(normalized):
        raise ValueError("invalid device identifier")
    if int(normalized, 16) == 0:
        raise ValueError("invalid device identifier")
    return _digest(normalized.zfill(16))


def _entitlement(expires_at, now):
    return {"expires_at": expires_at, "server_time": now, "active": expires_at > now}


def _code_hash(code):
    if not isinstance(code, str) or len(code) > 64:
        return None
    code = code.strip(" \t\r\n").lower()
    if len(code) != 32 or not _HEX.fullmatch(code):
        return None
    return hashlib.sha256(code.encode("ascii")).hexdigest()


def _validate_actor(actor):
    if type(actor) is not int or not 0 < actor < (1 << 63):
        raise ValueError("invalid actor")


class Store:
    def __init__(self, db_path, *, clock=time.time):
        path = os.fspath(db_path)
        if path in ("", b"", ":memory:", b":memory:"):
            raise ValueError("a persistent database path is required")
        self.db_path = os.path.abspath(path)
        self._clock = clock
        with self._write() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS accounts (
                token_hash TEXT PRIMARY KEY NOT NULL,
                expires_at INTEGER NOT NULL CHECK (expires_at >= 0)
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS trials (
                device_hash TEXT PRIMARY KEY NOT NULL,
                token_hash TEXT NOT NULL UNIQUE REFERENCES accounts(token_hash)
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS codes (
                code_hash TEXT PRIMARY KEY NOT NULL,
                days INTEGER NOT NULL CHECK (days IN (30, 90, 180)),
                issued_by INTEGER NOT NULL,
                issued_at INTEGER NOT NULL,
                revoked_by INTEGER,
                revoked_at INTEGER,
                redeemed_by TEXT REFERENCES accounts(token_hash),
                redeemed_at INTEGER,
                CHECK ((revoked_by IS NULL) = (revoked_at IS NULL)),
                CHECK ((redeemed_by IS NULL) = (redeemed_at IS NULL)),
                CHECK (revoked_at IS NULL OR redeemed_at IS NULL)
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS telegram_issues (
                update_id INTEGER PRIMARY KEY CHECK (update_id >= 0)
            )""")

    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=5)
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    @contextmanager
    def _write(self):
        # Take the write reservation before checking any mutable state. Every
        # call uses its own connection, including calls from different threads.
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            yield conn

    @staticmethod
    def _expiry(conn, token_hash):
        row = conn.execute("SELECT expires_at FROM accounts WHERE token_hash = ?",
                           (token_hash,)).fetchone()
        return row[0] if row else 0

    @staticmethod
    def _set_expiry(conn, token_hash, expires_at):
        conn.execute("""INSERT INTO accounts(token_hash, expires_at) VALUES (?, ?)
                        ON CONFLICT(token_hash) DO UPDATE SET expires_at = excluded.expires_at""",
                     (token_hash, expires_at))

    def status(self, token):
        token_hash = _token_hash(token)
        with closing(self._connect()) as conn:
            expiry = self._expiry(conn, token_hash)
            return _entitlement(expiry, int(self._clock()))

    def trial(self, token, device_id):
        token_hash, device_hash = _token_hash(token), _device_hash(device_id)
        with self._write() as conn:
            now = int(self._clock())
            bindings = conn.execute("""SELECT device_hash, token_hash FROM trials
                                       WHERE device_hash = ? OR token_hash = ?""",
                                    (device_hash, token_hash)).fetchall()
            expiry = self._expiry(conn, token_hash)
            if bindings:
                if bindings != [(device_hash, token_hash)]:
                    raise TrialConflict("trial already bound")
            else:
                expiry = max(expiry, now + DAY_SECONDS)
                self._set_expiry(conn, token_hash, expiry)
                conn.execute("INSERT INTO trials(device_hash, token_hash) VALUES (?, ?)",
                             (device_hash, token_hash))
            return _entitlement(expiry, now)

    def issue(self, days: int, actor: int) -> str:
        """Issue a 128-bit random code; return plaintext only to the caller."""
        with self._write() as conn:
            return self._issue(conn, days, actor)

    def issue_for_update(self, days: int, actor: int, update_id: int) -> str | None:
        """Issue once per Telegram update; a replay never returns plaintext."""
        if type(update_id) is not int or not 0 <= update_id < (1 << 63):
            raise ValueError("invalid Telegram update ID")
        with self._write() as conn:
            claimed = conn.execute("""INSERT INTO telegram_issues(update_id) VALUES (?)
                                      ON CONFLICT(update_id) DO NOTHING""", (update_id,))
            if claimed.rowcount == 0:
                return None
            return self._issue(conn, days, actor)

    def _issue(self, conn, days, actor):
        _validate_actor(actor)
        if type(days) is not int or days not in PLAN_DAYS:
            raise ValueError("invalid plan duration")
        now = int(self._clock())
        for _ in range(5):
            code = secrets.token_hex(16)
            inserted = conn.execute("""INSERT INTO codes(code_hash, days, issued_by, issued_at)
                                       VALUES (?, ?, ?, ?) ON CONFLICT(code_hash) DO NOTHING""",
                                    (_code_hash(code), days, actor, now))
            if inserted.rowcount == 1:
                return code
        raise RuntimeError("could not allocate a unique code")

    def revoke(self, code: str, actor: int) -> bool:
        _validate_actor(actor)
        code_hash = _code_hash(code)
        if code_hash is None:
            return False
        with self._write() as conn:
            changed = conn.execute("""UPDATE codes SET revoked_by = ?, revoked_at = ?
                                      WHERE code_hash = ? AND revoked_at IS NULL AND redeemed_at IS NULL""",
                                   (actor, int(self._clock()), code_hash))
            return changed.rowcount == 1

    def redeem(self, token, code):
        """Apply a code once; retries by its redeemer return current entitlement."""
        token_hash = _token_hash(token)
        code_hash = _code_hash(code)
        if code_hash is None:
            return None
        with self._write() as conn:
            plan = conn.execute("""SELECT days, redeemed_by FROM codes WHERE code_hash = ?
                                   AND revoked_at IS NULL""",
                                (code_hash,)).fetchone()
            if plan is None:
                return None
            days, redeemed_by = plan
            if redeemed_by is not None and redeemed_by != token_hash:
                return None
            now = int(self._clock())
            expiry = self._expiry(conn, token_hash)
            if redeemed_by is not None:
                return _entitlement(expiry, now)
            expiry = max(expiry, now) + days * DAY_SECONDS
            self._set_expiry(conn, token_hash, expiry)
            conn.execute("UPDATE codes SET redeemed_by = ?, redeemed_at = ? WHERE code_hash = ?",
                         (token_hash, now, code_hash))
            return _entitlement(expiry, now)

    def stats(self) -> dict:
        """Return aggregate counts from one SQLite read snapshot."""
        with closing(self._connect()) as conn:
            accounts, active, trials, issued, redeemed, revoked = conn.execute("""
                SELECT (SELECT COUNT(*) FROM accounts),
                       (SELECT COUNT(*) FROM accounts WHERE expires_at > ?),
                       (SELECT COUNT(*) FROM trials),
                       COUNT(*), COUNT(redeemed_at), COUNT(revoked_at)
                FROM codes
            """, (int(self._clock()),)).fetchone()
            return {"accounts": accounts, "active": active, "trials": trials,
                    "issued": issued, "unused": issued - redeemed - revoked,
                    "redeemed": redeemed, "revoked": revoked}
