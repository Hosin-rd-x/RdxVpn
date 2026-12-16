"""Run via `python -m subscription_beta.bot` with a dedicated beta bot token.

Set TELEGRAM_BOT_TOKEN, TELEGRAM_ADMIN_IDS (comma-separated Telegram user IDs),
and SUBSCRIPTION_BETA_DB (same SQLite file as the beta backend).
Optionally set TELEGRAM_SUPPORT to the beta team's @username. Use one poller.

Use a single dedicated bot per database (including when rotating its token).
Issuance and its Telegram update ID commit together before sending the code.
If delivery is uncertain, check the admin chat first. A replay never issues a
replacement or resends the original: only its hash is stored. An undelivered
code may remain unused and cannot be recovered. Start a fresh /issue command
or button press only if a new code is deliberately needed.
Updates processed before the deduplication ledger existed cannot be backfilled.
"""

from collections.abc import Mapping
from contextlib import closing
from dataclasses import dataclass, field
from http.client import HTTPException, HTTPSConnection
import json
import logging
import os
import re
import sqlite3
import time

from .store import PLAN_DAYS, Store


LOGGER = logging.getLogger(__name__)
POLL_SECONDS = 25
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
TOKEN_FORMAT = re.compile(r"[0-9]{1,20}:[A-Za-z0-9_-]{1,128}")
USER_ID_FORMAT = re.compile(r"[1-9][0-9]{0,15}")
CUSTOMER_MENU = (
    (("آزمایش ۲۴ ساعته", "trial"), ("طرح‌ها", "plans")),
    (("راهنما", "help"), ("پشتیبانی", "support")),
)
ISSUE_DAYS = {str(days): days for days in PLAN_DAYS}
ADMIN_ACTIONS = {"admin", "issue", "stats", "revoke"}
ADMIN_MENU = (
    (("صدور ۳۰ روزه", "admin:issue:30"), ("صدور ۹۰ روزه", "admin:issue:90"),
     ("صدور ۱۸۰ روزه", "admin:issue:180")),
    (("آمار", "admin:stats"),),
)


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    token: str = field(repr=False)
    admin_ids: frozenset[int]
    db_path: str
    support: str | None


def load_config(env: Mapping[str, str]) -> Config:
    token = env.get("TELEGRAM_BOT_TOKEN", "")
    if not TOKEN_FORMAT.fullmatch(token):
        raise ConfigError("Invalid TELEGRAM_BOT_TOKEN")
    ids = [entry.strip() for entry in env.get("TELEGRAM_ADMIN_IDS", "").split(",")]
    if any(not USER_ID_FORMAT.fullmatch(entry) or int(entry) >= 2**52 for entry in ids):
        raise ConfigError("Invalid TELEGRAM_ADMIN_IDS")
    db_path = env.get("SUBSCRIPTION_BETA_DB", "")
    if not db_path.strip() or db_path == ":memory:":
        raise ConfigError("Invalid SUBSCRIPTION_BETA_DB")
    support = env.get("TELEGRAM_SUPPORT", "").strip()
    if support and not re.fullmatch(r"@[A-Za-z0-9_]{5,32}", support):
        raise ConfigError("Invalid TELEGRAM_SUPPORT")
    return Config(token, frozenset(map(int, ids)), db_path, support or None)


class TelegramError(RuntimeError):
    pass


class Telegram:
    def __init__(self, token):
        if not TOKEN_FORMAT.fullmatch(token):
            raise ConfigError("Invalid TELEGRAM_BOT_TOKEN")
        self._token = token

    def call(self, method, **payload):
        if method not in {"sendMessage", "answerCallbackQuery", "getUpdates"}:
            raise TelegramError("Unsupported Telegram method")
        timeout = POLL_SECONDS + 10 if method == "getUpdates" else 10
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            # A fixed origin and no redirect/proxy handling keep the token on Telegram's TLS endpoint.
            with closing(HTTPSConnection("api.telegram.org", timeout=timeout)) as conn:
                conn.request("POST", f"/bot{self._token}/{method}", body=body,
                             headers={"Content-Type": "application/json"})
                response = conn.getresponse()
                if response.status != 200:
                    raise TelegramError("Telegram request failed")
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise TelegramError("Telegram request failed")
            data = json.loads(raw)
        except (OSError, HTTPException, ValueError, RecursionError):
            raise TelegramError("Telegram request failed") from None
        if not isinstance(data, dict) or data.get("ok") is not True or "result" not in data:
            raise TelegramError("Telegram request failed")
        return data["result"]


def keyboard(rows):
    return {"inline_keyboard": [[{"text": label, "callback_data": action}
                                 for label, action in row] for row in rows]}


def private_user(event, chat):
    sender = event.get("from")
    if not isinstance(sender, dict) or not isinstance(chat, dict):
        return None
    user_id, chat_id = sender.get("id"), chat.get("id")
    if (type(user_id) is int and user_id > 0 and type(chat_id) is int
            and chat_id == user_id and chat.get("type") == "private"
            and not sender.get("is_bot")):
        return user_id
    return None


class Bot:
    def __init__(self, store, telegram, admin_ids, support=None):
        self.store = store
        self.telegram = telegram
        self.admin_ids = frozenset(admin_ids)
        self.support = support

    def send(self, chat_id, text, rows=None, **options):
        if rows:
            options["reply_markup"] = keyboard(rows)
        self.telegram.call("sendMessage", chat_id=chat_id, text=text, **options)

    def handle(self, update):
        update_id = update.get("update_id")
        if "callback_query" in update:
            query = update["callback_query"]
            if not isinstance(query, dict) or not isinstance(query.get("id"), str):
                return
            self.telegram.call("answerCallbackQuery", callback_query_id=query["id"])
            msg = query.get("message")
            if not isinstance(msg, dict):
                return
            actor = private_user(query, msg.get("chat"))
            action = query.get("data")
            if actor is not None and isinstance(action, str):
                if action.startswith("admin:"):
                    command, sep, value = action[len("admin:"):].partition(":")
                    if command in {"issue", "stats"}:
                        self.admin(actor, command, [value] if sep else [], update_id=update_id)
                else:
                    self.customer(actor, action)
            return

        msg = update.get("message")
        if not isinstance(msg, dict):
            return
        actor = private_user(msg, msg.get("chat"))
        text = msg.get("text")
        if actor is None or not isinstance(text, str):
            return
        parts = text.split()
        if not parts or not parts[0].startswith("/"):
            return
        command = parts[0][1:]
        if command in ADMIN_ACTIONS:
            self.admin(actor, command, parts[1:], update_id=update_id)
        else:
            self.customer(actor, command)

    def admin(self, actor, command, args, *, update_id=None):
        if actor not in self.admin_ids:
            return
        if command == "admin" and not args:
            self.send(actor, "مدیریت بتا — صدور دستی کد آزمایشی؛ بدون پرداخت.\n"
                      "دستورها: /issue ، /stats ، /revoke CODE", ADMIN_MENU)
        elif command == "issue":
            days = ISSUE_DAYS.get(args[0]) if len(args) == 1 else None
            if days is None:
                self.send(actor, "روش استفاده: /issue 30 یا /issue 90 یا /issue 180")
                return
            try:
                code = self.store.issue_for_update(days, actor, update_id)
            except ValueError:
                self.send(actor, "درخواست صدور نامعتبر است؛ کدی صادر نشد.")
                return
            if code is None:
                self.send(actor, "این درخواست قبلاً پردازش شده است؛ کد دوباره ارسال نمی‌شود. "
                          "ابتدا پیام‌های همین گفتگو را بررسی کنید.")
                return
            self.send(actor, f"کد آزمایشی {days} روزه (فقط برای گیرنده بفرستید):\n{code}",
                      protect_content=True,
                      reply_markup={"inline_keyboard": [[{"text": "کپی کد", "copy_text": {"text": code}}]]})
        elif command == "stats" and not args:
            stats = self.store.stats()
            counts = [f"{key}: {value}" for key, value in sorted(stats.items()) if type(value) is int]
            self.send(actor, "آمار بتا:\n" + "\n".join(counts))
        elif command == "revoke":
            if len(args) != 1 or len(args[0]) > 128:
                self.send(actor, "روش استفاده: /revoke CODE")
                return
            try:
                revoked = self.store.revoke(args[0], actor)
            except ValueError:
                revoked = False
            self.send(actor, "کد استفاده‌نشده باطل شد." if revoked else "کد باطل نشد؛ نامعتبر، مصرف‌شده یا باطل است.")

    def customer(self, actor, action):
        if action == "start":
            self.send(actor, "بتای اشتراک RdxVPN — فروش و پرداخت فعال نیست.", CUSTOMER_MENU)
        elif action == "trial":
            self.send(actor, "آزمایش ۲۴ ساعت را در بخش اشتراک برنامه RdxVPN فعال کنید. "
                      "این ربات کد آزمایش صادر نمی‌کند. در صورت نیاز: /support")
        elif action == "plans":
            self.send(actor, "طرح‌های نامحدود (بدون سقف حجم) و قیمت پیشنهادی، بدون فروش در بتا:\n"
                      "۳۰ روز: ۷۹٬۰۰۰ تومان\n۹۰ روز: ۱۹۹٬۰۰۰ تومان\n۱۸۰ روز: ۳۴۹٬۰۰۰ تومان")
        elif action == "help":
            self.send(actor, "کد فعال‌سازی را از مدیر بتا بگیرید و در بخش فعال‌سازی اشتراک "
                      "برنامه RdxVPN وارد کنید. برای تماس: /support")
        elif action == "support":
            contact = (f"پشتیبانی بتا: {self.support}" if self.support else
                       "راه تماس در ربات تنظیم نشده است؛ با مسئول دعوت به بتا تماس بگیرید.")
            self.send(actor, f"{contact}\nکد فعال‌سازی یا اطلاعات شخصی را ارسال نکنید.")


def poll(bot, *, sleep=time.sleep):
    offset = None
    backoff = 1
    while True:
        payload = {"timeout": POLL_SECONDS, "allowed_updates": ["message", "callback_query"]}
        if offset is not None:
            payload["offset"] = offset
        try:
            updates = bot.telegram.call("getUpdates", **payload)
            if not isinstance(updates, list):
                raise TelegramError("Invalid Telegram updates")
        except TelegramError:
            LOGGER.warning("Telegram polling failed; retrying.")
            sleep(backoff)
            backoff = min(60, backoff * 2)
            continue
        backoff = 1
        for update in updates:
            if not isinstance(update, dict):
                continue
            update_id = update.get("update_id")
            if type(update_id) is not int or update_id < 0 or (offset is not None and update_id < offset):
                continue
            try:
                bot.handle(update)
            except (TelegramError, sqlite3.Error, ValueError, RuntimeError):
                # Delivery may already have happened; don't loop on handler errors.
                LOGGER.warning("Beta update failed; not retried.")
            offset = update_id + 1


def main():
    try:
        config = load_config(os.environ)
    except ConfigError as error:
        LOGGER.error("%s", error)
        return 2
    try:
        store = Store(config.db_path)
    except (OSError, sqlite3.Error, ValueError):
        LOGGER.error("Unable to open the beta database.")
        return 2
    try:
        poll(Bot(store, Telegram(config.token), config.admin_ids, config.support))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
