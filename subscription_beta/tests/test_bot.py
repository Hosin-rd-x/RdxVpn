import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

from subscription_beta.bot import Bot, TelegramError
from subscription_beta.store import Store


class RecordingTelegram:
    def __init__(self):
        self.calls = []

    def call(self, method, **payload):
        self.calls.append((method, payload))


def message(text, *, user=42, chat_id=None, kind="private", update_id=101):
    return {"update_id": update_id, "message": {"from": {"id": user},
                        "chat": {"id": user if chat_id is None else chat_id, "type": kind},
                        "text": text}}


def callback(data, *, user=42, chat_id=None, kind="private", update_id=102):
    return {"update_id": update_id, "callback_query": {"id": "query-1", "from": {"id": user}, "data": data,
                               "message": {"chat": {"id": user if chat_id is None else chat_id,
                                                    "type": kind}}}}


class CustomerTests(unittest.TestCase):
    def setUp(self):
        self.telegram = RecordingTelegram()
        self.bot = Bot(store=None, telegram=self.telegram, admin_ids={7}, support="@beta_support")

    def text(self):
        return self.telegram.calls[-1][1]["text"]

    def test_start_shows_customer_menu(self):
        self.bot.handle(message("/start"))
        method, payload = self.telegram.calls[-1]
        self.assertEqual((method, payload["chat_id"]), ("sendMessage", 42))
        buttons = [button["callback_data"] for row in payload["reply_markup"]["inline_keyboard"]
                   for button in row]
        self.assertEqual(set(buttons), {"trial", "plans", "help", "support"})

    def test_trial_button_does_not_issue_automatically(self):
        self.bot.handle(callback("trial"))
        self.assertEqual(self.telegram.calls[0], ("answerCallbackQuery", {"callback_query_id": "query-1"}))
        self.assertIn("۲۴ ساعت", self.text())
        self.assertIn("برنامه", self.text())

    def test_plans_are_unlimited_with_indicative_prices_and_no_sale(self):
        self.bot.handle(message("/plans"))
        for text in ("۳۰", "۹۰", "۱۸۰", "۷۹٬۰۰۰", "۱۹۹٬۰۰۰", "۳۴۹٬۰۰۰", "تومان", "نامحدود", "پیشنهادی", "فروش"):
            self.assertIn(text, self.text())

    def test_help_explains_redeeming_in_app(self):
        self.bot.handle(message("/help"))
        self.assertIn("کد فعال‌سازی", self.text())
        self.assertIn("برنامه", self.text())

    def test_support_uses_configured_contact(self):
        self.bot.handle(message("/support"))
        self.assertIn("@beta_support", self.text())
        self.assertIn("ارسال نکنید", self.text())


class AdminTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Store(Path(tmp.name) / "bot.sqlite3")
        self.telegram = RecordingTelegram()
        self.bot = Bot(self.store, self.telegram, {7})

    def issue(self, action):
        self.bot.handle(action)
        method, payload = self.telegram.calls[-1]
        self.assertEqual((method, payload["chat_id"], payload["protect_content"]), ("sendMessage", 7, True))
        return payload["text"].splitlines()[1]

    def test_admin_panel_exposes_manual_actions(self):
        self.bot.handle(message("/admin", user=7))
        payload = self.telegram.calls[-1][1]
        buttons = {button["callback_data"] for row in payload["reply_markup"]["inline_keyboard"]
                   for button in row}
        self.assertEqual(buttons, {"admin:issue:30", "admin:issue:90",
                                   "admin:issue:180", "admin:stats"})
        self.assertIn("/revoke", payload["text"])

    def test_unauthorized_identity_never_reaches_admin_store(self):
        panel_bot = Bot(None, self.telegram, {7})
        for event in (message, callback):
            actions = (("/admin", "/issue 30", "/stats", "/revoke secret") if event is message else
                       ("admin:issue:30", "admin:stats", "admin:revoke:secret", "admin:panel"))
            for action in actions:
                for identity in ({"user": 42}, {"user": 7, "kind": "group", "chat_id": -7},
                                 {"user": 7, "kind": "group"}, {"user": 42, "chat_id": 7},
                                 {"user": 7, "chat_id": 42},
                                 {"user": "7", "chat_id": 7}):
                    with self.subTest(action=action, identity=identity):
                        self.telegram.calls.clear()
                        panel_bot.handle(event(action, **identity))
                        if event is callback:
                            self.assertEqual([m for m, _ in self.telegram.calls], ["answerCallbackQuery"])
                        else:
                            self.assertEqual(self.telegram.calls, [])

    def test_admin_code_from_callback_is_revocable_only_once(self):
        code = self.issue(callback("admin:issue:90", user=7))
        self.bot.handle(message(f"/revoke {code}", user=7))
        self.assertIn("باطل شد", self.telegram.calls[-1][1]["text"])
        self.bot.handle(message(f"/revoke {code}", user=7))
        self.assertIn("باطل نشد", self.telegram.calls[-1][1]["text"])

    def test_admin_stats_match_store(self):
        self.issue(message("/issue 30", user=7))
        self.bot.handle(callback("admin:stats", user=7))
        for key, value in self.store.stats().items():
            self.assertIn(f"{key}: {value}", self.telegram.calls[-1][1]["text"])

    def test_issue_replay_after_restart_does_not_issue_or_redisclose_a_code(self):
        for update in (message("/issue 30", user=7), callback("admin:issue:90", user=7)):
            with self.subTest(update_id=update["update_id"]):
                code = self.issue(update)
                issued = self.store.stats()["issued"]
                reopened = Store(self.store.db_path)
                transport = RecordingTelegram()
                Bot(reopened, transport, {7}).handle(update)
                self.assertEqual(reopened.stats()["issued"], issued)
                _, notice = transport.calls[-1]
                self.assertIn("قبلاً", notice["text"])
                self.assertNotIn(code, str(transport.calls))
                self.assertNotIn("reply_markup", notice)
                with closing(sqlite3.connect(reopened.db_path)) as conn:
                    self.assertNotIn(code, "\n".join(conn.iterdump()))
                self.assertNotIn(code.encode("ascii"), Path(reopened.db_path).read_bytes())
        self.assertEqual(self.store.stats()["issued"], 2)

    def test_issue_response_loss_fails_closed_on_replay(self):
        update = message("/issue 30", user=7)
        with patch.object(self.telegram, "call", side_effect=TelegramError("response lost")):
            with self.assertRaises(TelegramError):
                self.bot.handle(update)
        self.assertEqual(self.store.stats()["issued"], 1)
        self.bot.handle(update)
        self.assertEqual(self.store.stats()["issued"], 1)
        self.assertIn("قبلاً", self.telegram.calls[-1][1]["text"])
        self.issue(message("/issue 30", user=7, update_id=103))
        self.assertEqual(self.store.stats()["issued"], 2)

    def test_issue_without_valid_update_id_cannot_mint_a_code(self):
        missing = message("/issue 30", user=7)
        del missing["update_id"]
        for update in [missing, *(message("/issue 30", user=7, update_id=invalid)
                                  for invalid in (True, -1, "101", 1 << 63))]:
            with self.subTest(update_id=update.get("update_id")):
                self.bot.handle(update)
                self.assertEqual(self.store.stats()["issued"], 0)

    def test_delivered_code_redeems_for_exact_plan_and_cannot_be_revoked(self):
        from subscription_beta.store import DAY_SECONDS

        code = self.issue(callback("admin:issue:180", user=7))
        entitlement = self.store.redeem("ab" * 32, code)
        self.assertEqual(entitlement["expires_at"] - entitlement["server_time"], 180 * DAY_SECONDS)
        self.bot.handle(message(f"/revoke {code}", user=7))
        self.assertIn("باطل نشد", self.telegram.calls[-1][1]["text"])

    def test_unoffered_duration_does_not_reach_store(self):
        self.bot.store = None
        self.bot.handle(message("/issue 1", user=7))
        self.assertIn("/issue", self.telegram.calls[-1][1]["text"])
        self.bot.handle(callback("admin:issue:31", user=7))
        self.assertIn("/issue", self.telegram.calls[-1][1]["text"])


class TransportTests(unittest.TestCase):
    token = "123456:test_token"

    def test_send_uses_fixed_https_origin_json_and_timeout(self):
        from subscription_beta.bot import Telegram

        with patch("subscription_beta.bot.HTTPSConnection") as connect:
            conn = connect.return_value
            response = conn.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"ok": true, "result": {"message_id": 5}}'
            result = Telegram(self.token).call("sendMessage", chat_id=42, text="آزمایش")
            connect.assert_called_once_with("api.telegram.org", timeout=10)
            method, path = conn.request.call_args.args
            self.assertEqual((method, path), ("POST", f"/bot{self.token}/sendMessage"))
            self.assertEqual(json.loads(conn.request.call_args.kwargs["body"]), {"chat_id": 42, "text": "آزمایش"})
            self.assertEqual(result, {"message_id": 5})
            conn.close.assert_called_once()

    def test_response_errors_raise_only_sanitized_messages(self):
        from subscription_beta.bot import Telegram, TelegramError

        for status, body in ((301, b"redirect"), (200, b"{"),
                             (200, b'{"ok": false, "description": "leaked_token"}')):
            with self.subTest(status=status, body=body), patch("subscription_beta.bot.HTTPSConnection") as connect:
                response = connect.return_value.getresponse.return_value
                response.status, response.read.return_value = status, body
                with self.assertRaisesRegex(TelegramError, "^Telegram request failed$"):
                    Telegram(self.token).call("sendMessage", text="private_code")

    def test_poll_moves_offset_on_handler_failure_without_logging_payload(self):
        from subscription_beta.bot import TelegramError, poll

        class PollTransport(RecordingTelegram):
            def call(self, method, **payload):
                super().call(method, **payload)
                if len(self.calls) == 1:
                    return [message("/start", update_id=12)]
                if len(self.calls) == 2:
                    raise TelegramError("private_code")
                raise KeyboardInterrupt

        transport = PollTransport()
        bot = Bot(None, transport, {7})
        with self.assertLogs("subscription_beta.bot", level="WARNING") as logs:
            with self.assertRaises(KeyboardInterrupt):
                poll(bot, sleep=Mock())
        method, payload = transport.calls[-1]
        self.assertEqual((method, payload["offset"], payload["timeout"]), ("getUpdates", 13, 25))
        self.assertNotIn("private_code", "\n".join(logs.output))

    def test_configuration_rejects_malformed_allowlist_without_echo(self):
        from subscription_beta.bot import ConfigError, load_config

        config = {"TELEGRAM_BOT_TOKEN": self.token, "TELEGRAM_ADMIN_IDS": "7, 42",
                  "SUBSCRIPTION_BETA_DB": "test.sqlite3"}
        self.assertEqual(load_config(config).admin_ids, {7, 42})
        for invalid in ("", "7,,42", "7,0", "7,secret", "-1", "true"):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ConfigError, "^Invalid TELEGRAM_ADMIN_IDS$"):
                load_config(dict(config, TELEGRAM_ADMIN_IDS=invalid))
