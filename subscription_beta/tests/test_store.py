import concurrent.futures
from contextlib import closing
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import threading
from typing import cast
import unittest

from subscription_beta import store


TOKEN = "a1" * 32
OTHER = "b2" * 32
DEVICE = "1234abcd"
DAY = 86400


class StoreTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "beta.sqlite3"
        self.now = 1700000000
        self.store = store.Store(self.path, clock=lambda: self.now)

    def test_trial_is_idempotent_and_expires_at_exact_boundary(self):
        self.assertEqual(self.store.status(TOKEN), {
            "expires_at": 0, "server_time": self.now, "active": False,
        })
        end = self.now + DAY
        self.assertEqual(self.store.trial(TOKEN, DEVICE), {
            "expires_at": end, "server_time": self.now, "active": True,
        })
        self.now = end
        self.assertEqual(self.store.trial(TOKEN.upper(), "  000000001234ABCD "), {
            "expires_at": end, "server_time": end, "active": False,
        })
        with self.assertRaises(store.TrialConflict):
            self.store.trial(OTHER, DEVICE)
        with self.assertRaises(store.TrialConflict):
            self.store.trial(TOKEN, "1234abce")
        self.assertEqual(self.store.status(OTHER)["expires_at"], 0)
        # A reopened store still enforces the same binding.
        reopened = store.Store(self.path, clock=lambda: self.now)
        self.assertEqual(reopened.status(TOKEN)["expires_at"], end)
        with self.assertRaises(store.TrialConflict):
            reopened.trial(OTHER, DEVICE)

    def test_trial_races_across_distinct_store_connections(self):
        reopened = store.Store(self.path, clock=lambda: self.now)
        barrier = threading.Barrier(2)

        def trial(db, token, device):
            barrier.wait(timeout=3)
            try:
                return db.trial(token, device)["active"]
            except store.TrialConflict:
                return False

        for left, right in [
            ((TOKEN, DEVICE), (OTHER, DEVICE)),
            (("c3" * 32, "111"), ("c3" * 32, "222")),
        ]:
            with self.subTest(left=left, right=right):
                with concurrent.futures.ThreadPoolExecutor(2) as pool:
                    a = pool.submit(trial, self.store, *left)
                    b = pool.submit(trial, reopened, *right)
                    self.assertEqual(sorted([a.result(), b.result()]), [False, True])

    def test_identifiers_are_validated_and_hashed(self):
        for device in ("0", "-12", "00xx", "1" * 17, None):
            with self.subTest(device=device), self.assertRaises(ValueError):
                self.store.trial(TOKEN, device)
        for token in ("", TOKEN[:-1], TOKEN + " ", "é" * 64, None):
            with self.subTest(token=token), self.assertRaises(ValueError):
                self.store.status(token)
        self.store.trial(TOKEN, DEVICE.upper())
        with closing(sqlite3.connect(self.path)) as conn:
            self.assertEqual(conn.execute("SELECT token_hash FROM accounts").fetchone()[0],
                             hashlib.sha256(bytes.fromhex(TOKEN)).hexdigest())
            self.assertEqual(conn.execute("SELECT device_hash FROM trials").fetchone()[0],
                             hashlib.sha256(bytes.fromhex(DEVICE.zfill(16))).hexdigest())

    def test_redeem_stacks_unlimited_days_and_starts_expired_plans_from_now(self):
        self.store.trial(TOKEN, DEVICE)
        expected = self.now + DAY
        for days in (30, 90, 180, 180):
            code = self.store.issue(days, 123)
            expected += days * DAY
            self.assertEqual(self.store.redeem(TOKEN, f" {code.upper()} "), {
                "expires_at": expected, "server_time": self.now, "active": True,
            })
            self.assertIsNone(self.store.redeem(OTHER, code))
            self.assertFalse(self.store.revoke(code, 123))
        self.assertEqual(self.store.trial(TOKEN, DEVICE)["expires_at"], expected)
        self.assertEqual(self.store.status(OTHER)["expires_at"], 0)
        self.now = expected + DAY
        code = self.store.issue(30, 123)
        self.assertEqual(self.store.redeem(TOKEN, code)["expires_at"], self.now + 30 * DAY)

    def test_a_trial_does_not_shorten_an_existing_paid_plan(self):
        code = self.store.issue(30, 123)
        expiry = self.store.redeem(TOKEN, code)["expires_at"]
        self.assertEqual(self.store.trial(TOKEN, DEVICE)["expires_at"], expiry)

    def test_redeem_retry_returns_current_entitlement_without_extending_it(self):
        original = self.store.issue(30, 123)
        self.store.redeem(TOKEN, original)
        renewal = self.store.issue(90, 123)
        expiry = self.store.redeem(TOKEN, renewal)["expires_at"]

        reopened = store.Store(self.path, clock=lambda: self.now)
        for now, active in ((self.now + DAY, True), (expiry, False)):
            self.now = now
            self.assertEqual(reopened.redeem(TOKEN.upper(), f" {original.upper()} "), {
                "expires_at": expiry, "server_time": now, "active": active,
            })
        self.assertEqual(reopened.stats()["redeemed"], 2)

    def test_admin_validation_storage_stats_and_revocation(self):
        for days in (1, 31, 90.0, True, "30"):
            with self.subTest(days=days), self.assertRaises(ValueError):
                self.store.issue(cast(int, days), 12)
        for actor in (True, None, 0, -1, 1 << 63):
            with self.subTest(actor=actor), self.assertRaises(ValueError):
                self.store.issue(30, cast(int, actor))
        revoked = self.store.issue(90, 123)
        redeemed = self.store.issue(30, 123)
        available = self.store.issue(180, 123)
        for code in (revoked, redeemed, available):
            self.assertRegex(code, r"^[a-f0-9]{32}$")
        self.assertTrue(self.store.revoke(revoked, 456))
        self.assertFalse(self.store.revoke(revoked, 456))
        self.assertFalse(self.store.revoke("not-a-code", 456))
        self.assertIsNone(self.store.redeem(OTHER, revoked))
        self.assertIsNone(self.store.redeem(OTHER, "not-a-code"))
        self.store.redeem(TOKEN, redeemed)
        self.store.trial(OTHER, DEVICE)
        with closing(sqlite3.connect(self.path)) as conn:
            code_rows = conn.execute("SELECT code_hash, issued_by, revoked_by FROM codes").fetchall()
        self.assertCountEqual(code_rows, [
            (hashlib.sha256(code.encode("ascii")).hexdigest(), 123, revoker)
            for code, revoker in ((revoked, 456), (redeemed, None), (available, None))
        ])
        expected = {"accounts": 2, "active": 2, "trials": 1, "issued": 3,
                    "unused": 1, "redeemed": 1, "revoked": 1}
        self.assertEqual(self.store.stats(), expected)
        self.now += 31 * DAY
        self.assertEqual(self.store.stats(), expected | {"active": 0})

    def test_concurrent_redemption_consumes_once_and_competing_extensions_stack(self):
        second = store.Store(self.path, clock=lambda: self.now)

        def race(first, last):
            barrier = threading.Barrier(2)

            def wait_then_call(call):
                barrier.wait(timeout=3)
                return call()

            with concurrent.futures.ThreadPoolExecutor(2) as pool:
                a = pool.submit(wait_then_call, first)
                b = pool.submit(wait_then_call, last)
                return a.result(), b.result()

        only = self.store.issue(30, 1)
        results = race(lambda: self.store.redeem(TOKEN, only), lambda: second.redeem(OTHER, only))
        self.assertEqual(sum(result is not None for result in results), 1)
        winner = TOKEN if results[0] is not None else OTHER
        loser = OTHER if winner == TOKEN else TOKEN
        self.assertEqual(self.store.status(loser)["expires_at"], 0)

        retry = self.store.issue(30, 1)
        retry_token = "c3" * 32
        results = race(lambda: self.store.redeem(retry_token, retry), lambda: second.redeem(retry_token, retry))
        expected = {"expires_at": self.now + 30 * DAY, "server_time": self.now, "active": True}
        self.assertEqual(results, (expected, expected))

        first = self.store.issue(90, 1)
        last = self.store.issue(180, 1)
        results = race(lambda: self.store.redeem(winner, first), lambda: second.redeem(winner, last))
        self.assertTrue(all(result is not None for result in results))
        self.assertEqual(self.store.status(winner)["expires_at"], self.now + 300 * DAY)

        last = self.store.issue(30, 1)
        redeemed, revoked = race(lambda: self.store.redeem(loser, last), lambda: second.revoke(last, 2))
        self.assertNotEqual(redeemed is not None, revoked)
        self.assertEqual(self.store.status(loser)["expires_at"], 0 if revoked else self.now + 30 * DAY)

    def test_concurrent_issuance_for_one_update_returns_only_one_code(self):
        reopened = store.Store(self.path, clock=lambda: self.now)
        barrier = threading.Barrier(2)

        def issue(db):
            barrier.wait(timeout=3)
            return db.issue_for_update(30, 1, 42)

        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            results = list(pool.map(issue, (self.store, reopened)))
        self.assertEqual(results.count(None), 1)
        self.assertEqual(self.store.stats()["issued"], 1)

    def test_failed_issuance_does_not_claim_update(self):
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("""CREATE TRIGGER fail_code_insert BEFORE INSERT ON codes
                            BEGIN SELECT RAISE(ABORT, 'simulated failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.issue_for_update(30, 1, 42)
        self.assertEqual(self.store.stats()["issued"], 0)
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("DROP TRIGGER fail_code_insert")
        self.assertIsNotNone(self.store.issue_for_update(30, 1, 42))

    def test_failed_code_update_rolls_back_entitlement(self):
        code = self.store.issue(30, 1)
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("""CREATE TRIGGER fail_code_update BEFORE UPDATE ON codes
                            BEGIN SELECT RAISE(ABORT, 'simulated failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.redeem(TOKEN, code)
        self.assertEqual(self.store.status(TOKEN)["expires_at"], 0)
        self.assertEqual(self.store.stats()["unused"], 1)
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("DROP TRIGGER fail_code_update")
        self.assertEqual(self.store.redeem(TOKEN, code)["expires_at"], self.now + 30 * DAY)
