"""Pairing, local operator decisions and owner revocation."""
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

import ilink


class PairingTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "state"
        self.state.mkdir()
        self.session = {"bot_token": "test-session", "cursor": "before"}
        self.patch(mock.patch.dict(os.environ, {"ILINK_HOOK_STATE_DIR": str(self.state)}))
        self.patch(mock.patch.multiple(
            ilink, BRIDGE=str(self.root), SESSION_FILE=str(self.root / "session.json"),
            CONTACTS_FILE=str(self.root / "contacts.json"),
            CONTACTS_LOCK_FILE=str(self.root / "contacts.lock"),
            SEEN_FILE=str(self.root / "seen_ids.json"),
            QUOTE_CACHE_FILE=str(self.root / "quote_cache.json"),
            SEND_LEDGER_FILE=str(self.root / "send_ledger.json"),
        ))
        ilink.save_session(self.session)

    def patch(self, patch):
        self.addCleanup(patch.stop)
        return patch.start()

    def command(self, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = ilink.main(["ilink.py", *args])
        return code, output.getvalue()

    def message(self, text, sender="owner", ident=1):
        return {"message_type": 1, "message_id": ident, "from_user_id": sender,
                "context_token": "test-context",
                "item_list": [{"type": 1, "text_item": {"text": text}}]}

    def candidate(self):
        challenge = "a" * 32
        with mock.patch.object(ilink.secrets, "token_hex", side_effect=(challenge, "claim")):
            with mock.patch.object(ilink, "api", return_value={
                "msgs": [self.message("hello", "other", 2), self.message(f"PAIR {challenge}")],
                "get_updates_buf": "after",
            }) as api:
                code, output = self.command("bind", "5")
        self.assertEqual(code, 0)
        self.assertIn("BIND_CODE:PAIR " + challenge, output)
        self.assertIn("BIND_PENDING:owner:claim", output)
        self.assertEqual(api.call_count, 1)
        self.assertEqual(ilink.load_owner_ids(), set())
        self.assertNotIn(challenge, (self.root / "bind_state.json").read_text())

    def test_only_operator_confirmation_creates_owner(self):
        self.candidate()
        self.assertEqual(self.command("bind-confirm", "owner", "different")[0], 1)
        self.assertEqual(ilink.load_owner_ids(), set())
        self.assertEqual(self.command("bind-confirm", "different-owner", "claim")[0], 1)
        self.assertEqual(self.command("bind-confirm", "owner", "claim")[0], 0)
        self.assertEqual(ilink.load_owner_ids(), {"owner"})
        self.assertEqual(ilink.load_session()["cursor"], "after")
        self.assertEqual(ilink.load_bind_state(), {})
        self.assertEqual(self.command("bind-confirm", "owner", "claim")[0], 1)

    def test_existing_owner_and_corrupt_owner_deny_recovery(self):
        self.candidate()
        self.write_owner(["existing"])
        self.assertEqual(self.command("bind-confirm", "owner", "claim")[0], 1)
        self.assertEqual(self.command("bind")[0], 1)
        self.assertEqual(ilink.load_owner_ids(), {"existing"})
        (self.root / "owner.json").write_text("{broken")
        self.assertEqual(self.command("bind-confirm", "owner", "claim")[0], 1)
        self.assertEqual(self.command("bind", "--force")[0], 2)

    def test_previous_session_and_expired_claim_cannot_be_confirmed(self):
        self.candidate()
        claim = ilink.load_bind_state()
        ilink.save_session({"bot_token": "different"})
        self.assertEqual(self.command("bind-confirm", "owner", "claim")[0], 1)
        ilink.save_session(self.session)
        claim["expires"] = time.time() - 1
        ilink.save_bind_state(claim)
        self.assertEqual(self.command("bind-confirm", "owner", "claim")[0], 1)

    def test_attempts_are_bounded_and_confirmation_never_begins(self):
        messages = [self.message("PAIR " + "b" * 32, "other", i)
                    for i in range(1, ilink.BIND_MAX_ATTEMPTS + 1)]
        with mock.patch.object(ilink, "api", return_value={"msgs": messages, "get_updates_buf": "after"}):
            code, output = self.command("bind", "5")
        self.assertEqual(code, 1)
        self.assertIn("BIND_ATTEMPTS_EXHAUSTED", output)
        self.assertEqual(ilink.load_session()["cursor"], "after")
        self.assertEqual(set(ilink.load_seen()), {str(message["message_id"]) for message in messages})
        self.assertEqual(ilink.load_owner_ids(), set())
        self.assertEqual(ilink.load_bind_state(), {})

    def test_active_driver_blocks_pairing(self):
        (self.state / "ilink-daemon-heartbeat").touch()
        with (self.state / "ilink-driver.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with mock.patch.object(ilink, "api") as api:
                self.assertEqual(self.command("bind")[0], 5)
            api.assert_not_called()

    def write_owner(self, ids, epochs=None):
        ilink._save_json_atomic(ilink._owner_path(), {
            "owner_ids": ids, "epochs": epochs or {},
        })

    def test_revoke_rejects_old_claim_and_push_grant_even_after_repairing(self):
        self.candidate()
        self.assertEqual(self.command("bind-confirm", "owner", "claim")[0], 0)
        self.assertEqual(self.command("grant-push", "owner", "daily")[0], 0)
        self.assertTrue(ilink._push_granted(ilink._load_owner_config(), "owner", "daily"))
        epoch = ilink._load_owner_config()["epochs"]["owner"]
        queued = {"msgs": [{"from_user_id": "owner", "owner_epoch": epoch, "message_id": 10}]}
        (self.state / "ilink-pending.json").write_text(json.dumps(queued))
        code, output = self.command("claim")
        self.assertEqual(code, 0)
        claim = output.strip().split(":")[1]
        self.assertEqual(self.command("claim-check", claim)[0], 0)

        self.assertEqual(self.command("revoke-owner", "owner")[0], 0)
        self.assertEqual(self.command("claim-check", claim)[0], 1)
        self.assertNotIn("owner", ilink.load_contacts())
        self.write_owner(["owner"], {"owner": epoch + 2})
        self.assertFalse(ilink._push_granted(ilink._load_owner_config(), "owner", "daily"))
        self.assertEqual(self.command("claim-check", claim)[0], 1)
        self.assertEqual(self.command("claim-finish", claim)[0], 0)

    def test_new_login_cannot_inherit_an_existing_profile(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(ilink._save_login_session({"bot_token": "different"}))
        self.assertEqual(ilink.load_session(), self.session)
