"""Policy checks through public entry points using only local synthetic state."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import subprocess
import time
import unittest
from unittest import mock

import ilink


class BridgePolicyTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.state = self.root / "state"
        self.state.mkdir()
        self.patch(mock.patch.dict(os.environ, {"ILINK_HOOK_STATE_DIR": str(self.state)}))
        self.patch(mock.patch.multiple(
            ilink, BRIDGE=str(self.root), SESSION_FILE=str(self.root / "session.json"),
            CONTACTS_FILE=str(self.root / "contacts.json"),
        ))
        ilink.save_session({"bot_token": "test-session"})
        self.write_owner()

    def patch(self, patched):
        self.addCleanup(patched.stop)
        return patched.start()

    def write_owner(self, ids=("owner",)):
        ilink._save_json_atomic(ilink._owner_path(), {"owner_ids": list(ids), "epochs": {}})

    def command(self, *args):
        with contextlib.redirect_stdout(io.StringIO()):
            return ilink.main(["ilink.py", *args])

    def test_all_downlink_entry_points_reject_local_requests_for_unknown_target(self):
        with mock.patch.object(ilink._API_OPENER, "open") as network:
            for args in (
                ("send", "unknown", "test-context", "hello"),
                ("send-image", "unknown", "test-context", "file"),
                ("send-file", "unknown", "test-context", "file"),
                ("send-video", "unknown", "test-context", "file"),
                ("typing", "unknown", "start"),
                ("smoke-test", "--send", "--to", "unknown"),
                ("proactive", "unknown", "hello", "--task", "daily", "--key", "job1"),
                ("proactive-file", "unknown", "file", "--task", "daily", "--key", "job1"),
            ):
                with self.subTest(args=args):
                    self.assertNotEqual(self.command(*args), 0)
            network.assert_not_called()

    def test_low_level_outbound_gate_rechecks_the_current_bot_session(self):
        with mock.patch.object(ilink._API_OPENER, "open") as network:
            with self.assertRaises(PermissionError):
                ilink.api("POST", "ilink/bot/sendmessage", {"msg": {"to_user_id": "owner"}},
                          token="old-session")
            network.assert_not_called()

    def test_push_requires_a_grant_and_operation_key(self):
        with mock.patch.object(ilink, "cmd_proactive", return_value=0) as send:
            self.assertEqual(self.command("proactive", "owner", "hello"), 2)
            self.assertEqual(self.command("proactive", "owner", "hello",
                                          "--task", "daily", "--key", "job1"), 1)
            send.assert_not_called()
            self.assertEqual(self.command("grant-push", "owner", "daily"), 0)
            self.assertEqual(self.command("proactive", "owner", "hello",
                                          "--task", "daily", "--key", "job1"), 0)
            send.assert_called_once_with("owner", "hello", key="task:daily:job1")

    def test_staging_allows_regular_files_and_rejects_other_file_types(self):
        outbox = Path(ilink._outbox_dir(create=True))
        external = self.root / "unpublished.txt"
        external.write_text("private")
        staged = outbox / "approved.txt"
        staged.write_text("approved")
        linked = outbox / "linked.txt"
        linked.symlink_to(external)
        hardlink = outbox / "hard.txt"
        os.link(external, hardlink)
        special = outbox / "pipe"
        os.mkfifo(special)
        self.assertEqual(ilink._read_staged_media(staged), b"approved")
        for rejected in (external, linked, hardlink, special):
            with self.subTest(rejected=rejected), self.assertRaises(OSError):
                ilink._read_staged_media(rejected)

    def test_recovery_preserves_items_and_does_not_overwrite_active_claim(self):
        proc = self.state / "ilink-processing.json"
        pending = self.state / "ilink-pending.json"
        first = {"from_user_id": "owner", "message_id": "7", "item_index": 0, "kind": "image"}
        second = dict(first, item_index=1, kind="text")
        new = dict(first, message_id="8")
        proc.write_text(json.dumps({"claim": "old", "msgs": [first, second]}))
        pending.write_text(json.dumps({"msgs": [second, new]}))
        self.assertEqual(self.command("claim"), 1)
        self.assertTrue(ilink._daemon_recycle_stale_processing(self.state, now=time.time() + 1200))
        self.assertFalse(proc.exists())
        self.assertEqual(json.loads(pending.read_text())["msgs"], [first, second, new])
        self.assertEqual(self.command("claim"), 0)
        self.assertNotEqual(json.loads(proc.read_text())["claim"], "old")
        self.assertEqual(self.command("claim-finish", "old"), 1)

    def test_claim_read_omits_wechat_credentials(self):
        pending = self.state / "ilink-pending.json"
        pending.write_text(json.dumps({"msgs": [{
            "from_user_id": "owner", "text": "read me", "context_token": "private-token",
            "media_item": {"signed_url": "private-url"},
        }]}))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(ilink.main(["ilink.py", "claim"]), 0)
        claim = output.getvalue().strip().split(":")[1]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(ilink.main(["ilink.py", "claim-read", claim]), 0)
        entry = json.loads(output.getvalue())["msgs"][0]
        self.assertEqual(entry["text"], "read me")
        self.assertNotIn("context_token", entry)
        self.assertNotIn("media_item", entry)

    def test_hook_dry_run_does_not_source_runtime_or_touch_state(self):
        runtime = self.root / "runtime.sh"
        runtime.write_text('touch "$ILINK_HOOK_STATE_DIR/runtime-was-sourced"\n')
        hook = Path(__file__).resolve().parents[1] / "examples/muse-hook/ilink-watch.sh"
        env = dict(os.environ, HATCH_HOOK_DRY_RUN="1", HATCH_HOOK_RUNTIME=str(runtime))
        result = subprocess.run(["bash", str(hook)], env=env, capture_output=True, text=True,
                                check=True, timeout=5)
        self.assertIn("dry-run", result.stdout)
        self.assertEqual(list(self.state.iterdir()), [])

    def test_legacy_queue_retains_multiple_items_without_indices(self):
        first = {"message_id": "legacy", "kind": "image"}
        second = dict(first, kind="text")
        self.assertEqual(ilink._merge_queue_entries([first, second], [first, second]),
                         [first, second])
