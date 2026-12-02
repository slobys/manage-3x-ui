import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from client_menu import ChoiceError, menu_action
from hy2_local import prepare


class ClientMenuTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.thread = "chat-1"
        self.turn = "request-1"
        self.rows = [dict(email=name, count=count, enabled=True, status="可用", created=123,
                          subId="private-sub-of-" + name) for name, count in [("alpha", 0), ("beta", 3)]]
        self.req = {"region": "HK", "profile": "trojan-tls"}
        self.mid = self.offer()["menuId"]

    def action(self, action, **args):
        return menu_action(dict(action=action, threadKey=self.thread, turnKey=self.turn, **args), self.root)

    def offer(self):
        return self.action("offer", request=self.req, rows=self.rows, panel="main", target="hk")

    def lock(self, number=2, **change):
        account = dict(email="beta", id=7, subId="private-sub-of-beta", createdAt=123)
        account.update(change)
        return self.action("lock_choice", menuId=self.mid, number=number, panel="main", target="hk", account=account)

    def test_snapshot_survives_reorder_and_never_stores_subscription_keys(self):
        self.rows.reverse()
        menu = self.offer()
        self.assertEqual([row["email"] for row in menu["options"]], ["alpha", "beta"])
        self.assertNotIn("subId", json.dumps(menu))
        database = self.root / "work/3x-ui-requests/client-menus.sqlite3"
        self.assertNotIn(b"private-sub-of-", database.read_bytes())
        self.assertEqual(self.action("pick", choice="2")["status"], "awaiting_client")
        self.turn = "reply"
        self.assertEqual(self.action("pick", choice=2)["email"], "beta")
        self.assertEqual(self.action("pick", choice="名称 beta")["number"], 2)
        self.assertEqual(self.action("pick", choice="99")["status"], "awaiting_client")
        self.assertTrue(self.lock()["locked"])
        self.assertTrue(self.action("finish_choice", menuId=self.mid)["complete"])
        self.assertEqual(self.action("pick", menuId=self.mid, choice="2")["email"], "beta")
        with self.assertRaises(ChoiceError):
            self.action("pick", menuId=self.mid, choice="1")

    def test_stale_identity_target_and_cross_chat_are_rejected(self):
        self.turn = "reply"
        for field in ({"createdAt": 125}, {"email": "changed"}, {"subId": "rotated"}):
            with self.assertRaises(ChoiceError): self.lock(**field)
        with self.assertRaises(ChoiceError):
            self.action("lock_choice", menuId=self.mid, number=0, panel="new", target="hk")
        self.assertTrue(self.lock()["locked"])
        with self.assertRaises(ChoiceError): self.lock(id=8)
        self.thread = "other"
        with self.assertRaises(ChoiceError):
            self.action("pick", menuId=self.mid, choice="beta")

    def test_multiple_pending_cancel_and_explicit_independent_client(self):
        self.req["profile"] = "vless-reality"
        other = self.offer()["menuId"]
        self.turn = "reply"
        with self.assertRaises(ChoiceError): self.action("pick", choice="1")
        self.assertEqual(self.action("pick", menuId=other, choice="取消")["status"], "cancelled")
        self.assertEqual(self.action("pick", menuId=other, choice="1")["status"], "cancelled")
        self.assertEqual(self.action("pick", choice="新建独立客户端")["number"], 0)
        self.assertTrue(self.lock(0)["locked"])
        with self.assertRaises(ChoiceError): self.lock(2)

    def test_retry_with_a_new_turn_uses_same_operation_key(self):
        d = dict(create=True, timeZone="Asia/Shanghai", region="HK", profile="trojan-tls", operation=self.mid)
        one = prepare(dict(d, turnKey="reply-1"), self.root)
        two = prepare(dict(d, turnKey="reply-2"), self.root)
        self.assertEqual(one["key"], two["key"])
        self.assertEqual(one["email"], two["email"])

    def test_refresh_supersedes_old_numbers_and_async_job_survives_new_turn(self):
        self.turn = "refresh-turn"
        self.assertEqual(self.action("pick", choice="刷新")["status"], "refresh_requested")
        self.rows.reverse()
        new = self.action("offer", request=self.req, rows=self.rows, panel="main", target="hk", replaces=self.mid)
        self.assertEqual(new["options"][0]["email"], "beta")
        with self.assertRaises(ChoiceError):
            self.action("pick", menuId=self.mid, choice=2)
        self.mid = new["menuId"]
        self.turn = "actual-choice"
        self.assertEqual(self.action("pick", choice=1)["email"], "beta")
        self.assertTrue(self.lock(1)["locked"])
        job = "beef1234-0000-4000-8000-0123456789ab"
        self.action("binding_job", menuId=self.mid, jobId=job)
        self.turn = "retry"
        self.assertEqual(self.action("pick", choice=1)["jobId"], job)
        self.action("binding_job", menuId=self.mid, jobId=None)
        self.assertIsNone(self.action("pick", choice=1)["jobId"])
