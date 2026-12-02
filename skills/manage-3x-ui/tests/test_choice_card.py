import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from client_menu import ChoiceError, menu_action
from choice_card import CANCEL, EMPTY, NEW, REFRESH


class CardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.turn = "starting-turn"
        self.request = {"region": "HK", "family": "vless", "security": "reality"}
        self.catalog = {"family": "VLESS", "profiles": [
            {"key": "vless-reality", "label": "TCP + REALITY + Vision"},
            {"key": "vless-grpc-reality", "label": "gRPC + REALITY"}]}
        self.accounts = [{"email": "shared", "count": 7, "enabled": True, "status": "可用",
                          "created": 123, "subId": "secret-subscription"}]
        self.menu = self.offer()

    def call(self, action, **args):
        return menu_action(dict(action=action, threadKey="chat-one", turnKey=self.turn, **args), self.root)

    def offer(self, **extra):
        return self.call("offer", request=self.request, rows=self.accounts, dialog=self.catalog,
                         panel="panel", target="hk", **extra)

    def reply(self, menu, answers, call_id):
        return [dict(questionItemId=json.dumps(["request_user_input_async", call_id, i]),
                     question=q["title"], answer=value)
                for i, (q, value) in enumerate(zip(menu["form"]["questions"], answers))]

    def submit(self, menu, answers, call_id):
        return self.call("pick", menuId=menu["menuId"], responses=self.reply(menu, answers, call_id))

    def test_single_submission_chooses_exact_profile_and_original_account_in_same_turn(self):
        qs = self.menu["form"]["questions"]
        self.assertEqual(len(qs), 2)
        self.assertIn("gRPC + REALITY", qs[0]["options"])
        self.assertIn("shared（7 个节点）", qs[1]["options"])
        self.assertNotIn("secret-subscription", json.dumps(self.menu))
        with self.assertRaises(ChoiceError):
            self.call("lock_choice", menuId=self.menu["menuId"], panel="panel", target="hk", number=0)
        choice = self.submit(self.menu, ["gRPC + REALITY", "shared（7 个节点）"], "call_real")
        self.assertEqual(choice["request"], {"region": "HK", "profile": "vless-grpc-reality"})
        self.assertEqual(choice["email"], "shared")
        kwargs = dict(menuId=self.menu["menuId"], panel="panel", target="hk", number=1,
                      account={"email": "shared", "id": 32, "createdAt": 123, "subId": "secret-subscription"})
        with self.assertRaises(ChoiceError):
            self.call("lock_choice", profile="vless-reality", **kwargs)
        self.assertTrue(self.call("lock_choice", profile="vless-grpc-reality", **kwargs)["locked"])
        self.call("finish_choice", menuId=self.menu["menuId"])
        self.assertEqual(self.submit(self.menu, ["gRPC + REALITY", "shared（7 个节点）"], "call_real"), choice)
        with self.assertRaises(ChoiceError):
            self.submit(self.menu, ["TCP + REALITY + Vision", NEW], "call_new")

    def test_incomplete_form_reasks_only_missing_selection_in_either_order(self):
        unselected = self.submit(self.menu, [EMPTY, EMPTY], "call_neutral")
        self.assertEqual(len(unselected["form"]["questions"]), 2)
        partial = self.submit(self.menu, [EMPTY, NEW], "call_client")
        self.assertEqual(len(partial["form"]["questions"]), 1)
        self.assertIn("gRPC + REALITY", partial["form"]["questions"][0]["options"])
        picked = self.submit(partial, ["gRPC + REALITY"], "call_profile")
        self.assertEqual((picked["email"], picked["number"]), (None, 0))
        self.request["slot"] = "sibling"
        other = self.offer()
        partial = self.submit(other, ["TCP + REALITY + Vision", EMPTY], "call_profile_first")
        self.assertEqual(len(partial["form"]["questions"]), 1)
        self.assertIn("shared（7 个节点）", partial["form"]["questions"][0]["options"])
        self.assertEqual(self.submit(partial, [CANCEL], "call_cancel")["status"], "cancelled")

    def test_refresh_keeps_protocol_and_replaces_account_snapshot_inside_active_turn(self):
        self.submit(self.menu, ["gRPC + REALITY", REFRESH], "call_refresh")
        self.accounts[0]["count"] = 9
        renewed = self.offer(replaces=self.menu["menuId"])
        self.assertNotEqual(renewed["menuId"], self.menu["menuId"])
        self.assertEqual(len(renewed["form"]["questions"]), 1)
        self.assertIn("shared（9 个节点）", renewed["form"]["questions"][0]["options"])
        with self.assertRaises(ChoiceError):
            self.submit(self.menu, ["gRPC + REALITY", NEW], "call_stale")
        self.assertEqual(self.submit(renewed, ["shared（9 个节点）"], "call_renewed")["email"], "shared")

    def test_rejects_acknowledgement_mixed_cards_and_consumed_receipts(self):
        for responses in ({"accepted": True}, [], [{"answer": "yes"}]):
            with self.assertRaises(ChoiceError):
                self.call("pick", menuId=self.menu["menuId"], responses=responses)
        replies = self.reply(self.menu, ["gRPC + REALITY", NEW], "call_alpha")
        replies[1]["questionItemId"] = json.dumps(["request_user_input_async", "call_beta", 1])
        with self.assertRaises(ChoiceError):
            self.call("pick", menuId=self.menu["menuId"], responses=replies)
        self.submit(self.menu, ["gRPC + REALITY", NEW], "call_good")
        self.request["slot"] = "second"
        other = self.offer()
        with self.assertRaises(ChoiceError):
            self.call("pick", menuId=other["menuId"], responses=self.reply(self.menu, ["gRPC + REALITY", NEW], "call_good"))

    def test_text_fallback_and_old_fixed_profile_menu(self):
        self.turn = "typed-reply"
        picked = self.call("pick", menuId=self.menu["menuId"], choice=0, profileChoice="gRPC + REALITY")
        self.assertEqual(picked["request"]["profile"], "vless-grpc-reality")
        exact = self.call("offer", request={"region": "HK", "profile": "vless-ws-tls"}, rows=self.accounts,
                          panel="panel", target="hk")
        self.assertEqual(len(exact["form"]["questions"]), 1)
        self.assertEqual(self.submit(exact, [NEW], "call_legacy")["request"]["profile"], "vless-ws-tls")

    def test_first_submission_cannot_be_sent_to_a_sibling_with_identical_choices(self):
        self.request["slot"] = "second"
        other = self.offer()
        self.assertNotEqual(self.menu["form"]["questions"][0]["title"], other["form"]["questions"][0]["title"])
        self.assertEqual(self.menu["form"]["questions"][0]["options"], other["form"]["questions"][0]["options"])
        replies = self.reply(self.menu, ["gRPC + REALITY", NEW], "call_first_delivery")
        with self.assertRaises(ChoiceError):
            self.call("pick", menuId=other["menuId"], responses=replies)
        self.assertEqual(self.call("pick", menuId=self.menu["menuId"], responses=replies)["number"], 0)
