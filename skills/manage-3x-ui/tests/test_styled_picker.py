import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from client_menu import ChoiceError, menu_action
from styled_picker import protocol_style, render


class StyledPickerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.catalog = {"family": "VLESS", "profiles": [
            {"key": "vless-ws-tls", "label": "WS + TLS"},
            {"key": "vless-reality", "label": "TCP + REALITY + Vision"}]}
        self.names = ["新建独立客户端", "示例 · 二"]
        self.turn = "initial"
        self.thread = "chat"
        self.menu = self.offer()

    def call(self, action, **values):
        return menu_action({"action": action, "threadKey": self.thread, "turnKey": self.turn, **values}, self.root)

    def offer(self, slot="first", **kwargs):
        accounts = [{"email": name, "count": i, "status": "可用", "enabled": True, "created": 40+i,
                     "accountId": 20+i, "subId": "private-sub-marker"} for i, name in enumerate(self.names)]
        return self.call("offer", request={"region": "US", "family": "vless", "slot": slot},
                         rows=accounts, dialog=self.catalog, panel="private-panel-marker", target="US", **kwargs)

    def reply(self, menu, profile="WS + TLS", client="2 · 示例 · 二"):
        return "\n".join(["创建节点 · " + menu["subject"], "协议 · " + profile, "客户端 · " + client])

    def test_scope_by_title_turn_thread_and_original_number_and_name(self):
        other = self.offer("another")
        prompt = self.reply(self.menu)
        self.assertNotEqual(self.menu["subject"], other["subject"])
        self.assertEqual(self.call("pick", cardReply=prompt)["status"], "awaiting_choices")
        self.turn = "submitted"
        with self.assertRaises(ChoiceError):
            self.call("pick", menuId=other["menuId"], cardReply=prompt)
        self.thread = "another-chat"
        with self.assertRaises(ChoiceError):
            self.call("pick", cardReply=prompt)
        self.thread = "chat"
        for bad in (self.reply(self.menu, client="1 · 示例 · 二"), self.reply(self.menu, profile="WS"),
                    prompt + "\n多余", "创建节点 · "+self.menu["subject"], self.reply(self.menu, client="")):
            with self.subTest(bad=bad), self.assertRaises(ChoiceError):
                self.call("pick", cardReply=bad)
        picked = self.call("pick", cardReply=prompt)
        self.assertEqual((picked["number"], picked["email"], picked["menuId"]), (2, self.names[1], self.menu["menuId"]))
        self.assertEqual(picked["request"]["profile"], "vless-ws-tls")

    def test_account_named_like_new_action_and_actual_new_are_distinct(self):
        other = self.offer("another")
        self.turn = "submitted"
        existing = self.call("pick", cardReply=self.reply(self.menu, client="1 · 新建独立客户端"))
        new = self.call("pick", cardReply=self.reply(other, client="新建独立客户端"))
        self.assertEqual((existing["number"], new["number"]), (1, 0))

    def test_refresh_then_cancel_and_reject_stale_reply(self):
        self.turn = "refresh"
        result = self.call("pick", cardReply="刷新客户端 · "+self.menu["subject"]+"\n协议 · TCP + REALITY + Vision")
        self.assertEqual(result["status"], "refresh_requested")
        fresh = self.offer(replaces=result["menuId"])
        self.assertEqual(fresh["profile"], "vless-reality")
        self.assertNotEqual(fresh["subject"], self.menu["subject"])
        self.turn = "cancel"
        with self.assertRaises(ChoiceError):
            self.call("pick", cardReply=self.reply(self.menu))
        cancelled = self.call("pick", cardReply="取消创建 · " + fresh["subject"])
        self.assertEqual(cancelled["status"], "cancelled")
        self.assertEqual(self.call("pick", cardReply=self.reply(fresh))["status"], "cancelled")

    def test_markup_contains_only_public_snapshot_and_escapes_embedded_data(self):
        adversarial = "</script><script>window.untrusted=true</script> &\u2028 example"
        self.names = [adversarial]
        menu = self.offer("injection")
        path = render(menu, self.root)
        markup = path.read_text(encoding="utf-8")
        self.assertNotIn(adversarial, markup)
        for private in ("private-sub-marker", "private-panel-marker", "__PUBLIC_MODEL__", "__PICKER_ID__"):
            self.assertNotIn(private, markup)
        model = json.loads(re.search(r'<script type="application/json" data-part="model">(.*?)</script>', markup).group(1))
        self.assertEqual(model["clients"][0]["name"], "</script><script>window.untrusted=true</script> &  example")
        self.assertIsNone(model["profile"])
        self.assertIsNone(model["client"])
        self.assertFalse(model["preview"])
        self.assertEqual(render(menu, self.root), path)
        self.assertNotEqual(render({**menu, "profile": "vless-reality"}, self.root), path)
        self.assertEqual(render(menu, self.root, preview=True).name, "node-picker-preview.html")

    def test_presets_show_the_complete_bundle_and_keep_original_receipt_labels(self):
        old = {"key": "vless-reality", "label": "TCP + REALITY + Vision"}
        expected = "VLESS + TCP + REALITY + Vision"
        self.assertEqual(protocol_style(old, "VLESS")["combination"], expected)
        styled = protocol_style({**old, "title": "日常直连", "combination": expected}, "VLESS")
        self.assertEqual((styled["title"], styled["label"], styled["combination"]), ("日常直连", old["label"], expected))
        self.assertEqual(protocol_style({"key": "custom", "label": "定制方案"}, "定制方案")["combination"], "定制方案")

    def test_client_only_text_uses_the_offered_default_and_unknown_overrides_never_become_a_default(self):
        self.catalog["recommendedProfile"] = "vless-reality"
        menu = self.offer("presets")
        current = self.call("pick", menuId=menu["menuId"], choice=2)
        self.assertIsNone(current["selectedClient"])
        self.turn = "user-reply"
        incorrect = self.call("pick", menuId=menu["menuId"], choice=2, profileChoice="不存在的方案")
        self.assertEqual(incorrect["status"], "awaiting_choices")
        result = self.call("pick", menuId=menu["menuId"], choice=2)
        self.assertEqual((result["request"]["profile"], result["email"]), ("vless-reality", self.names[1]))

    def test_normal_stdin_bridge_returns_readable_fragment_and_keeps_native_fallback(self):
        helper = Path(__file__).resolve().parents[1] / "scripts" / "hy2_local.py"
        request = {"action": "offer", "workspace": str(self.root), "threadKey": self.thread, "turnKey": "ui-turn",
                   "request": {"region": "US", "family": "vless"}, "rows": [], "dialog": self.catalog,
                   "panel": "private-panel-marker", "target": "US", "styledCards": True}
        def send():
            raw = subprocess.check_output([sys.executable, "-B", "-X", "utf8", str(helper)],
                                          input=json.dumps(request), encoding="utf-8")
            return json.loads(raw)
        result = send()
        file = Path(result["visualPath"])
        self.assertTrue(file.is_absolute() and file.is_relative_to(self.root) and file.is_file())
        self.assertEqual(len(result["form"]["questions"]), 2)
        self.assertNotIn("private-panel-marker", file.read_text(encoding="utf-8"))
        request["styledCards"] = False
        native = send()
        self.assertNotIn("visualPath", native)
        self.assertEqual(native["form"], result["form"])
