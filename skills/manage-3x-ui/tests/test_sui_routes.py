from base64 import b64decode, urlsafe_b64encode
from copy import deepcopy
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import sui_routes as routes
import sui_route_receipt as receipt
from deploy_form import read_private, save_private
from mcp_panel import ConnectError
from named_nodes import Worker, XRAY_ROUTE_HEADING


class ExamplePanel:
    def __init__(self):
        self.receipt = {"name": "S-UI"}
        self.config = {"route": {"rules": [{"action": "sniff"}, {"protocol": "dns", "action": "hijack-dns"}]}}
        self.objects = {
            "inbounds": [{"id": 1, "type": "vless", "tag": "in-one", "listen_port": 2054, "enable": True}],
            "clients": [{"id": 1, "enable": True, "name": "fixture-credential", "desc": "Vision 2054", "inbounds": [1]}],
            "outbounds": [{"id": 1, "type": "direct", "tag": "direct"}],
        }
        self.writes = []
        self.test_ok = True

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def request(self, action, **kwargs):
        if action == "config":
            return {"config": deepcopy(self.config)}
        if action == "linkConvert":
            return {"type": "trojan", "tag": "Demo", "server": "proxy.example.test", "server_port": 443,
                    "password": "mock-secret"}
        if action == "status":
            return {"sbd": {"running": True, "stats": {"Uptime": 42}}}
        if action == "checkOutbound":
            return {"OK": self.test_ok, "Delay": 15}
        raise AssertionError(action)

    def rows(self, kind, identifier=None):
        rows = deepcopy(self.objects[kind])
        if identifier is None:
            return rows
        ids = {int(value) for value in str(identifier).split(",")}
        return [row for row in rows if row["id"] in ids]

    def save(self, kind, data, *, action="new"):
        self.writes.append((kind, action))
        if kind == "config":
            self.config = deepcopy(data)
        elif action == "del":
            self.objects[kind] = [row for row in self.objects[kind] if row["id"] != data]
        else:
            self.objects[kind].append({**data, "id": 2})


def seal(model, values, heading=routes.SUBMIT):
    public = serialization.load_der_public_key(b64decode(model["key"]))
    key = AESGCM.generate_key(bit_length=256)
    wrapped = public.encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                              algorithm=hashes.SHA256(), label=None))
    nonce = b"\0" * 12
    sealed = AESGCM(key).encrypt(nonce, json.dumps(values).encode(), model["id"].encode())
    lines = ".".join(urlsafe_b64encode(value).decode().rstrip("=") for value in (wrapped, nonce, sealed))
    return f'{heading} · {model["id"]}\nXUI1.{lines}'


class TestSuiRoutes(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.panel = ExamplePanel()
        self.deploy = "9" * 32
        (self.work / "3x-ui-deploy" / self.deploy).mkdir(parents=True)
        self.enterContext(patch.object(routes, "deployment", return_value={"name": "S-UI"}))
        self.session_factory=self.enterContext(patch.object(routes, "SuiSession", return_value=self.panel))
        self.enterContext(patch.object(routes, "wait_restart"))
        self.receipt_file = self.work / "receipt.html"
        self.receipt_file.touch()
        self.enterContext(patch.object(routes, "route_receipt", return_value=str(self.receipt_file)))

    def model(self, reply):
        text = Path(reply["visualPath"]).read_text(encoding="utf-8")
        self.assertNotIn("fixture-credential", text)
        self.assertNotIn("mock-secret", text)
        return json.loads(re.search(r'data-part="data">(.*?)</script>', text, re.S)[1])

    def preview(self, destination=None):
        model = self.model(routes.make_form(self.work, "chat", self.deploy))
        key = self.work / "s-ui-route-forms" / model["id"] / "key.bin"
        record = read_private(key)
        record["binding"].pop("heading")
        save_private(key, record)
        wire = seal(model, {"mode": "domain", "match": "suffix", "domains": ["example.test"], "user": 1,
                            "inbounds": [1], "destination": destination or {"index": 0}}, routes.PREVIEW)
        with self.assertRaisesRegex(ValueError, "表单版本"):
            routes.reply(self.work, "chat", wire.replace(routes.PREVIEW, routes.SUBMIT, 1))
        result = routes.reply(self.work, "chat", wire)
        self.assertEqual(result["status"], "awaiting_route_apply")
        self.assertEqual(self.panel.writes, [])
        return routes.APPLY + " · " + self.model(result)["id"]

    def test_encrypted_preview_then_apply_replays_without_a_second_write(self):
        confirm = self.preview()
        with self.assertRaisesRegex(ValueError, "原聊天"):
            routes.reply(self.work, "other", confirm)
        result = routes.reply(self.work, "chat", confirm)
        self.assertEqual(routes.reply(self.work, "chat", confirm), result)
        self.assertTrue(result["outboundTest"]["verified"])
        self.assertEqual(self.panel.writes, [("config", "edit")])
        self.assertEqual(self.panel.config["route"]["rules"][-1], {
            "action": "route", "domain": ["example.test"], "domain_suffix": [".example.test"],
            "auth_user": ["fixture-credential"], "inbound": ["in-one"], "outbound": "direct",
        })

    def test_new_card_submits_and_applies_once_even_if_same_fields_are_encrypted_twice(self):
        model = self.model(routes.make_form(self.work, "chat", self.deploy))
        self.session_factory.reset_mock()
        fields = {"mode": "user", "match": "exact", "domains": [], "user": 1, "inbounds": [],
                  "destination": {"index": 0}}
        first = routes.reply(self.work, "chat", seal(model, fields))
        second = routes.reply(self.work, "chat", seal(model, fields))
        self.assertEqual(first, second)
        self.assertEqual(first["status"], "route_applied")
        self.assertEqual(first["visualPath"], str(self.receipt_file))
        self.assertEqual(self.panel.writes, [("config", "edit")])
        self.session_factory.assert_called_once()
        self.assertEqual(self.panel.config["route"]["rules"][-1]["auth_user"], ["fixture-credential"])

    def test_recheck_reads_the_applied_plan_without_writing_a_rule(self):
        model=self.model(routes.make_form(self.work,"chat",self.deploy))
        original=routes.reply(self.work,"chat",seal(model,{"mode":"user","match":"exact","domains":[],
                                         "user":1,"inbounds":[1],"destination":{"index":0}}))
        plan_id=next(iter((self.work/"s-ui-route-plans").iterdir())).name
        with patch.object(routes,"test_outbound",wraps=routes.test_outbound) as outbound:
            checked=routes.reply(self.work,"chat",routes.RECHECK+" · "+plan_id)
        outbound.assert_called_once()
        self.assertEqual(checked["visualPath"],original["visualPath"])
        self.assertTrue(checked["reverified"])
        self.assertEqual(self.panel.writes,[("config","edit")])

    def test_failed_new_outbound_leaves_original_routes_and_outputs(self):
        confirm = self.preview({"link": "trojan://mock-secret@proxy.example.test:443", "name": "出口 A"})
        self.panel.test_ok = False
        with self.assertRaisesRegex(ValueError, "连通性测试未通过"):
            routes.reply(self.work, "chat", confirm)
        self.assertEqual(self.panel.writes, [("outbounds", "new"), ("outbounds", "del")])
        self.assertEqual(self.panel.objects["outbounds"][0]["tag"], "direct")
        self.assertEqual(len(self.panel.objects["outbounds"]), 1)
        self.assertEqual(len(self.panel.config["route"]["rules"]), 2)

    def test_conflicting_change_after_preview_never_overwrites_rules(self):
        confirm = self.preview()
        self.panel.config["route"]["final"] = "direct"
        with self.assertRaisesRegex(ValueError, "已变化"):
            routes.reply(self.work, "chat", confirm)
        self.assertEqual(self.panel.writes, [])

    def test_domain_exception_is_inserted_before_user_fallback_and_default(self):
        initial = {"route": {"rules": [{"action": "sniff"}, {"auth_user": ["u"], "outbound": "a"},
                                       {"outbound": "direct"}]}}
        updated, _ = routes.place_rule(initial, {"domain": ["example.test"], "action": "route", "outbound": "b"})
        self.assertEqual([row.get("outbound") for row in updated["route"]["rules"]], [None, "b", "a", "direct"])
        self.assertEqual(len(initial["route"]["rules"]), 3)


class RouteClientVerification(unittest.TestCase):
    def test_returned_receipt_and_machine_result_share_client_proofs(self):
        folder=Path(self.enterContext(tempfile.TemporaryDirectory()))
        panel=ExamplePanel()
        inbounds={1:panel.objects["inbounds"][0],
                  2:{"id":2,"tag":"in-two","type":"hysteria2","listen_port":2055,"enable":True}}
        clients={1:{**panel.objects["clients"][0],"inbounds":[1,2],
                     "links":[{"uri":str(i),"type":"local","remark":row["tag"]} for i,row in inbounds.items()],
                     "config":{"vless":{"uuid":"fixture"},"hysteria2":{"password":"fixture"}}}}
        rule={"auth_user":["fixture-credential"],"inbound":["in-two"],"outbound":"fixture-us"}
        plan={"rule":rule,"tag":"fixture-us","new":True,"after":{"route":{"rules":[rule]}},
              "result":{"configVerified":True,"outboundTest":{"delayMs":15}}}
        panel.host="example.test"
        panel.objects["tls"]=[]
        panel.objects["clients"]=list(clients.values())
        panel.objects["inbounds"]=list(inbounds.values())
        native=[{"tag":"fixture"}]

        def proof(session, inbound, *_, sources=None):
            self.assertIs(session,panel)
            self.assertIs(sources,native)
            return {"verified":True,"httpStatus":204,"country":"US" if inbound["id"]==2 else "HK"}

        with patch.object(panel,"request",return_value={"subURI":"https://example.test/sub/"}), \
                patch.object(panel,"rows",wraps=panel.rows) as rows, \
                patch.object(receipt,"verify_node",side_effect=proof) as relay, \
                patch.object(receipt,"subscription_sources",return_value=native) as export:
            path=receipt.receipt(folder,"test",plan,panel,(inbounds,clients,[]))
        export.assert_called_once()
        self.assertEqual(relay.call_count,2)
        self.assertEqual({call.args for call in rows.call_args_list},
                         {("clients","1"),("inbounds","1,2"),("tls",)})
        self.assertTrue(Path(path).is_file())
        self.assertTrue(plan["result"]["fullPathVerified"])
        self.assertEqual(plan["result"]["clientVerification"]["target"]["country"],"美国")
        self.assertEqual(plan["result"]["clientVerification"]["control"]["country"],"香港")


class TestXrayRouteCardEnvelope(unittest.TestCase):
    def test_form_reply_is_bound_to_the_original_thread_and_panel(self):
        with tempfile.TemporaryDirectory() as tmp:
            worker = Worker()
            worker.workspace = Path(tmp)
            form = worker.handle({"action": "xray_route_form", "data": {"thread": "original", "name": "fixture",
                                 "panel": "fixture-guid", "data": {"outbounds": [{"tag": "direct"}]}}})
            html = Path(form["visualPath"]).read_text(encoding="utf-8")
            model = json.loads(re.search(r'data-part="data">(.*?)</script>', html, re.S)[1])
            self.assertFalse(model["allowNewOutbound"])
            self.assertEqual(model["heading"], XRAY_ROUTE_HEADING)
            fields = {"mode": "user", "destination": {"index": 0}}
            wire = seal(model, fields, XRAY_ROUTE_HEADING)
            with self.assertRaisesRegex(ConnectError, "不属于当前聊天"):
                worker.handle({"action": "xray_route_open", "data": {"thread": "other", "wire": wire}})
            opened = worker.handle({"action": "xray_route_open", "data": {"thread": "original", "wire": wire}})
            self.assertEqual(opened["fields"], fields)
            self.assertEqual(opened["binding"]["panel"], "fixture-guid")


if __name__ == "__main__":
    unittest.main()
