import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

scripts = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(scripts))
from node_receipt import render


def model(file):
    markup = Path(file).read_text(encoding="utf-8")
    block = re.search(r'<script type="application/json" data-part="receipt">(.*?)</script>', markup, re.DOTALL)
    return markup, json.loads(block.group(1))


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.info = {"name":"样例-TJ-HK","protocol":"Trojan + WS + TLS","region":"HK","account":"样例手机",
                     "id":7,"port":4443,"created":True}
        self.uri = "trojan://example%20token@node.example:4443?path=%2Ftest&security=tls#%E9%A6%99"
        self.sub = "https://sub.example/sub/example?v=1&client=a"
        self.clash = "https://sub.example/clash/example"
        self.proof = {"uri":self.uri,"verified":True,"country":"HK","httpStatus":204,"subscriptions":{
            "sub":{"url":self.sub,"verified":True},"clash":{"url":self.clash,"verified":True}}}

    def test_card_preserves_all_three_values_and_only_includes_necessary_fields(self):
        self.info.update(account="sample </script><script>never()</script>", panel="private-host-marker")
        self.proof.update(secret="private-token-marker", otherClients=[{"url":"private-other-client-marker"}])
        file = render(self.info,self.proof,self.folder)
        markup, data = model(file)
        self.assertEqual([item["value"] for item in data["links"]], [self.uri,self.sub,self.clash])
        self.assertEqual((data["country"],data["http"],data["verified"]), ("香港",204,True))
        self.assertEqual(data["client"],self.info["account"])
        for hidden in (self.info["account"],"private-host-marker","private-token-marker","private-other-client-marker"):
            self.assertNotIn(hidden,markup)
        self.assertEqual(render(self.info,self.proof,self.folder),file)
        self.assertNotEqual(render({**self.info,"account":"工作设备"},self.proof,self.folder),file)

    def test_unavailable_and_unverified_links_have_independent_states(self):
        proof = {"subscriptions":{"sub":{"url":self.sub,"verified":False,"httpStatus":403},
                                  "clash":{"verified":False,"diagnostic":"面板未启用该订阅格式"}}}
        _, data = model(render({**self.info,"created":False,"clientStatus":"已停用"},proof,self.folder))
        self.assertFalse(data["verified"])
        self.assertEqual([(r["value"],r["state"]) for r in data["links"]],
                         [(None,"已停用"),(self.sub,"HTTP 403"),(None,"未启用")])
        self.assertEqual(data["operation"],"已回读")

    def test_invalid_node_format_requests_native_delivery(self):
        for uri in ("javascript:alert(1)", self.uri+"\nmore"):
            with self.subTest(uri=uri), self.assertRaises(ValueError):
                render(self.info,{**self.proof,"uri":uri},self.folder)

    def test_cli_and_bridge_use_workspace_receipts_and_preserve_links_on_card_failure(self):
        def invoke(script,data):
            raw = subprocess.check_output([sys.executable,"-B","-X","utf8",str(scripts/script)],
                                          input=json.dumps(data),encoding="utf-8",cwd=self.folder)
            return json.loads(raw)
        explicit = invoke("node_receipt.py",{"receipt":self.info,"result":self.proof})
        location = self.folder/"work"/"3x-ui-requests"/"receipts"
        self.assertEqual(Path(explicit["receiptPath"]).parent,location)
        self.assertEqual(model(explicit["receiptPath"])[1]["links"][0]["value"],self.uri)
        request = {"workspace":str(self.folder),"action":"inactive_delivery","styledCards":True,
                   "receipt":{**self.info,"clientStatus":"已停用"},
                   "subscriptions":{"subEnable":True,"subURI":"https://sub.example/sub/"}, "subId":"example"}
        response = invoke("hy2_local.py",request)
        self.assertEqual(model(response["receiptPath"])[1]["links"][1]["value"],"https://sub.example/sub/example")
        fallback = invoke("hy2_local.py",{**request,"receipt":{"bad":"record"}})
        self.assertTrue(fallback["receiptFallback"])
        self.assertEqual(fallback["subscriptions"],response["subscriptions"])
        raw = invoke("hy2_local.py",{**request,"styledCards":False})
        self.assertNotIn("receiptPath",raw)
