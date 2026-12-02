import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import hy2_local as hy


class LocalHy2Tests(unittest.TestCase):
    def setUp(self):
        self.data = dict(links=["hysteria2://p%40ss@us.example:54443?alpn=h3&security=tls&sni=us.example#long-name"],
                         name="261202-HY2-US", region="US", port=54443, host="us.example", sni="us.example",
                         auth="p@ss", localTarget=False, client=None, publish=False)

    def test_selection_preserves_all_connection_bytes(self):
        before = self.data["links"][0].partition("#")[0]
        self.assertEqual(hy.selected(self.data), (before + "#261202-HY2-US\n").encode())

    def test_different_target_auth_sni_or_insecure_link_is_rejected(self):
        for old, new in [("@us.", "@other."), ("sni=us.", "sni=else."), ("54443","54444"), ("p%40ss","someone"),
                         ("#","&insecure=1#"), ("#","&pinSHA256=x#"), ("#","&sni=duplicate#")]:
            with self.subTest(new=new), self.assertRaises(hy.Diagnostic):
                hy.selected(dict(self.data, links=[self.data["links"][0].replace(old,new)]))

    def test_central_share_can_use_the_verified_dns_name(self):
        alternate = dict(self.data, host="192.0.2.1")
        with self.assertRaises(hy.Diagnostic):
            hy.selected(alternate)
        self.assertIn(b"@us.example:", hy.selected(dict(alternate, localTarget=True)))

    def test_operation_identity_is_stable_secrets_are_fresh_and_receipt_contains_no_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)
            request=dict(create=True,region="US",timeZone="Asia/Shanghai",turnKey="one-test-request")
            a,b=hy.prepare(request,path),hy.prepare(request,path)
            self.assertEqual(a["email"],b["email"])
            self.assertNotEqual(a["auth"],b["auth"])
            self.assertNotEqual(a["id"],b["id"])
            self.assertFalse(a["claimed"])
            with patch.object(hy.socket,"create_connection"), patch.object(hy.ssl,"create_default_context"):
                hy.preflight(dict(claim=a["key"],host="test.example",webPort=443,sni="test.example"),path)
                with self.assertRaises(hy.Diagnostic):
                    hy.preflight(dict(claim=a["key"],host="test.example",webPort=443,sni="test.example"),path)
            self.assertTrue(hy.prepare(request,path)["claimed"])
            self.assertEqual(hy.claim_path(path,a["key"]).read_text(),'{"save":"reserved"}\n')

    def test_readonly_delivery_checks_existing_bytes_and_never_writes_or_echoes_share(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)
            with patch.object(hy,"probe",return_value={"verified":True,"httpStatus":204,"country":"US"}):
                first=hy.deliver(self.data,path)
                self.assertFalse(first["fileChecked"])
                self.assertNotIn("uri",first)
                self.assertEqual(list(path.iterdir()),[])
                created=hy.deliver(dict(self.data,publish=True),path)
                self.assertTrue(created["fileChecked"])
                readonly=hy.deliver(self.data,path)
                self.assertTrue(readonly["fileChecked"])
                link=path/"outputs"/(self.data["name"]+".txt")
                link.write_text("different\n")
                with self.assertRaises(hy.Diagnostic):
                    hy.deliver(self.data,path)

    def test_failure_returns_only_diagnostics(self):
        with patch.object(sys,"stdin",io.StringIO('{"action":"unexpected","workspace":"do-not-print"}')):
            with redirect_stdout(io.StringIO()) as output:
                hy.main()
            self.assertNotIn("do-not-print",output.getvalue())
            self.assertIn("error",output.getvalue())


if __name__ == "__main__":
    unittest.main()
