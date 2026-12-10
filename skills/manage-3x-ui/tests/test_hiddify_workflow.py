import ast
import base64
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs

import yaml

from test_extra_panel_deploy import fields
import test_extra_panel_deploy as deploy_tests
import deploy_extra_remote as worker
import hiddify_nodes as nodes
from hiddify_client import HiddifyResponse, HiddifySession
import panel_deploy as deploy


ADMIN_UUID = "8efc383a-8cce-47b9-aaf0-a449b2c32d6d"
USER_UUID = "50c7cd43-cad9-46ea-bf0a-500ded312d19"
ADMIN_URL = f"https://8.8.8.8/private/{ADMIN_UUID}/"
PASSWORD = "Fixture2026!Pass"


class HiddifyConfiguration(unittest.TestCase):
    setUp=deploy_tests.PanelCards.setUp
    form=deploy_tests.PanelCards.form
    wire=staticmethod(deploy_tests.PanelCards.wire)

    def test_first_setup_uses_encrypted_form_and_private_receipt(self):
        card=self.form("hiddify")
        config={"language":"zh","vless":True,"hysteria2":True}
        wire=self.wire(card,fields("hiddify",password=PASSWORD,hiddifySetup=config,domain=""))
        info={"kind":"created","running":True,"version":"v14.2.0","leaf":"fixture-leaf","setupApplied":True,
              "localHttps":True,"certificateIdentity":"8.8.8.8","panelLinks":[ADMIN_URL],"hiddifyUdpPort":19443}
        with patch.object(deploy,"remote",return_value=info) as remote, patch("hiddify_client.HiddifySession") as client:
            client.return_value.tls_verified=True
            client.return_value.public_status=200
            client.return_value.api.side_effect=lambda endpoint: (
                {"needs_setup":False} if endpoint=="quick-setup/" else
                {"udp":{"19443":"hysteria-quic-hc","29658":"hysteria2-quic-hc"}}
            )
            result=deploy.process(self.state,"submit",wire)
        self.assertEqual(remote.call_args.args[0]["hiddifySetup"],config)
        self.assertTrue(result["setupVerified"])
        self.assertTrue(result["adminLoginVerified"])
        self.assertEqual(result["hiddifyUdpPort"],29658)
        self.assertNotIn(PASSWORD,Path(result["visualPath"]).read_text("utf-8"))
        self.assertNotIn(ADMIN_UUID,Path(result["visualPath"]).read_text("utf-8"))

    def test_weak_password_rejected_before_contacting_vps(self):
        card=self.form("hiddify")
        wire=self.wire(card,fields("hiddify",password="Hiddify123",hiddifySetup={"language":"zh","vless":True,"hysteria2":True}))
        with patch.object(deploy,"remote") as remote:
            with self.assertRaises(ValueError):
                deploy.process(self.state,"submit",wire)
        remote.assert_not_called()

    def test_public_admin_recovery_retries_gateway_errors_only(self):
        for status, attempts in ((502,2),(503,2),(401,1)):
            with self.subTest(status=status):
                result={"kind":"created","url":ADMIN_URL,"expectedIp":"8.8.8.8","password":PASSWORD}
                first=Mock(tls_verified=True,public_status=status)
                first.login.side_effect=HiddifyResponse(status)
                healthy=Mock(tls_verified=True,public_status=200)
                healthy.api.side_effect={"quick-setup/":{"needs_setup":False},"all-public-port/":{"udp":{}}}.__getitem__
                with patch("hiddify_client.HiddifySession",side_effect=[first,healthy]) as construct,\
                        patch("hiddify_client.default_subscriptions",return_value={"sub":"fixture"}) as exports,\
                        patch.object(deploy,"sleep"):
                    deploy.verify_hiddify_setup(result,"fixture-sha256")
                self.assertEqual(construct.call_count,attempts)
                self.assertEqual(result["adminLoginVerified"],attempts==2)
                self.assertEqual(result["setupVerified"],attempts==2)
                self.assertEqual(exports.call_count,attempts-1)
                first.close.assert_called_once()

    def test_initial_setup_shares_identity_apply_and_keeps_password_out_of_marker(self):
        captured=[]

        def shell(args, timeout, *, data, ok):
            payload=ast.parse(data).body[0].value.args[0]
            captured.append(ast.parse(ast.literal_eval(payload)))
            return SimpleNamespace(returncode=0,stdout=b">>> CODEX_HIDDIFY_IDENTITY_CONFIGURED 19443\n")

        request={"ip":"8.8.8.8","password":PASSWORD,
                 "hiddifySetup":{"language":"zh","vless":True,"hysteria2":True}}
        record={"tlsIdentity":"8.8.8.8"}
        status={"running":True,"localHttps":True,"version":"v14.2.0","panelLinks":[ADMIN_URL]}
        with TemporaryDirectory() as root, patch.object(worker,"hiddify_cli",side_effect=shell), \
                patch.object(worker.core,"run",return_value=SimpleNamespace(returncode=0)) as run, \
                patch.object(worker,"hiddify_managed_status",return_value=(status,True)):
            marker=Path(root)/"operation.json"
            self.assertTrue(worker.finish_hiddify_tls(request,record,marker)["setupApplied"])
            self.assertEqual(worker.finish_hiddify_tls(request,record,marker)["hiddifyUdpPort"],19443)
            self.assertNotIn(PASSWORD,marker.read_text())
            run.assert_called_once()
        self.assertEqual(len(captured),1)

    def test_receipt_recovers_only_when_rendered_settings_and_owner_match(self):
        request={"ip":"8.8.8.8","password":PASSWORD,
                 "hiddifySetup":{"language":"zh","vless":True,"hysteria2":True}}
        status={"running":True,"localHttps":True,"version":"v14.2.0","panelLinks":[ADMIN_URL]}
        with TemporaryDirectory() as root, patch.object(worker,"hiddify_managed_status",return_value=(status,True)), \
                patch.object(worker,"hiddify_cli",return_value=SimpleNamespace(stdout=b">>> CODEX_HIDDIFY_SETUP_PRESENT\n")), \
                patch.object(worker,"configure_hiddify_identity",side_effect=worker.core.Fault("HIDDIFY_APPLY")) as configure:
            folder=Path(root)
            (folder/"data").mkdir()
            current=folder/"data/current.json"
            marker=folder/"operation.json"
            settings={"first_setup":False,"lang":"zh","admin_lang":"zh","vless_enable":True,"hysteria_enable":False,"hysteria_port":"19443"}
            with patch.object(worker,"HIDDIFY",folder):
                current.write_text(json.dumps({"chconfigs":{"0":settings}}))
                with self.assertRaises(worker.core.Fault):
                    worker.finish_hiddify_tls(request,{"tlsIdentity":"8.8.8.8"},marker)
                self.assertFalse(marker.exists())
                settings["hysteria_enable"]=True
                current.write_text(json.dumps({"chconfigs":{"0":settings}}))
                result=worker.finish_hiddify_tls(request,{"tlsIdentity":"8.8.8.8"},marker)
                self.assertTrue(result["setupApplied"])
            configure.assert_called_once()

    def test_first_render_certificate_retry_skips_full_apply(self):
        request={"ip":"8.8.8.8","password":PASSWORD,
                 "hiddifySetup":{"language":"zh","vless":True,"hysteria2":True}}
        pending={"running":True,"localHttps":False,"version":"v14.2.0","panelLinks":[ADMIN_URL]}
        ready={**pending,"localHttps":True}
        with TemporaryDirectory() as root, \
                patch.object(worker,"hiddify_managed_status",side_effect=[(pending,True),(ready,True)]), \
                patch.object(worker,"confirmed_hiddify_setup",side_effect=[None,19443]), \
                patch.object(worker,"write_hiddify_settings") as settings, \
                patch.object(worker,"hiddify_cli") as cli, patch.object(worker,"configure_hiddify_identity") as full:
            record={"tlsIdentity":"8.8.8.8","settingsBeforeRender":True}
            result=worker.finish_hiddify_tls(request,record,Path(root)/"operation.json")
        self.assertTrue(result["localHttps"])
        self.assertTrue(record["setupApplied"])
        settings.assert_called_once_with(request,"8.8.8.8")
        cli.assert_called_once_with(["issue-certificates","--timeout","120"],150,ok=False)
        full.assert_not_called()

    def test_service_timing_only_exports_known_names_and_never_raw_output(self):
        output=(b"}=======services/warp (took 83s)===\n"
                b"}=======services/haproxy (took 4s)===\n"
                b"}=======services/warp (took 2s)===\n"
                b"}=======services/private-token (took 100s)===\n"
                b'These steps reported an error: Warp\nignored private value\n')
        self.assertEqual(worker.hiddify_steps(output),({"WARP":83,"HAProxy":4},True))

    def test_wheel_uses_checksum_and_leaves_stock_install_available(self):
        import hashlib
        with TemporaryDirectory() as root:
            folder=Path(root)
            wheel=folder/worker.HIDDIFY_WHEEL_FILE
            wheel.write_bytes(b"test wheel")
            with patch.object(worker.core,"run",return_value=SimpleNamespace(returncode=0)) as fetch:
                self.assertIsNone(worker.stage_hiddify_wheel(folder))
                with patch.object(worker,"HIDDIFY_WHEEL_SHA256",hashlib.sha256(wheel.read_bytes()).hexdigest()):
                    self.assertEqual(worker.stage_hiddify_wheel(folder),wheel)
            self.assertIn(worker.HIDDIFY_WHEEL_URL,fetch.call_args.args[0])

class HiddifyLoginAndNodes(unittest.TestCase):
    def test_password_login_requires_same_origin_and_exact_owner(self):
        session=HiddifySession(ADMIN_URL,"8.8.8.8")
        html=b'<form id="login-form" method="post"><input name="csrf_token" value="fixture-token"></form>'
        with patch.object(session,"request",side_effect=[(302,"/private/?force=1",b""),(200,None,html),
                (302,"/private/admin/v2/",b""),
                (200,None,b'{"mode":"super_admin","uuid":"'+ADMIN_UUID.encode()+b'"}')]) as request:
            session.login(PASSWORD)
        self.assertEqual(request.call_args_list[2].args,("POST","/private/?force=1"))
        self.assertEqual(parse_qs(request.call_args_list[2].kwargs["data"].decode())["password"],[PASSWORD])
        with patch.object(session,"request",return_value=(302,"https://example.org/private/",b"")) as request:
            with self.assertRaises(ValueError):
                session.login(PASSWORD)
        self.assertEqual(request.call_count,1)

    def test_protocol_apply_stays_panel_wide_and_only_when_selected(self):
        session=Mock()
        session.api.return_value={"items":[{"key":"hysteria_enable","enabled":False,"apply_mode":"apply_config"}]}
        with self.assertRaises(ValueError):
            nodes.finish_protocol_apply(session,"hysteria_enable",{"enable":False},Mock())
        self.assertEqual(session.api.call_count,1)
        session.api.side_effect=[session.api.return_value,{},{"log":"0-install.log","started":1.0},
                                 {"finished":True},{"running":[]}]
        plan={"enable":True}
        nodes.finish_protocol_apply(session,"hysteria_enable",plan,Mock())
        self.assertFalse(plan["applyPending"])
        self.assertEqual(session.api.call_args_list[-4].kwargs["payload"],{"values":{"hysteria_enable":True}})

    def test_selects_native_protocol_and_verifies_both_subscriptions(self):
        samples={
            "vless":(f"vless://{USER_UUID}@8.8.8.8:443/?hiddify=1&security=tls&type=tcp&encryption=none#test",
                     {"type":"vless","server":"8.8.8.8","port":443,"uuid":USER_UUID,"tls":True}),
            "hysteria2":(f"hy2://{USER_UUID}@8.8.8.8:19443/?sni=8.8.8.8&obfs=salamander&obfs-password=fixture#test",
                         {"type":"hysteria2","server":"8.8.8.8","port":19443,"password":USER_UUID,"sni":"8.8.8.8",
                          "obfs":"salamander","obfs-password":"fixture"}),
        }
        for family,(link,clash) in samples.items():
            session=HiddifySession(ADMIN_URL,"8.8.8.8")
            plan={"family":family,"uuid":USER_UUID}
            sub=base64.b64encode(link.encode())
            with self.subTest(family=family), patch.object(session,"request",side_effect=lambda _,path,**kw:
                        (200,None,sub if path.endswith("sub64/") else yaml.safe_dump({"proxies":[clash]}).encode())), \
                    patch.object(nodes.shutil,"which",return_value="fixture-tool"), \
                    patch.object(nodes,"relay",return_value={"verified":True,"httpStatus":204}) as relay:
                result=nodes.deliver(session,"/user/"+USER_UUID+"/",plan,Path("."))
                self.assertEqual(result["uri"],link)
                self.assertTrue(result["verified"])
                self.assertTrue(all(row["verified"] for row in result["subscriptions"].values()))
                self.assertEqual(relay.call_args.args[2]["type"],family)

    def test_replay_reads_same_user_once_and_does_not_create_again(self):
        plan={"uuid":USER_UUID,"name":"代理用户","quota":100,"days":30}
        row={"uuid":USER_UUID,"name":plan["name"],"enable":True,"usage_limit_GB":100,"package_days":30}
        session=Mock()
        from hiddify_client import HiddifyResponse
        session.api.side_effect=[HiddifyResponse(404),{},{"user":row},{"user":row}]
        nodes.create_user(session,plan)
        nodes.create_user(session,plan)
        self.assertEqual([c.kwargs.get("method") for c in session.api.call_args_list].count("POST"),1)


if __name__=="__main__":
    unittest.main()
