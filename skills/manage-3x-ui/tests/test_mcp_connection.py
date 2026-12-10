import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import deploy_form
import mcp_onboard as onboard
import mcp_registry as registry
import panel_deploy
from mcp_panel import ConnectError,EndpointHidden,TemporaryConnectError,TokenRejected,endpoint_id,panel_base
from test_panel_deploy import DeployTests as _DeployWire,fields
wire_for=_DeployWire.wire
del _DeployWire


class ConnectTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.profile=self.root/"profile"
        self.enterContext(patch.dict(os.environ,CODEX_HOME=str(self.profile)))
        self.base="https://panel.example/entry/"
        self.identity=endpoint_id(self.base)
        self.configs={"3x-ui":{"command":"other"}}
        self.enterContext(patch.object(registry,"entries",return_value=self.configs))
        self.panel=self.enterContext(patch.object(registry,"WebPanel")).return_value
        self.panel.tokens.return_value=[]
        self.panel.create_token.side_effect=lambda name:{"id":5,"token":"synthetic-api-token-only"}
        self.app=self.enterContext(patch.object(registry,"CodexConfig")).return_value.__enter__.return_value
        self.app.inventory.return_value=44
        def register(alias,identity):
            self.configs[alias]=registry.descriptor(identity)
        self.app.register.side_effect=register
        self.verified={"toolCount":44,"panelVersion":"3.12.0","xrayState":"running","xrayVersion":"26.11.9"}
        self.proof=self.enterContext(patch.object(registry,"proof",side_effect=lambda record:dict(self.verified)))

    def attach(self,**kw):
        return registry.attach(self.base,"admin","fixture-admin-password",**kw)

    def record(self):
        return deploy_form.read_private(registry.vault()/(self.identity+".bin"))

    def test_no_duplicate_on_retry_after_config_failure(self):
        write=self.app.register.side_effect
        self.app.register.side_effect=ConnectError("本机配置已变化。")
        with self.assertRaises(ConnectError):
            self.attach(label="Lab")
        self.app.register.side_effect=write
        result=self.attach(label="Lab")
        self.assertEqual(result["alias"],"3x-ui-lab")
        self.assertTrue(result["reused"])
        self.assertEqual(self.configs["3x-ui"],{"command":"other"})
        self.panel.create_token.assert_called_once()
        self.panel.login.assert_called_once()
        receipt=onboard.result_card(self.root,"fixture",result)
        public=json.dumps(self.configs)+Path(receipt["receiptPath"]).read_text(encoding="utf-8")
        for secret in ("synthetic-api-token-only",self.base,"fixture-admin-password"):
            self.assertNotIn(secret,public)
        self.assertNotIn("fixture-admin-password",json.dumps(self.record()))

    def test_prepared_install_still_proves_the_native_token(self):
        self.assertEqual(self.attach(native_enabled=True)["codexTools"],44)
        self.panel.login.assert_called_once()
        self.panel.enable_mcp.assert_not_called()
        self.panel.create_token.assert_called_once()
        self.panel.close.assert_called_once()
        self.proof.assert_called_once()
        # Codex starts a standalone archive, which must contain its own HTTPS transport.
        finished=subprocess.run([sys.executable,"-B","-E",str(registry.bridge_path()),"serve",self.identity],
                                input=b"",capture_output=True,timeout=8)
        self.assertEqual(finished.returncode,0,finished.stderr.decode(errors="replace"))

    def test_automatic_retry_is_bounded_and_preserves_prepared_fallback(self):
        token="a"*32
        folder=self.root/token
        folder.mkdir()
        path=folder/"result.bin"
        panel={"kind":"created","url":self.base,"public":True,"mcpPrepared":True,
               "admin":"fixture","password":"fixture-only","autoMcpPending":True}
        for failure,expected in ((TemporaryConnectError("transient"),[True,True]),
                                 (EndpointHidden("hidden"),[True,False]),(ConnectError("auth"),[True])):
            with self.subTest(failure=failure):
                deploy_form.save_private(path,panel)
                with patch.object(onboard,"attach",side_effect=[failure,{"alias":"fixture"}]) as attach:
                    onboard.attach_deployment(self.root,token,automatic=True)
                saved=deploy_form.read_private(path)
                self.assertEqual([call.kwargs.get("native_enabled",False) for call in attach.call_args_list],expected)
                self.assertEqual(saved.get("mcp")=={"alias":"fixture"},len(expected)==2)
                self.assertIn("mcpEnrollment",saved["timingsMs"])
                self.assertNotIn("autoMcpPending",saved)

    def test_normalized_namespace_collision_precedes_remote_writes(self):
        self.configs["alias_a"]={"command":"another"}
        with self.assertRaises(ConnectError):
            self.attach(requested="alias-a")
        self.panel.login.assert_not_called()

    def test_remembered_admin_login_is_private_and_authenticates_once(self):
        result=self.attach(remember=True,otp="123456")
        self.assertTrue(result["loginSaved"])
        self.panel.login.assert_called_once_with("admin","fixture-admin-password","123456")
        login=deploy_form.read_private(registry.vault()/"panel-logins"/(self.identity+".bin"))
        self.assertEqual(login,{"admin":"admin","password":"fixture-admin-password"})
        self.assertNotIn("fixture-admin-password",json.dumps(self.record()))
        self.assertNotIn("fixture-admin-password",json.dumps(result))

    def test_existing_direct_endpoint_is_reused(self):
        self.configs["legacy"]={"url":self.base+"panel/api/mcp"}
        with patch.object(registry,"legacy_proof",return_value=self.verified.copy()):
            self.assertEqual(self.attach()["alias"],"legacy")
        self.panel.login.assert_not_called()
        self.app.register.assert_not_called()

    def test_orphan_issued_before_crash_only_its_exact_row_is_removed(self):
        path=registry.vault()/(self.identity+".bin")
        deploy_form.save_private(path,{"alias":"trial","base":self.base,"label":"reserved-label","issuing":True})
        self.panel.tokens.return_value=[{"id":1,"scope":"admin","name":"unrelated"},{"id":7,"scope":"admin","name":"reserved-label"}]
        self.attach()
        self.panel.remove_lost_token.assert_called_once_with(7)

    def test_disabled_mcp_reuses_token_after_admin_reenables(self):
        self.attach()
        self.proof.side_effect=[EndpointHidden("HTTP 404"),dict(self.verified)]
        self.assertTrue(self.attach()["reused"])
        self.assertEqual(self.panel.login.call_count,2)
        self.panel.create_token.assert_called_once()

    def test_transient_failure_never_rotates_token(self):
        self.attach()
        self.proof.side_effect=ConnectError("网络不可用")
        with self.assertRaises(ConnectError):
            self.attach()
        self.panel.login.assert_called_once()
        self.panel.create_token.assert_called_once()

    def test_revoked_token_needs_login_and_can_be_replaced(self):
        self.attach()
        old=self.record()["label"]
        self.proof.side_effect=TokenRejected("HTTP 401")
        with self.assertRaises(registry.NeedLogin):
            registry.attach(self.base)
        self.proof.side_effect=[TokenRejected("HTTP 401"),TokenRejected("HTTP 401"),dict(self.verified)]
        self.assertFalse(self.attach()["reused"])
        self.assertNotEqual(self.record()["label"],old)
        self.panel.remove_lost_token.assert_not_called()
        self.assertEqual(self.panel.create_token.call_count,2)

    def test_rejects_nonhttps_credentials_and_path_traversal(self):
        self.assertEqual(panel_base("https://EXAMPLE.test:443/test"),"https://example.test/test/")
        for url in ["http://x.test","https://x:y@x.test/","https://x.test/a/%2E%2E","https://x.test/a%2Fb","https://x.test/?s=1"]:
            with self.subTest(url=url),self.assertRaises(ConnectError):
                panel_base(url)

    def test_named_tool_is_scoped_to_registered_server_and_advertised_schema(self):
        from unittest.mock import call
        with patch.object(onboard,"named_entry") as lookup,patch.object(onboard,"CodexConfig") as api:
            client=api.return_value.__enter__.return_value
            client.call.side_effect=[{"thread":{"id":"ephemeral"}},{"content":[]}]
            client.tool_map.return_value={"list_inbounds":{}}
            self.assertEqual(onboard.call_named("office","list_inbounds",{}),{"content":[]})
            lookup.assert_called_once_with("office")
            client.tool_map.assert_called_once_with("office","ephemeral")
            self.assertEqual(client.call.call_args,call("mcpServer/tool/call",{"server":"office","threadId":"ephemeral","tool":"list_inbounds","arguments":{}},120))
            client.call.reset_mock(side_effect=True)
            client.call.return_value={"thread":{"id":"ephemeral"}}
            with self.assertRaises(ConnectError):
                onboard.call_named("office","unavailable_tool",{})
            self.assertEqual(client.call.call_count,1)

    def test_bound_form_cannot_register_a_different_panel(self):
        form=onboard.existing_form(self.root,base=self.base,deployment="a"*32)
        model=json.loads(Path(form["visualPath"]).read_text(encoding="utf-8").split("data-model>",1)[1].split("</script>",1)[0])
        payload={"user":"user","password":"fake","otp":"","alias":"","base":"https://different.test/"}
        wire=wire_for(model,payload).replace("部署 3X-UI","接入 3X-UI MCP",1)
        with patch.object(onboard,"attach") as attach:
            with self.assertRaisesRegex(ConnectError,"不一致"):
                onboard.submit_existing(self.root,wire)
            with self.assertRaises(ValueError):
                deploy_form.split_wire(wire)
            attach.assert_not_called()

    def test_retry_card_keeps_selected_alias_and_clears_credentials(self):
        first=onboard.existing_form(self.root)
        def model_of(card):
            return json.loads(Path(card["visualPath"]).read_text(encoding="utf-8").split("data-model>",1)[1].split("</script>",1)[0])
        payload={"base":self.base,"alias":"office","user":"fake-user","password":"bad-password","otp":"012345"}
        wire=wire_for(model_of(first),payload).replace("部署 3X-UI","接入 3X-UI MCP",1)
        with patch.object(onboard,"attach",side_effect=ConnectError("登录被拒绝。")):
            retry=model_of(onboard.submit_existing(self.root,wire))
        self.assertEqual((retry["alias"],retry["base"]),("office",self.base))
        for key in ("user","password","otp"):
            self.assertNotIn(payload[key],json.dumps(retry))

    def test_deploy_opt_in_and_replay_register_once_opt_out_never(self):
        for choice in (False,True):
            form=deploy_form.new_form(self.root,self.root)
            model=json.loads(Path(form["visualPath"]).read_text(encoding="utf-8").split("data-model>",1)[1].split("</script>",1)[0])
            wire=wire_for(model,fields(autoMcp=choice))
            info={"kind":"created","running":True,"port":8443,"cert":"cert","path":"/entry/"}
            ready=dict(self.verified,alias="trial",managed=True,codexTools=44)
            with patch.object(onboard,"attach",return_value=ready) as attach,patch.object(panel_deploy,"remote",return_value=info),patch.object(panel_deploy,"public_https",return_value={"public":True,"https":True}):
                panel_deploy.process(self.root,"submit",wire)
                panel_deploy.process(self.root,"submit",wire)
            self.assertEqual(attach.call_count,int(choice))
            saved=deploy_form.read_private(self.root/model["id"]/"result.bin")
            self.assertNotIn("autoMcpPending",saved)
            self.assertEqual("mcp" in saved,choice)
