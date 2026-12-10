import base64
import hashlib
import io
import json
import os
import shlex
import sqlite3
from contextlib import closing
from email.message import Message
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from threading import Event
from unittest.mock import Mock, patch

import bcrypt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import deploy_extra_remote as worker
import deploy_form as form
import panel_deploy as deploy
from mcp_onboard import attach_deployment
from mcp_panel import ConnectError
from hiddify_client import HiddifySession


UUID="a1b2c3d4-4321-4abc-9abc-123456789abc"
PATH=f"/panel-token/{UUID}/"


def fields(panel, **changes):
    base=dict(name="测试 VPS",ip="8.8.8.8",domain="panel.example.com",sshUser="root",sshPort=22,auth="password",
              sshPassword="ssh-test-password",keyPath="",panelPort=8443,admin="owner",password="my-fixture-password",ufw=False)
    if panel=="hiddify":
        base.update(panelPort=443,admin="",password="",freshServer=True)
    return {**base,**changes}


class PanelCards(unittest.TestCase):
    def setUp(self):
        self.state=Path(self.enterContext(tempfile.TemporaryDirectory()))

    def form(self,panel):
        source=Path(form.panel_form(self.state,self.state,panel)["visualPath"]).read_text(encoding="utf-8")
        return json.loads(source.split("data-model>",1)[1].split("</script>",1)[0])

    @staticmethod
    def wire(model,data,panel=None):
        key=AESGCM.generate_key(bit_length=256)
        pub=serialization.load_der_public_key(base64.b64decode(model["key"]))
        boxed=pub.encrypt(key,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
        iv=os.urandom(12)
        cipher=AESGCM(key).encrypt(iv,json.dumps(data).encode(),model["id"].encode())
        chunks=".".join(base64.urlsafe_b64encode(x).decode().rstrip("=") for x in (boxed,iv,cipher))
        return f'部署 {form.PANELS[panel or model["panel"]][0]} · {model["id"]}\nXUI1.{chunks}'

    def test_cross_panel_heading_cannot_repurpose_form(self):
        for panel, other in (("hiddify","s-ui"),("s-ui","hiddify"),("3x-ui","s-ui")):
            card=self.form(panel)
            token=card["id"]
            with self.subTest(panel=panel), patch.object(deploy,"remote") as remote:
                submitted=self.wire(card,fields(other),other)
                with self.assertRaisesRegex(ValueError,"类型.*不一致"):
                    deploy.process(self.state,"submit",submitted)
                remote.assert_not_called()
                self.assertFalse((self.state/token/"request.bin").exists())

    def test_hiddify_requires_fixed_port_and_fresh_confirmation(self):
        card=self.form("hiddify")
        bad=[{"domain":"a"*60+".example.com"},{"freshServer":False},{"panelPort":8443},{"sshPort":443},
             {"password":"secret"},{"admin":"owner"},{"autoMcp":True},{"ufw":True}]
        for changes in bad:
            with self.subTest(changes=changes), patch.object(deploy,"remote") as remote:
                with self.assertRaises(ValueError):
                    deploy.process(self.state,"submit",self.wire(card,fields("hiddify",**changes)))
                remote.assert_not_called()

    def test_hiddify_form_accepts_a_domain_bare_ipv4_and_bare_ipv6(self):
        for ip,domain in (("8.8.8.8","panel.example.com"),("8.8.8.8",""),("2606:4700::1111","")):
            with self.subTest(ip=ip,domain=domain):
                card=self.form("hiddify")
                token,parts=form.split_wire(self.wire(card,fields("hiddify",ip=ip,domain=domain)),
                                            heading="部署 Hiddify Manager")
                values=form.open_form(self.state/token,token,parts,panel="hiddify")
                self.assertEqual((values["ip"],values["domain"],values["panelPort"]),(ip,domain,443))

    def test_sui_password_policy_and_legacy_configuration_not_reused(self):
        card=self.form("s-ui")
        for changes in ({"password":"admin"},{"dualSubscriptions":True},{"panelPort":80}):
            with self.subTest(changes=changes),patch.object(deploy,"remote") as remote:
                with self.assertRaises(ValueError):
                    deploy.process(self.state,"submit",self.wire(card,fields("s-ui",**changes)))
                remote.assert_not_called()

    def test_sui_submit_validates_login_once_and_returns_only_status_metadata(self):
        card=self.form("s-ui")
        request=fields("s-ui")
        info={"kind":"created","running":True,"version":worker.SUI_VERSION,"port":8443,
              "localHttps":True,"renewal":True,"path":"/fixture/","cert":"/ssl/cert","key":"/ssl/key",
              "timingsMs":{"certificate":100,"package":50}}
        wire=self.wire(card,request)
        with patch.object(deploy,"remote",return_value=info) as remote, \
                patch.object(deploy,"public_https",return_value={"public":True,"https":True,"http":200}), \
                patch.object(deploy,"sui_admin_verified",return_value=True) as admin:
            first=deploy.process(self.state,"submit",wire)
            self.assertEqual(deploy.process(self.state,"submit",wire),first)
        remote.assert_called_once()
        admin.assert_called_once()
        self.assertTrue(first["adminLoginVerified"])
        self.assertEqual(first["timingsMs"]["package"],50)
        self.assertNotIn(request["password"],json.dumps(first))
        self.assertNotIn(request["sshPassword"],json.dumps(first))

    def test_hiddify_receipt_is_private_replays_and_disallows_3x_ui_mcp(self):
        card=self.form("hiddify")
        token=card["id"]
        receipt=deploy.make_receipt({**fields("hiddify"),"panel":"hiddify"},{"kind":"existing","running":True,
                                     "panelLinks":["https://8.8.8.8"+PATH]})
        self.assertNotIn("url",receipt)
        info={"kind":"created","running":True,"version":worker.HIDDIFY_VERSION,"panelLinks":["https://8.8.8.8"+PATH]}
        wire=self.wire(card,fields("hiddify"))
        with patch.object(deploy,"remote",return_value=info) as remote,\
                patch.object(deploy,"public_https",return_value={"https":False,"public":False}) as proof:
            first=deploy.process(self.state,"submit",wire)
            self.assertEqual(first,deploy.process(self.state,"submit",wire))
            self.assertEqual(first,deploy.process(self.state,"retry",token))
            with self.assertRaisesRegex(ValueError,"公网验证"):
                deploy.process(self.state,"open",token)
            proof.assert_called_once_with("8.8.8.8",443,PATH,"",expected_ip="8.8.8.8",require_leaf=False,hiddify_session=True)
            self.assertEqual(remote.call_args.args[0]["panel"],"hiddify")
            self.assertNotIn("password",remote.call_args.args[0])
            remote.assert_called_once()
        self.assertNotIn(UUID,json.dumps(first))
        record=form.read_private(self.state/token/"result.bin")
        self.assertTrue(record["setupRequired"])
        self.assertNotIn("admin",record)
        self.assertEqual(record["url"],"https://8.8.8.8"+PATH)
        private_receipt=Path(first["receiptPath"]).read_text(encoding="utf-8")
        chat_receipt=Path(first["visualPath"]).read_text(encoding="utf-8")
        preview=json.loads(chat_receipt.split("data-model>",1)[1].split("</script>",1)[0])
        self.assertIn(record["url"],private_receipt)
        self.assertNotIn(record["url"],chat_receipt)
        self.assertNotIn(record["identity"],chat_receipt)
        self.assertEqual(set(preview),{"id","panel","label","kind","version","running","incomplete",
                                       "https","public","port","setupRequired","hasAdminLink"})
        self.assertEqual(preview["id"],token)
        self.assertTrue(preview["hasAdminLink"])
        self.assertFalse(preview["public"])
        self.assertEqual(set(form.read_private(self.state/token/"request.bin")),{"hash"})
        self.assertFalse((self.state/token/"key.bin").exists())
        with self.assertRaisesRegex(ConnectError,"仅支持 3X-UI"):
            attach_deployment(self.state,token)

    def test_hiddify_old_receipt_refreshes_default_user_subscriptions(self):
        token=self.form("hiddify")["id"]
        folder=self.state/token
        admin_url="https://8.8.8.8"+PATH
        admin_password="deployment-password"
        form.save_private(folder/"request.bin",{"hash":"completed"})
        form.save_private(folder/"result.bin",{"kind":"created","panel":"hiddify","url":admin_url,
                          "password":admin_password,"expectedIp":"8.8.8.8"})
        user="abcd1234-5432-4abc-9abc-123456789abc"
        base=f"/client-token/{user}/"
        links={"sub":"https://8.8.8.8"+base+"sub64/","clash":"https://8.8.8.8"+base+"clashmeta/"}
        responses={
            "quick-setup/":{"needs_setup":False},
            "all-public-port/":{"udp":{"36099":"hysteria2-quic-hc"}},
            "users/":{"users":[{"name":"customer","uuid":UUID,"enable":True},
                              {"name":"default","uuid":user,"enable":True}],
                      "link_domains":[{"base":"https://other.example/client/"},
                                      {"base":"https://8.8.8.8/client-token/"}]},
        }
        exports={
            base+"sub64/":base64.b64encode(f"vless://{user}@8.8.8.8:443/".encode()),
            base+"clashmeta/":b"proxies:\n- {name: hy2, type: hysteria2, server: 8.8.8.8}",
        }
        session=HiddifySession(admin_url,"8.8.8.8")
        session.tls_verified=True
        session.public_status=200
        with patch("hiddify_client.HiddifySession",return_value=session),\
                patch.object(session,"login") as login,\
                patch.object(session,"api",side_effect=responses.__getitem__),\
                patch.object(session,"request",side_effect=lambda method,path,auth: (200,None,exports[path])) as export,\
                patch.object(deploy,"remote") as remote:
            refreshed=deploy.process(self.state,"retry",token)
            self.assertEqual(refreshed,deploy.process(self.state,"receipt",token))
        login.assert_called_once_with(admin_password)
        remote.assert_not_called()
        self.assertEqual(export.call_count,2)
        self.assertTrue(all(call.args[0]=="GET" and call.kwargs=={"auth":False} for call in export.call_args_list))
        self.assertEqual(refreshed["subscriptions"],{"sub":True,"clash":True})
        self.assertNotIn(user,json.dumps(refreshed))
        preview_text=Path(refreshed["visualPath"]).read_text(encoding="utf-8")
        preview=json.loads(preview_text.split("data-model>",1)[1].split("</script>",1)[0])
        self.assertEqual(preview["hiddifySubscriptions"],links)
        self.assertNotIn(admin_url,preview_text)
        self.assertNotIn(admin_password,preview_text)

    def test_hiddify_default_subscriptions_verify_each_export_independently(self):
        from hiddify_client import default_subscriptions
        user="abcd1234-5432-4abc-9abc-123456789abc"
        origin="https://8.8.8.8"
        base=f"/client-token/{user}/"
        session=HiddifySession(origin+PATH,"8.8.8.8")
        session.api=Mock(return_value={"users":[{"name":"default","uuid":user,"enable":True}],
                                      "link_domains":[{"base":origin+"/client-token/"}]})
        response=b"proxies:\n- {name: hy2, type: hysteria2, server: 8.8.8.8}"
        session.request=Mock(side_effect=lambda method,path,auth:
                             (200,None,response if path.endswith("clashmeta/") else b"<html>Sign in</html>"))
        self.assertEqual(default_subscriptions(session),{"clash":origin+base+"clashmeta/"})
        session.request.reset_mock()
        session.api.return_value["users"][0]["enable"]=False
        self.assertEqual(default_subscriptions(session),{})
        session.request.assert_not_called()

    def test_hiddify_admin_link_filter_and_preferred_verified_bootstrap(self):
        d={**fields("hiddify"),"panel":"hiddify"}
        links=["https://wrong.example.com"+PATH,"http://8.8.8.8"+PATH,"https://f@8.8.8.8"+PATH,
               "https://8.8.8.8:8443"+PATH,"https://8.8.8.8"+PATH+"?token=x","https://8.8.8.8/foo/",
               "https://8.8.8.8.sslip.io"+PATH,"https://panel.example.com"+PATH,"https://8.8.8.8"+PATH]
        self.assertEqual([host for host,_,_ in deploy.hiddify_links(d,links)],
                         ["panel.example.com","8.8.8.8.sslip.io","8.8.8.8"])
        with patch.object(deploy,"public_https",side_effect=[{"https":False,"public":False},{"https":True,"public":True}]):
            res=deploy.make_receipt(d,{"kind":"created","running":True,"panelLinks":links})
        self.assertTrue(res["public"])
        self.assertEqual(res["url"],"https://8.8.8.8.sslip.io"+PATH)

    def test_hiddify_probe_does_not_send_path_to_other_peer(self):
        with patch.object(deploy.http.client,"HTTPSConnection") as https:
            conn=https.return_value
            conn.sock.getpeername.return_value=("1.1.1.1",443)
            self.assertFalse(deploy.public_https("panel.example.com",443,PATH,expected_ip="8.8.8.8",require_leaf=False)["https"])
            conn.request.assert_not_called()

    def test_managed_hiddify_only_offers_the_chosen_certificate_identity(self):
        for ip,domain in (("8.8.8.8","panel.example.com"),("8.8.8.8",""),("2606:4700::1111","")):
            identity=domain or ip
            authority=f"[{identity}]" if ":" in identity else identity
            expected=f"https://{authority}"+PATH
            info={"kind":"created","running":True,"localHttps":True,"certificateIdentity":identity,
                  "leaf":"leaf-hash","panelLinks":["https://8.8.8.8.sslip.io"+PATH,expected]}
            with self.subTest(identity=identity), patch.object(deploy,"public_https",return_value={"https":True,"public":True}) as proof:
                res=deploy.make_receipt({**fields("hiddify",ip=ip,domain=domain),"panel":"hiddify"},info)
                self.assertEqual(res["url"],expected)
                self.assertEqual(res["certificateMode"],"域名证书" if domain else "IP 证书")
                proof.assert_called_once_with(identity,443,PATH,"leaf-hash",expected_ip=ip,require_leaf=True,hiddify_session=True)

    def test_hiddify_admin_probe_keeps_cookie_inside_the_verified_management_path(self):
        redirect=Message()
        redirect["Set-Cookie"]="session=fixture; Path=/panel-token/; Secure"
        redirect["Location"]="/panel-token/admin/"
        first=Mock(status=302,info=lambda:redirect,getheader=redirect.get)
        second=Mock(status=200,info=Message)
        with patch.object(deploy.http.client,"HTTPSConnection") as https:
            conn=https.return_value
            conn.sock.getpeername.return_value=("8.8.8.8",443)
            conn.getresponse.side_effect=[first,second]
            result=deploy.public_https("panel.example.com",443,PATH,expected_ip="8.8.8.8",
                                       require_leaf=False,hiddify_session=True)
            self.assertTrue(result["public"])
            self.assertEqual(conn.request.call_args.args[1],"/panel-token/admin/")
            self.assertEqual(conn.request.call_args.kwargs["headers"]["Cookie"],"session=fixture")
            conn.request.reset_mock()
            redirect.replace_header("Location","https://other.example.com/panel-token/admin/")
            conn.getresponse.side_effect=[first]
            self.assertFalse(deploy.public_https("panel.example.com",443,PATH,expected_ip="8.8.8.8",
                                               require_leaf=False,hiddify_session=True)["public"])
            conn.request.assert_called_once()

    def test_sui_remote_passes_hash_only_and_hiddify_has_no_admin_input(self):
        for panel in ("s-ui","hiddify"):
            d={**fields(panel),"panel":panel}
            with self.subTest(panel=panel),patch.object(deploy,"connect") as ssh,patch.object(deploy,"check_dns"):
                channel=ssh.return_value.__enter__.return_value.get_transport.return_value.open_session.return_value.__enter__.return_value
                channel.recv.side_effect=[b'{"kind":"created"}',b'']
                channel.recv_exit_status.return_value=0
                deploy.remote(d,"a"*32)
                sent=json.loads(channel.sendall.call_args.args[0])
                command=shlex.split(channel.exec_command.call_args.args[0])
                bundled=subprocess.run([sys.executable,"-B",*command[1:]],input="{}",text=True,
                                       capture_output=True,check=True,timeout=5)
                self.assertEqual(json.loads(bundled.stdout),{"kind":"failed","code":"REMOTE_IO"})
                self.assertNotIn("password",sent)
                self.assertNotIn("sshPassword",sent)
                if panel=="s-ui":
                    self.assertTrue(bcrypt.checkpw(d["password"].encode(),sent["adminHash"].encode()))
                    self.assertNotIn(d["password"],channel.exec_command.call_args.args[0])
                else:
                    self.assertNotIn("admin",sent)
                    self.assertNotIn("adminHash",sent)
                    channel.settimeout.assert_called_once_with(4500)


class RemotePanels(unittest.TestCase):
    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_sui_prepares_package_concurrently_and_does_not_publish_without_certificate(self):
        destination=self.root/"s-ui"
        staging=Event()

        def stage(scratch, _):
            binary=scratch/"s-ui"
            binary.mkdir()
            staging.set()
            return binary

        def certificate(*args, **kwargs):
            self.assertTrue(staging.wait(3))
            self.assertFalse(destination.exists())
            raise worker.core.Fault("ACME")

        trust=Mock()
        trust.cert_store_stats.return_value={"x509_ca":1}
        with patch.object(worker,"SUI",destination),patch.object(worker,"stage_sui",side_effect=stage), \
                patch.object(worker.ssl,"create_default_context",return_value=trust), \
                patch.object(worker.core,"unit_active",return_value=False),patch.object(worker.core,"ensure_ports"), \
                patch.object(worker.core,"issue",side_effect=certificate):
            with self.assertRaisesRegex(worker.core.Fault,"ACME"):
                worker.install_sui(fields("s-ui"),{},self.root/"state.json","x86_64")
        self.assertFalse(destination.exists())
        self.assertEqual(list(self.root.iterdir()),[])

    def test_pinned_sui_database_gets_tls_and_hashed_admin_before_start(self):
        suite=self.root/"s-ui"
        (suite/"db").mkdir(parents=True)
        hash_value="$2a$12$"+"x"*53
        with patch.object(worker,"SUI",suite),patch.object(worker.core,"run"):
            db=worker.sui_db()
            with closing(sqlite3.connect(db)) as c, c:
                c.executescript("CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT);"
                                "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, last_logins TEXT);"
                                "INSERT INTO users VALUES (1,'admin','original','');")
            worker.configure_sui({**fields("s-ui"),"adminHash":hash_value},
                                 {"cert":"/cert.pem","key":"/key.pem","path":"/random/","localSubPort":2096})
            with closing(sqlite3.connect(db)) as c, c:
                self.assertEqual(c.execute("SELECT username,password FROM users").fetchall(),[("owner",hash_value)])
                conf=dict(c.execute("SELECT key,value FROM settings"))
                self.assertEqual(conf["webCertFile"],"/cert.pem")
                self.assertEqual(conf["subListen"],"127.0.0.1")
                self.assertEqual(conf["webDomain"],"panel.example.com")

    def test_extra_os_checks_and_download_integrity(self):
        worker.supported_platform("s-ui",'ID=debian\nVERSION_ID="13"',"aarch64")
        for version in ("22.04","24.04","26.04"):
            worker.supported_platform("hiddify",f'ID=ubuntu\nVERSION_ID="{version}"',"x86_64")
        with self.assertRaisesRegex(worker.core.Fault,"HIDDIFY_PLATFORM"):
            worker.supported_platform("hiddify",'ID=debian\nVERSION_ID="12"',"x86_64")
        data=b"test artifact"
        with patch.object(worker,"urlopen",side_effect=lambda *a,**k:io.BytesIO(data)):
            with self.assertRaisesRegex(worker.core.Fault,"DIGEST"):
                worker.fetch("https://example.invalid/tool",self.root/"one",100,"0"*64)
            with self.assertRaisesRegex(worker.core.Fault,"RELEASE"):
                worker.fetch("https://example.invalid/tool",self.root/"two",3)
            worker.fetch("https://example.invalid/tool",self.root/"three",100,hashlib.sha256(data).hexdigest())

    def test_hiddify_installer_only_runs_after_both_hashes_verified(self):
        with patch.object(worker,"fetch",side_effect=[None,worker.core.Fault("DIGEST")]),\
                patch.object(worker.subprocess,"run") as run:
            with self.assertRaisesRegex(worker.core.Fault,"DIGEST"):
                worker.install_hiddify()
            run.assert_not_called()
        with patch.object(worker,"fetch") as fetch,patch.object(worker.shutil,"which",return_value="/usr/bin/tool"),\
                patch.object(worker.subprocess,"run") as run:
            worker.install_hiddify()
            self.assertEqual(fetch.call_count,2)
            for call in fetch.call_args_list:
                self.assertIn(worker.HIDDIFY_REF,call.args[0])
                self.assertEqual(len(call.args[3]),64)
            self.assertEqual(run.call_args.args[0][-2:],[worker.HIDDIFY_VERSION,"--no-gui"])
            self.assertEqual(run.call_args.kwargs["stdin"],worker.subprocess.DEVNULL)

    def test_hiddify_cert_pending_retries_native_issuance_without_reconfiguring(self):
        marker=self.root/"operation.json"
        identity="2606:4700::1111"
        record={"tlsIdentity":identity}
        active={"version":worker.HIDDIFY_VERSION,"running":True,
                "panelLinks":["https://8.8.8.8.sslip.io"+PATH,f"https://[{identity}]"+PATH]}
        with patch.object(worker,"configure_hiddify_identity") as configure,\
                patch.object(worker,"hiddify_tls_leaf",side_effect=["","","","valid-leaf"]),\
                patch.object(worker.core,"run",return_value=Mock(returncode=3)) as command,\
                patch.object(worker,"hiddify_status",return_value=active):
            d=fields("hiddify",ip=identity,domain="")
            with self.assertRaisesRegex(worker.core.Fault,"HIDDIFY_CERT"):
                worker.finish_hiddify_tls(d,record,marker)
            record=json.loads(marker.read_text())
            verified=worker.finish_hiddify_tls(d,record,marker)
            configure.assert_called_once_with(d,identity)
            self.assertIn("activate_python_venv",command.call_args.args[0][2])
            self.assertEqual(command.call_args.args[0][-3:],["issue-certificates","--timeout","180"])
            self.assertEqual(verified["panelLinks"],[f"https://[{identity}]"+PATH])
            self.assertEqual(verified["leaf"],"valid-leaf")

    def test_hiddify_resumes_verified_endpoint_without_reapplying(self):
        identity="8.8.8.8"
        d=fields("hiddify",ip=identity,domain="")
        record={"tlsIdentity":identity}
        marker=self.root/"operation.json"
        active={"version":worker.HIDDIFY_VERSION,"running":True,
                "panelLinks":["http://"+identity+PATH,"https://"+identity+PATH]}
        with patch.object(worker,"configure_hiddify_identity") as configure,\
                patch.object(worker,"hiddify_status",return_value=active),\
                patch.object(worker,"hiddify_tls_leaf",return_value="verified-leaf"):
            verified=worker.finish_hiddify_tls(d,record,marker)
            configure.assert_not_called()
        self.assertTrue(json.loads(marker.read_text())["identityConfigured"])
        self.assertEqual(verified["panelLinks"],["https://"+identity+PATH])

    @unittest.skipUnless(sys.platform.startswith("linux"),"Linux SSH worker")
    def test_worker_preserves_existing_and_retries_only_own_hiddify_operation(self):
        state=self.root/"state"
        state.mkdir()
        marker=state/"operation.json"
        hiddify={**fields("hiddify"),"panel":"hiddify","id":"a"*32}
        active={"version":worker.HIDDIFY_VERSION,"running":True,"panelLinks":["https://8.8.8.8"+PATH]}
        with patch.object(worker.os,"geteuid",return_value=0),patch.object(worker.Path,"is_dir",return_value=True),\
                patch.dict(worker.STATES,{"hiddify":state}),patch.object(worker,"HOST_LOCK",self.root/"lock"),\
                patch.object(worker,"hiddify_installed",return_value=True),patch.object(worker,"hiddify_status",return_value=active),\
                patch.object(worker,"install_hiddify") as install,patch.object(worker,"supported_platform"):
            self.assertEqual(worker.operate(hiddify)["kind"],"existing")
            marker.write_text(json.dumps({"id":"b"*32,"done":False}))
            with self.assertRaisesRegex(worker.core.Fault,"PRIOR_OPERATION"):
                worker.operate(hiddify)
            marker.write_text(json.dumps({"id":hiddify["id"],"done":False}))
            self.assertEqual(worker.operate(hiddify)["kind"],"created")
            self.assertTrue(json.loads(marker.read_text())["done"])
            install.assert_not_called()
