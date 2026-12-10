from base64 import b64encode
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import urlencode

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import sui_nodes as nodes
import sui_probe as probe
import sui_subscriptions as subs


class LocalSui:
    host="panel.example.test"
    port=8443
    receipt={"name":"S-UI fixture","cert":"/etc/test/fullchain.pem","key":"/etc/test/privkey.pem",
             "admin":"fixture-admin","password":"fixture-private-password"}

    def __init__(self):
        self.objects={"clients":[],"tls":[],"inbounds":[],"services":[]}
        self.writes=[]
        self.settings={"subListen":"127.0.0.1","subPort":"2096"}
        self.restarts=0

    def __enter__(self):
        return self

    def __exit__(self,*args):
        pass

    def rows(self, kind, identifier=None):
        ids=None if identifier is None else {int(part) for part in str(identifier).split(",")}
        rows=[value for value in self.objects[kind] if ids is None or value["id"] in ids]
        if kind=="inbounds" and identifier is None:
            summary={"id","tag","enable","listen_port","type","tls_id"}
            return [{key:value for key,value in row.items() if key in summary} for row in rows]
        return rows

    def save(self,kind,data,*,action="new",init_client=None):
        self.writes.append((kind,data))
        if action=="edit" and kind=="clients":
            self.rows(kind,data["id"])[0].update(data)
            return
        if action=="edit" and kind=="inbounds":
            row=self.rows(kind,data["id"])[0]
            row.update(data)
            for client in self.objects["clients"]:
                if row["id"] in client["inbounds"]:
                    client["links"]=[link for link in client["links"] if link["remark"]!=row["tag"]]
                    client["links"].append(self.link(row,client))
            return
        if action=="del" and kind=="tls":
            self.objects[kind].remove(self.rows(kind,data)[0])
            return
        if action=="edit" and kind=="tls":
            self.rows(kind,data["id"])[0].update(data)
            for inbound in self.objects["inbounds"]:
                if inbound.get("tls_id")==data["id"]:
                    for client in self.objects["clients"]:
                        if inbound["id"] in client["inbounds"]:
                            client["links"]=[link for link in client["links"] if link["remark"]!=inbound["tag"]]
                            client["links"].append(self.link(inbound,client))
            return
        if kind=="settings":
            self.settings.update(data)
            return
        record={**data,"id":len(self.objects[kind])+1}
        self.objects[kind].append(record)
        if kind=="inbounds":
            client=self.rows("clients",init_client)[0]
            client["inbounds"].append(record["id"])
            client["links"].append(self.link(record,client))

    def link(self, record, client):
        scheme={"shadowsocks":"ss"}.get(record["type"],record["type"])
        query=""
        tls=self.rows("tls",record.get("tls_id"))
        options=tls[0]["client"] if tls else {}
        if options.get("reality"):
            reality=options["reality"]
            transport=record.get("transport") or {}
            params={"security":"reality","sni":options["server_name"],"fp":options["utls"]["fingerprint"],
                    "pbk":reality["public_key"],"sid":reality["short_id"],"type":transport.get("type","tcp")}
            if params["type"]=="grpc":
                params["serviceName"]=transport["service_name"]
            elif flow:=client["config"].get("vless",{}).get("flow"):
                params["flow"]=flow
            query="?"+urlencode(params)
        uri=f"{scheme}://fixture@panel.example.test:{record['listen_port']}"+query
        if scheme=="vmess":
            vmess={"add":"panel.example.test","port":str(record["listen_port"]),"id":"fixture"}
            uri="vmess://"+b64encode(json.dumps(vmess).encode()).decode()
        return {"type":"local","remark":record["tag"],"uri":uri}

    def request(self,action,*,values=None):
        if action=="settings":
            return self.settings.copy()
        if action=="restartApp":
            self.restarts+=1


class SuiNodeCards(unittest.TestCase):
    def setUp(self):
        self.work=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.deploy="a"*32
        (self.work/"3x-ui-deploy"/self.deploy).mkdir(parents=True)
        self.session=LocalSui()
        self.enterContext(patch.object(nodes,"deployment",return_value=self.session.receipt))
        self.enterContext(patch.object(nodes,"SuiSession",return_value=self.session))
        self.ranking=self.enterContext(patch.object(nodes,"rank_reality_hosts",return_value=[nodes.REALITY_HOST]))

    def form(self,family=None):
        result=nodes.node_form(self.work,"test-chat",self.deploy,family)
        file=Path(result["visualPath"])
        html=file.read_text(encoding="utf-8")
        model=json.loads(html.split('data-part="model">',1)[1].split("</script>",1)[0])
        return model,html

    def submit(self,model,profile,port=2053):
        return (f'创建节点 · {model["subject"]}\n协议 · {nodes.profile_label(profile)}'
                f'\n用户 · {nodes.NEW_USER}\n端口 · {port}')

    def test_card_is_read_only_private_and_replay_is_idempotent(self):
        model,html=self.form()
        self.assertEqual(len(model["profiles"]),len(nodes.PROFILES))
        self.assertIsNone(model["client"])
        self.assertNotIn(self.session.receipt["password"],html)
        self.assertNotIn(self.session.receipt["key"],html)
        self.assertEqual(self.session.writes,[])
        wire=self.submit(model,"vless-ws-tls")
        with self.assertRaisesRegex(ValueError,"失效"):
            nodes.node_reply(self.work,"other-chat",wire)
        self.assertEqual(self.session.writes,[])
        first=nodes.node_reply(self.work,"test-chat",wire)
        second=nodes.node_reply(self.work,"test-chat",wire)
        self.assertEqual(first,second)
        self.assertEqual([kind for kind,_ in self.session.writes],["tls","clients","inbounds"])
        self.assertEqual(self.session.objects["inbounds"][0]["transport"]["type"],"ws")

    def test_rejected_port_has_no_writes(self):
        model,_=self.form()
        with self.assertRaisesRegex(ValueError,"已用于面板"):
            nodes.node_reply(self.work,"test-chat",self.submit(model,"trojan-tcp-tls",8443))
        self.assertEqual(self.session.writes,[])

    def test_random_port_recommendation_excludes_reserved_ports_and_preserves_manual_choice(self):
        self.session.settings["subPort"]="20000"
        self.session.objects["inbounds"].append({"id":1,"type":"vless","listen_port":20001,"enable":False})
        with patch.object(nodes.secrets,"choice",side_effect=lambda ports:ports[0]) as pick:
            model,_=self.form("vless")
        self.assertEqual(model["sui"]["defaultPort"],20002)
        self.assertNotIn(20000,pick.call_args.args[0])
        self.assertNotIn(20001,pick.call_args.args[0])
        self.assertEqual(self.session.writes,[])
        result=nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-ws-tls",2055))
        self.assertEqual(result["port"],2055)

    def test_protocol_filter_refresh_and_submission_are_bound_to_the_same_family(self):
        families={profile[3] for profile in nodes.PROFILES.values()}
        for family in families:
            with self.subTest(family=family):
                model,_=self.form(family)
                expected=[key for key,record in nodes.PROFILES.items() if record[3]==family]
                self.assertEqual([profile["key"] for profile in model["profiles"]],expected)
        model,_=self.form("Hysteria 2")
        with self.assertRaisesRegex(ValueError,"协议组合"):
            nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-ws-tls"))
        for action in ("刷新用户","刷新客户端"):
            result=nodes.node_reply(self.work,"test-chat",action+" · "+model["subject"])
            self.assertIn('"family":"Hysteria 2"',Path(result["visualPath"]).read_text(encoding="utf-8"))
        self.assertEqual(self.session.writes,[])

    def test_new_and_legacy_user_choices_reach_the_same_native_binding(self):
        model,_=self.form("vless")
        wire=self.submit(model,"vless-ws-tls").replace("用户 · "+nodes.NEW_USER,"客户端 · "+nodes.NEW_CLIENT)
        nodes.node_reply(self.work,"test-chat",wire)
        model,_=self.form("vless")
        self.assertIsNone(model["client"])
        user=model["clients"][0]
        self.assertRegex(user["name"],r"^vl-[\w-]{16}$")
        self.assertEqual(user["label"],"VLESS 2053")
        wire=self.submit(model,"vless-tcp-tls",2200).replace("用户 · "+nodes.NEW_USER,
                                                           f'用户 · {user["number"]} · {user["label"]}')
        with self.assertRaisesRegex(ValueError,"用户与原卡不匹配"):
            nodes.node_reply(self.work,"test-chat",wire.replace(user["label"],"unknown"))
        nodes.node_reply(self.work,"test-chat",wire)
        self.assertEqual(len(self.session.objects["clients"]),1)
        self.assertEqual(self.session.objects["clients"][0]["inbounds"],[1,2])

    def test_every_profile_returns_the_same_three_receipt_fields(self):
        for index,(profile,definition) in enumerate(nodes.PROFILES.items()):
            with self.subTest(profile=profile):
                model,_=self.form(definition[3])
                result=nodes.node_reply(self.work,"test-chat",self.submit(model,profile,2300+index))
                receipt=Path(result["visualPath"]).read_text(encoding="utf-8")
                self.assertIn('"key":"node"',receipt)
                self.assertIn('"key":"sub"',receipt)
                self.assertIn('"key":"clash"',receipt)
        self.assertEqual(len(self.session.objects["inbounds"]),len(nodes.PROFILES))

    def test_subscription_activation_is_explicit_and_does_not_rewrite_other_settings(self):
        self.session.settings["webPort"]="8443"
        model,_=self.form("VLESS")
        self.assertEqual(model["sui"]["enableSubscriptionPort"],2096)
        wire=self.submit(model,"vless-ws-tls")+"\n订阅 · 启用 HTTPS"
        with patch.object(subs.time,"sleep") as wait, patch.object(subs,"verify",
                side_effect=lambda url,_,**kw:{"url":url,"verified":True}):
            result=nodes.node_reply(self.work,"test-chat",wire)
            self.assertEqual(nodes.node_reply(self.work,"test-chat",wire),result)
        wait.assert_not_called()
        self.assertEqual(self.session.restarts,1)
        self.assertEqual(self.session.settings["webPort"],"8443")
        self.assertRegex(self.session.settings["subPath"],r"^/sub-[\w-]{32}/$")
        self.assertTrue(result["subscriptions"]["sub"]["verified"])
        self.assertNotIn("url",result["subscriptions"]["sub"])
        self.assertEqual(self.form("VMess")[0]["sui"]["enableSubscriptionPort"],None)

    def test_existing_loopback_clients_are_not_published(self):
        model,_=self.form("VLESS")
        nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-ws-tls"))
        model,_=self.form("VLESS")
        self.assertIsNone(model["sui"]["enableSubscriptionPort"])
        with self.assertRaisesRegex(ValueError,"订阅选择"):
            nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-ws-tls",2200)+"\n订阅 · 启用 HTTPS")
        self.assertEqual(self.session.restarts,0)

    def test_legacy_reality_card_validates_target_and_exports_only_client_material(self):
        model,html=self.form("VLESS REALITY")
        self.assertEqual(len(model["profiles"]),3)
        self.assertNotIn("private_key",html)
        token=model["subject"].split(" · ")[1]
        path=self.work/"s-ui-nodes"/token/"card.bin"
        record=nodes.read_private(path)
        del record["autoReality"]
        nodes.save_private(path,record)
        wire=self.submit(model,"vless-vision-reality")+"\nREALITY 握手域名 · "+nodes.REALITY_HOST
        with self.assertRaisesRegex(ValueError,"握手域名"):
            nodes.node_reply(self.work,"test-chat",wire.replace(nodes.REALITY_HOST,"https://example.test"))
        self.assertFalse(self.session.writes)
        result=nodes.node_reply(self.work,"test-chat",wire)
        self.assertEqual(result,nodes.node_reply(self.work,"test-chat",wire))
        tls=self.session.objects["tls"][0]
        node_uri=Path(result["visualPath"]).read_text(encoding="utf-8")
        self.assertIn(tls["client"]["reality"]["public_key"],node_uri)
        self.assertNotIn(tls["server"]["reality"]["private_key"],node_uri)
        self.assertNotIn("certificate_path",tls["server"])
        self.assertEqual(self.session.objects["clients"][0]["config"]["vless"]["flow"],nodes.VISION)

    def test_automatic_reality_keeps_first_working_target_without_exposing_before_submit(self):
        model,html=self.form("reality")
        self.assertNotIn(nodes.REALITY_HOST,html)
        self.assertNotIn("握手域名",html)
        self.assertEqual(self.session.writes,[])
        self.ranking.assert_not_called()
        self.ranking.return_value=["www.cloudflare.com",nodes.REALITY_HOST,"www.microsoft.com"]
        wire=self.submit(model,"vless-vision-reality")
        fail={"verified":False,"attempted":True}
        ok={"verified":True,"httpStatus":204}
        with patch.object(nodes,"verify_node",side_effect=[fail,ok]) as check:
            result=nodes.node_reply(self.work,"test-chat",wire)
            self.assertEqual(check.call_count,2)
        self.assertEqual(result["nodeVerification"],ok)
        self.assertEqual(len(self.session.objects["inbounds"]),1)
        self.assertEqual(len(self.session.objects["tls"]),1)
        tls=self.session.objects["tls"][0]
        self.assertEqual(tls["client"]["server_name"],nodes.REALITY_HOST)
        self.assertIn("sni="+nodes.REALITY_HOST,self.session.objects["clients"][0]["links"][0]["uri"])
        self.assertEqual(nodes.node_reply(self.work,"test-chat",wire),result)

    def test_automatic_reality_restores_initial_choice_when_all_client_checks_fail(self):
        model,_=self.form("reality")
        self.ranking.return_value=["www.cloudflare.com",nodes.REALITY_HOST]
        with patch.object(nodes,"verify_node",return_value={"verified":False,"attempted":True}):
            result=nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-vision-reality"))
        self.assertFalse(result["nodeVerification"]["verified"])
        self.assertEqual(self.session.objects["tls"][0]["server"]["server_name"],"www.cloudflare.com")

    def test_recent_verified_target_is_tried_without_full_ranking(self):
        folder=self.work/"3x-ui-deploy"/self.deploy
        nodes.save_private(folder/"reality-recent.bin",{"domain":"dl.google.com","verifiedAt":nodes.time.time()})
        model,_=self.form("reality")
        with patch.object(nodes,"verify_node",return_value={"verified":True,"httpStatus":204}) as check:
            result=nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-vision-reality"))
        check.assert_called_once()
        self.ranking.assert_not_called()
        self.assertEqual(result["realitySelection"],{"strategy":"recent","rankedAfterFailure":False,
                                                    "verifiedDomain":"dl.google.com"})

    def test_expired_reality_hint_preserves_full_ranking(self):
        folder=self.work/"3x-ui-deploy"/self.deploy
        nodes.save_private(folder/"reality-recent.bin",{"domain":"dl.google.com",
                            "verifiedAt":nodes.time.time()-nodes.RECENT_REALITY_AGE-1})
        model,_=self.form("reality")
        result=nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-vision-reality"))
        self.ranking.assert_called_once()
        self.assertEqual(result["realitySelection"]["strategy"],"ranked")

    def test_failed_recent_target_journals_ranked_candidates_and_remembers_the_verified_fallback(self):
        folder=self.work/"3x-ui-deploy"/self.deploy
        nodes.save_private(folder/"reality-recent.bin",{"domain":"dl.google.com","verifiedAt":nodes.time.time()})
        model,_=self.form("reality")
        token=model["subject"].split()[-1]
        path=self.work/"s-ui-nodes"/token/"card.bin"
        tried=[]
        self.ranking.return_value=["www.cloudflare.com","dl.google.com",nodes.REALITY_HOST]

        def proof(_, inbound, credential, tls, *_args):
            domain=tls["server_name"]
            tried.append(domain)
            if domain=="dl.google.com":
                self.ranking.assert_not_called()
                return {"verified":False,"attempted":True}
            recorded=nodes.read_private(path)["plan"]
            self.assertEqual(recorded["realityTargets"],["dl.google.com","www.cloudflare.com",nodes.REALITY_HOST])
            self.assertTrue(recorded["realityRankedAfterFailure"])
            return {"verified":True,"httpStatus":204}

        with patch.object(nodes,"verify_node",side_effect=proof):
            result=nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-vision-reality"))
        self.ranking.assert_called_once()
        self.assertEqual(tried,["dl.google.com","www.cloudflare.com"])
        self.assertEqual(result["realitySelection"],{"strategy":"recent","rankedAfterFailure":True,
                                                    "verifiedDomain":"www.cloudflare.com"})
        self.assertEqual(nodes.recent_reality(folder),"www.cloudflare.com")
        self.assertEqual(len(self.session.objects["inbounds"]),1)

    def test_reality_reuses_compatible_settings_across_different_node_combinations(self):
        model,_=self.form("reality")
        nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-vision-reality",2054))
        before=deepcopy(self.session.objects["tls"])
        model,_=self.form("reality")
        nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-grpc-reality",24807))
        self.assertEqual(self.session.objects["tls"],before)
        self.assertRegex(before[0]["name"],r"^R-2054-[0-9a-f]{4}$")
        self.assertEqual([row["tls_id"] for row in self.session.objects["inbounds"]],[1,1])
        self.assertEqual(len(self.session.objects["clients"]),2)

    def test_reality_fallback_preserves_shared_settings_and_only_switches_new_inbound(self):
        fail={"verified":False,"attempted":True}
        ok={"verified":True,"httpStatus":204}
        model,_=self.form("reality")
        nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-vision-reality",2054))
        old_tls=deepcopy(self.session.objects["tls"][0])
        old_client=deepcopy(self.session.objects["clients"][0])
        self.ranking.return_value=[nodes.REALITY_HOST,"www.microsoft.com"]
        for port,proof,expected_id in ((24807,fail,1),(24808,ok,2)):
            model,_=self.form("reality")
            wire=self.submit(model,"vless-tcp-reality",port)
            with patch.object(nodes,"verify_node",side_effect=[fail,proof]):
                result=nodes.node_reply(self.work,"test-chat",wire)
            self.assertEqual(result["nodeVerification"],proof)
            self.assertEqual(self.session.objects["tls"][0],old_tls)
            self.assertEqual(self.session.objects["clients"][0],old_client)
            self.assertEqual(self.session.objects["inbounds"][-1]["tls_id"],expected_id)
            self.assertEqual(len(self.session.objects["tls"]),expected_id)

    def test_no_sui_reality_tls_candidates_means_no_server_writes(self):
        self.ranking.return_value=[]
        model,_=self.form("reality")
        with self.assertRaisesRegex(ValueError,"TLS 探测均未通过"):
            nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-vision-reality"))
        self.assertEqual(self.session.writes,[])

    def test_reused_vision_user_keeps_existing_ws_credential_and_link(self):
        model,_=self.form("vless")
        nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-ws-tls"))
        user=self.session.objects["clients"][0]
        uuid=user["config"]["vless"]["uuid"]
        old_link=user["links"][0].copy()
        model,_=self.form("vless")
        wire=self.submit(model,"vless-vision-reality",2054).replace("用户 · "+nodes.NEW_USER,
            f'用户 · {user["id"]} · {user["name"]}')
        result=nodes.node_reply(self.work,"test-chat",wire)
        self.assertEqual(nodes.node_reply(self.work,"test-chat",wire),result)
        self.assertEqual(len(self.session.objects["clients"]),1)
        self.assertEqual(user["config"]["vless"]["uuid"],uuid)
        self.assertEqual(user["config"]["vless"]["flow"],nodes.VISION)
        self.assertEqual(user["inbounds"],[1,2])
        self.assertEqual(user["links"][0],old_link)

    def test_vision_reuse_cannot_change_existing_raw_vless_tls(self):
        model,_=self.form("vless")
        nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-tcp-tls"))
        user=self.session.objects["clients"][0]
        model,_=self.form("vless")
        wire=self.submit(model,"vless-vision-reality",2054).replace("用户 · "+nodes.NEW_USER,
            f'用户 · {user["id"]} · {user["name"]}')
        writes=len(self.session.writes)
        with self.assertRaisesRegex(ValueError,"原有的 VLESS 入站设置可能受 Vision 影响"):
            nodes.node_reply(self.work,"test-chat",wire)
        self.assertEqual(len(self.session.writes),writes)

    def test_add_trojan_to_a_vless_user_without_replacing_original_credentials_or_binding(self):
        model,_=self.form("vless")
        nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-ws-tls",2053))
        original=deepcopy(self.session.objects["clients"][0])
        model,_=self.form("trojan")
        wire=self.submit(model,"trojan-grpc-tls",20665).replace("用户 · "+nodes.NEW_USER,
            f'用户 · {original["id"]} · {original["desc"]}')
        result=nodes.node_reply(self.work,"test-chat",wire)
        self.assertEqual(nodes.node_reply(self.work,"test-chat",wire),result)
        user=self.session.objects["clients"][0]
        self.assertEqual(len(self.session.objects["clients"]),1)
        self.assertEqual(len(self.session.objects["tls"]),1)
        self.assertEqual(user["name"],original["name"])
        self.assertEqual(user["config"]["vless"],original["config"]["vless"])
        self.assertTrue(user["config"]["trojan"]["password"])
        self.assertEqual(user["links"][0],original["links"][0])
        self.assertEqual(user["inbounds"],[1,2])

    def test_cannot_add_missing_credential_if_existing_same_protocol_inbound_would_be_affected(self):
        model,_=self.form("trojan")
        nodes.node_reply(self.work,"test-chat",self.submit(model,"trojan-ws-tls",2053))
        original=self.session.objects["clients"][0]
        del original["config"]["trojan"]
        model,_=self.form("trojan")
        wire=self.submit(model,"trojan-grpc-tls",20665).replace("用户 · "+nodes.NEW_USER,
            f'用户 · {original["id"]} · {original["desc"]}')
        writes=len(self.session.writes)
        with self.assertRaisesRegex(ValueError,"原有的同协议入站"):
            nodes.node_reply(self.work,"test-chat",wire)
        self.assertEqual(len(self.session.writes),writes)

    def test_quic_tls_reuses_h3_only_for_quic_nodes(self):
        for port,profile in enumerate(("vless-tcp-tls","tuic-bbr-tls","hysteria2-tls"),2200):
            model,_=self.form()
            nodes.node_reply(self.work,"test-chat",self.submit(model,profile,port))
        first,tuic,hy2=self.session.objects["inbounds"]
        self.assertNotEqual(first["tls_id"],tuic["tls_id"])
        self.assertEqual(tuic["tls_id"],hy2["tls_id"])
        tls=self.session.rows("tls",tuic["tls_id"])[0]
        self.assertEqual(tls["server"]["alpn"],["h3"])
        self.assertEqual(tls["client"]["alpn"],["h3"])
        self.assertEqual([row["name"] for row in self.session.objects["tls"]],["TLS-Cert","TLS-H3"])

    def test_vmess_grpc_exports_explicit_cipher(self):
        model,_=self.form("vmess")
        result=nodes.node_reply(self.work,"test-chat",self.submit(model,"vmess-grpc-tls"))
        inbound=self.session.objects["inbounds"][0]
        self.assertEqual(inbound["out_json"]["security"],"aes-128-gcm")
        receipt=Path(result["visualPath"]).read_text(encoding="utf-8")
        model=json.loads(receipt.split('data-part="receipt">',1)[1].split("</script>",1)[0])
        uri=model["links"][0]["value"]
        self.assertEqual(json.loads(nodes.decode64(uri.removeprefix("vmess://")))["scy"],"aes-128-gcm")

    def test_reverify_reads_existing_node_without_writing_remote_settings(self):
        model,_=self.form("vless")
        nodes.node_reply(self.work,"test-chat",self.submit(model,"vless-ws-tls"))
        writes=len(self.session.writes)
        token=model["subject"].split(" · ")[1]
        with self.assertRaisesRegex(ValueError,"原聊天"):
            nodes.verify_reply(self.work,"another-chat",token)
        proof={"verified":True,"httpStatus":204,"country":"HK"}
        with patch.object(nodes,"verify_node",return_value=proof):
            result=nodes.verify_reply(self.work,"test-chat",token)
        self.assertEqual(result["nodeVerification"],proof)
        self.assertEqual(len(self.session.writes),writes)


class SessionTransport(unittest.TestCase):
    def test_reuses_connection_and_retries_a_stale_read_without_replaying_a_write(self):
        model={"panel":"s-ui","public":True,"https":True,"url":"https://panel.example.test/fixture/",
               "admin":"fixture","password":"fixture"}
        session=nodes.SuiSession(model)
        first,second=MagicMock(),MagicMock()
        for connection in (first,second):
            response=connection.getresponse.return_value.__enter__.return_value
            response.status=200
            response.will_close=False
            response.read.return_value=b'{"success":true,"obj":{"ok":true}}'
        with patch.object(nodes,"HTTPSConnection",side_effect=[first,second]) as opened, \
                patch.object(session.cookies,"extract_cookies"):
            session.request("login",values={"user":"fixture","pass":"fixture"})
            self.addCleanup(session.close)
            session.request("settings")
            opened.assert_called_once()
            first.request.side_effect=ConnectionResetError
            self.assertEqual(session.request("settings"),{"ok":True})
            self.assertEqual(opened.call_count,2)
            second.request.side_effect=ConnectionResetError
            with self.assertRaises(ConnectionResetError):
                session.save("settings",{"subPath":"/changed/"})
            self.assertEqual(opened.call_count,2)
            self.assertEqual(second.request.call_count,2)
            self.assertEqual(session.connections.qsize(),0)

    def test_subscription_startup_waits_only_until_verified(self):
        url="https://panel.example.test/sub/fixture"
        pending={"url":url,"verified":False}
        ready={"url":url,"verified":True}
        with patch.object(subs,"verify",side_effect=[pending,ready]) as verify, \
                patch.object(subs.time,"sleep") as wait:
            self.assertIs(subs.verify_startup(url,bool),ready)
        self.assertEqual(verify.call_count,2)
        wait.assert_called_once()
        self.assertLessEqual(wait.call_args.args[0],.2)


class SubscriptionPayloads(unittest.TestCase):
    def test_reality_candidates_rank_only_hosts_with_a_measured_tls_response(self):
        delays={nodes.REALITY_HOST:.18,"www.cloudflare.com":.07}
        with patch.object(nodes,"measure_reality_host",side_effect=lambda _,host:delays.get(host)):
            self.assertEqual(nodes.rank_reality_hosts(object()),["www.cloudflare.com",nodes.REALITY_HOST])

    def test_plain_and_base64_subscriptions_include_the_exact_vmess_identity(self):
        original={"ps":"A","add":"panel.example.test","port":"2053","id":"one-client"}
        link=lambda item: "vmess://"+b64encode(json.dumps(item).encode()).decode()
        returned=link({**original,"ps":"A with expiry"}).encode()
        self.assertTrue(subs.has_link(returned,link(original)))
        self.assertTrue(subs.has_link(b64encode(returned),link(original)))
        self.assertFalse(subs.has_link(returned,link({**original,"id":"other-client"})))

    def test_clash_requires_matching_endpoint_transport_and_authentication(self):
        host="panel.example.test"
        inbound={"type":"trojan","listen_port":2053,"transport":{"type":"grpc","service_name":"endpoint"}}
        credential={"password":"test-password"}
        body=b"proxies: [{type: trojan, server: panel.example.test, port: 2053, password: test-password, network: grpc, grpc-opts: {grpc-service-name: endpoint}}]"
        self.assertTrue(subs.has_clash_proxy(body,host,inbound,credential))
        self.assertFalse(subs.has_clash_proxy(body,host,inbound,{"password":"other"}))
        self.assertFalse(subs.has_clash_proxy(body.replace(b"endpoint",b"other"),host,inbound,credential))

    def test_reality_clash_payload_requires_the_matching_public_key_and_short_id(self):
        inbound={"type":"vless","listen_port":2053}
        credential={"uuid":"fixture-vless"}
        client=nodes.new_reality("example.test")["client"]
        keys=client["reality"]
        proxy={"type":"vless","server":"panel.example.test","port":2053,"uuid":"fixture-vless",
               "tls":True,"servername":"example.test","client-fingerprint":"chrome",
               "reality-opts":{"public-key":keys["public_key"],"short-id":keys["short_id"]}}
        match=lambda:subs.has_clash_proxy(json.dumps({"proxies":[proxy]}).encode(),"panel.example.test",inbound,credential,client)
        self.assertTrue(match())
        proxy["reality-opts"]["short-id"]="a1b2c3d4e5f66778"
        self.assertFalse(match())

    def test_native_probe_chooses_one_matching_node_with_strict_tls(self):
        host="panel.example.test"
        inbound={"type":"vless","listen_port":2053,"transport":{"type":"ws","path":"/node"}}
        credential={"uuid":"fixture", "flow":nodes.VISION}
        correct={"type":"vless","server":host,"server_port":2053,"uuid":"fixture",
                 "tls":{"enabled":True,"server_name":host},"transport":{"type":"ws","path":"/node"}}
        self.assertEqual(probe.matching_outbound([{**correct,"server_port":2054},correct],host,inbound,credential),correct)
        for bad in ({**correct,"flow":nodes.VISION},{**correct,"tls":{**correct["tls"],"insecure":True}},
                    {**correct,"transport":{"type":"ws","path":"/other"}}):
            self.assertIsNone(probe.matching_outbound([bad],host,inbound,credential))
        self.assertIsNone(probe.matching_outbound([correct,correct],host,inbound,credential))
