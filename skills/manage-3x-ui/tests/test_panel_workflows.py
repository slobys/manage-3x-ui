from contextlib import nullcontext
from copy import deepcopy
import base64
import json
import os
from pathlib import Path
import re
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from test_sui_routes import ExamplePanel, seal
from deploy_form import read_private, save_private
from hiddify_client import HiddifySession
import hiddify_nodes as hiddify
import hiddify_relay as h_relay
from hiddify_profiles import PROFILES, native_domains, options
from panel_deploy import make_receipt
import panel_inventory as panels
import residential_relay as relay
import sui_routes


def card_model(result):
    html = Path(result["visualPath"]).read_text(encoding="utf-8")
    return json.loads(re.search(r'type="application/json"[^>]*>(.*?)</script>',html,re.S)[1])


class InventoryTests(unittest.TestCase):
    def test_prior_workspace_deduplication_and_selected_credentials(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        workspaces = root/"workspaces"/"codex"
        work = workspaces/("1"*64)/"work"
        first = workspaces/("2"*64)/"work"/"3x-ui-deploy"/("a"*32)
        second = work/"3x-ui-deploy"/("b"*32)
        ssh_key = root/"test-ssh"
        ssh_key.with_suffix(".pub").touch()
        for folder,model in (
            (first, {"name":"东京服务器","url":"https://tokyo.invalid:443/path/","kind":"created",
                     "serverIp":"203.0.113.7",
                     "admin":"demo-admin","password":"fixture-first-secret","cert":"/etc/tls/fullchain.pem",
                     "key":"/etc/tls/privkey.pem","sshKeyPath":str(ssh_key)}),
            (second, {"name":"美国服务器","url":"https://us.invalid/menu/","kind":"created","panel":"s-ui",
                      "password":"fixture-second-secret"}),
        ):
            folder.mkdir(parents=True)
            save_private(folder/"result.bin",model)
        self.enterContext(patch.dict(os.environ,{"XUI_DATA_HOME":str(root),"XUI_PROJECT_DIR":str(root)}))
        self.enterContext(patch.object(panels,"vault",return_value=root))
        self.enterContext(patch.object(panels,"from_registry",return_value=[
            ("registered-tokyo","https://tokyo.invalid/path/",{},None)]))
        self.enterContext(patch.object(panels,"public_https",return_value={"public":False}))
        api = Mock()
        api.verify.return_value = {"panelVersion":"v3.12.0","xrayState":"running"}
        self.enterContext(patch.object(panels,"open_mcp",return_value=nullcontext(api)))
        found = panels.catalog(work)
        self.assertEqual(len(found),2)
        self.assertEqual(panels.deployment_dir(work,"a"*32),first)
        listing = panels.card(work,"list")
        model = card_model(listing)
        self.assertEqual([row["label"] for row in model["panels"]],["东京服务器"])
        self.assertEqual([row["label"] for row in model["offline"]],["美国服务器"])
        self.assertEqual(model["panels"][0]["ip"],"203.0.113.7")
        self.assertIsNone(model["offline"][0]["ip"])
        self.assertNotIn("fixture-first-secret",Path(listing["visualPath"]).read_text(encoding="utf-8"))
        detail = panels.card(work,"detail",model["panels"][0]["id"])
        display = card_model(detail)["selected"]
        self.assertEqual(display["url"],"https://tokyo.invalid:443/path/")
        self.assertIn({"label":"记录 IP","value":"203.0.113.7","secret":False},display["fields"])
        self.assertIn({"label":"本机保存的管理员密码","value":"fixture-first-secret","secret":True},display["fields"])
        self.assertIn({"label":"SSH 公钥路径（本机）","value":str(ssh_key.with_suffix(".pub")),"secret":False},display["fields"])
        self.assertNotIn("fixture-second-secret",Path(detail["visualPath"]).read_text(encoding="utf-8"))
        self.assertNotIn("fixture-first-secret",json.dumps(detail))

    def test_recorded_ip_handles_new_receipt_and_old_panel_records(self):
        domain = "https://panel.example.test/admin/"
        created = make_receipt({"name":"测试","domain":"panel.example.test","ip":"2001:db8::7","panel":"s-ui"},
                               {"kind":"existing","path":"/admin/","cert":"/etc/cert.pem","port":443})
        samples = [
            (created, created["url"], "2001:db8::7"),
            ({"expectedIp":"192.0.2.9"}, domain, "192.0.2.9"),
            ({"identity":"198.51.100.8"}, domain, "198.51.100.8"),
            ({}, "https://[2001:0db8:0::10]:8443/admin/", "2001:db8::10"),
            ({"identity":"panel.example.test"}, domain, None),
        ]
        for record,url,expected in samples:
            with self.subTest(url=url,expected=expected):
                self.assertEqual(panels.recorded_ip(record,url),expected)

    def test_detail_uses_local_status_and_refresh_probes_only_selected_panel(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        work = root/"work"
        self.enterContext(patch.object(panels,"vault",return_value=root))
        self.enterContext(patch.object(panels,"from_registry",return_value=[]))
        self.enterContext(patch.dict(os.environ,{"XUI_PROJECT_DIR":str(root)}))
        for index,name in enumerate(("first","other"),1):
            folder = work/"3x-ui-deploy"/f"{index:032x}"
            folder.mkdir(parents=True)
            save_private(folder/"result.bin",{"name":name,"kind":"created","url":f"https://{name}.invalid/admin/"})
        online = {"other.invalid"}
        https = self.enterContext(patch.object(panels,"public_https",side_effect=lambda host,*args,**kwargs:
                                              {"public":host in online}))
        first_id = next(row["id"] for row in panels.catalog(work) if row["name"]=="first")
        initial = card_model(panels.card(work,"detail",first_id))
        https.assert_not_called()
        self.assertIsNone(initial["panels"][0]["online"])
        self.assertEqual([row["label"] for row in initial["pending"]],["other"])

        panels.card(work,"list")
        self.assertEqual(https.call_count,2)
        https.reset_mock()
        online.clear()
        online.add("first.invalid")
        detail = card_model(panels.card(work,"detail",first_id))
        https.assert_not_called()
        self.assertFalse(detail["selectedRefreshed"])
        self.assertEqual({row["label"]:row["online"] for row in detail["panels"]},{"other":True,"first":False})

        refresh = card_model(panels.card(work,"refresh",first_id))
        self.assertEqual([call.args[0] for call in https.call_args_list],["first.invalid"])
        self.assertTrue(refresh["selectedRefreshed"])
        self.assertEqual({row["label"]:row["online"] for row in refresh["panels"]},{"first":True,"other":True})
        https.reset_mock()
        reopened = card_model(panels.card(work,"detail",first_id))
        https.assert_not_called()
        self.assertTrue(next(row["online"] for row in reopened["panels"] if row["id"]==first_id))

    def test_country_lookup_accepts_matching_public_ip_only(self):
        response = Mock(status=200)
        connection = Mock()
        connection.getresponse.return_value = nullcontext(response)
        with patch.object(panels,"HTTPSConnection",return_value=connection) as https:
            self.assertIsNone(panels.lookup_country("192.168.1.1"))
            https.assert_not_called()
            response.read.return_value = b'{"ip":"1.1.1.1","country":"AU"}'
            self.assertIsNone(panels.lookup_country("8.8.8.8"))
            response.read.return_value = b'{"ip":"2606:4700:0:0:0:0:0:1111","country":"US"}'
            self.assertEqual(panels.lookup_country("2606:4700::1111"),"US")
            connection.request.assert_called_with("GET","/2606:4700::1111")

    def test_list_shares_country_lookup_and_keeps_detail_and_remove_local(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        work = root/"work"
        for index,name in enumerate(("online","offline"),1):
            folder = work/"3x-ui-deploy"/f"{index:032x}"
            folder.mkdir(parents=True)
            save_private(folder/"result.bin",{"name":name,"kind":"created","url":f"https://{name}.invalid/admin/",
                                              "serverIp":"1.1.1.1"})
        self.enterContext(patch.object(panels,"vault",return_value=root))
        self.enterContext(patch.object(panels,"from_registry",return_value=[]))
        probe = self.enterContext(patch.object(panels,"public_https",side_effect=lambda host,*args,**kwargs:
                                             {"public":host=="online.invalid"}))
        lookup = self.enterContext(patch.object(panels,"lookup_country",return_value="AU"))
        listing = card_model(panels.card(work,"list"))
        self.assertEqual([row["countryCode"] for row in listing["panels"]+listing["offline"]],["AU","AU"])
        self.assertTrue(base64.b64decode(listing["flags"]["AU"]).startswith(b"\x89PNG"))
        lookup.assert_called_once_with("1.1.1.1")

        probe.reset_mock()
        source = listing["panels"][0]["id"]
        offline = listing["offline"][0]["id"]
        detail = card_model(panels.card(work,"detail",source))
        removed = card_model(panels.card(work,"remove",offline))
        self.assertEqual(detail["panels"][0]["countryCode"],"AU")
        self.assertEqual(removed["panels"][0]["countryCode"],"AU")
        probe.assert_not_called()
        lookup.assert_called_once_with("1.1.1.1")

        panels.card(work,"list")
        probe.assert_called_once()
        lookup.assert_called_once_with("1.1.1.1")
        with patch.object(panels,"time",return_value=panels.time()+panels.COUNTRY_TTL+1):
            panels.card(work,"refresh",source)
        self.assertEqual(lookup.call_count,2)

    def test_remove_offline_persists_across_workspaces_and_sources(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        workspaces = root/"workspaces"/"codex"
        work = workspaces/("1"*64)/"work"
        later = workspaces/("2"*64)/"work"
        base = "https://retired.invalid/admin/"
        receipt = work/"3x-ui-deploy"/("a"*32)/"result.bin"
        receipt.parent.mkdir(parents=True)
        save_private(receipt,{"kind":"created","name":"旧面板","url":base})
        original = receipt.read_bytes()
        self.enterContext(patch.dict(os.environ,{"XUI_DATA_HOME":str(root),"XUI_PROJECT_DIR":str(root)}))
        self.enterContext(patch.object(panels,"vault",return_value=root))
        registry = self.enterContext(patch.object(panels,"from_registry",return_value=[
            ("old-registration",base,{},None),("available","https://active.invalid/admin/",{},None)]))

        def availability(row, relay_only=False):
            online = row["name"]=="available"
            return {"id":row["id"],"label":row["name"],"kind":"3X-UI","online":online,"eligible":online}

        probe = self.enterContext(patch.object(panels,"probe",side_effect=availability))
        result = card_model(panels.card(work,"list"))
        retired = result["offline"][0]["id"]
        self.assertEqual(result["offline"][0]["label"],"旧面板")

        deletion = panels.card(work,"remove",retired)
        self.assertEqual(deletion["status"],"panel_removed")
        self.assertTrue(card_model(deletion)["removed"])
        self.assertEqual(card_model(deletion)["offline"],[])
        self.assertEqual(receipt.read_bytes(),original)

        late_receipt = later/"3x-ui-deploy"/("b"*32)/"result.bin"
        late_receipt.parent.mkdir(parents=True)
        save_private(late_receipt,{"kind":"existing","name":"从新项目找到的同一面板","url":"https://retired.invalid:443/admin"})
        registry.return_value[0] = ("new-registration",base,{},None)
        probe.reset_mock()
        for mode in ("list","relay"):
            fresh = panels.card(later,mode)
            self.assertEqual([row["label"] for row in fresh["panels"]],["available"])
            self.assertEqual(fresh["unavailable"],0)
        self.assertEqual([call.args[0]["name"] for call in probe.call_args_list],["available","available"])
        self.assertEqual(panels.card(later,"remove",retired)["status"],"panel_removed")

    def test_remove_requires_a_registered_identity(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(panels,"vault",return_value=root))
        with self.assertRaisesRegex(ValueError,"找不到该面板"):
            panels.remove_panels(["a"*32],[])
        self.assertEqual(panels.removed_ids(),set())

    def test_batch_removes_selected_panels_without_probing_and_reuses_last_status(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        work = root/"work"
        self.enterContext(patch.dict(os.environ,{"XUI_PROJECT_DIR":str(root)}))
        self.enterContext(patch.object(panels,"vault",return_value=root))
        self.enterContext(patch.object(panels,"from_registry",return_value=[]))
        online = {"keep-online.invalid"}
        probe = self.enterContext(patch.object(panels,"public_https",side_effect=lambda host,*args,**kwargs:
                                       {"public":host in online}))
        for index,key in enumerate(("remove-a","remove-b","keep","keep-online","recovered"),1):
            deploy = work/"3x-ui-deploy"/f"{index:032x}"
            deploy.mkdir(parents=True)
            save_private(deploy/"result.bin",{"kind":"created","name":key,"url":f"https://{key}.invalid/admin/"})

        ids = {row["name"]:row["id"] for row in panels.catalog(work)}
        listing = card_model(panels.card(work,"list"))
        self.assertIn("recovered",[row["label"] for row in listing["offline"]])
        online.add("recovered.invalid")
        probe.reset_mock()
        picks = [ids["remove-a"],ids["remove-b"],ids["remove-a"],ids["recovered"]]
        result = panels.card(work,"remove",*picks)
        model = card_model(result)
        probe.assert_not_called()
        self.assertEqual(result["removal"]["deleted"],3)
        self.assertEqual(model["removal"]["failures"],[])
        self.assertEqual([row["label"] for row in model["offline"]],["keep"])
        self.assertEqual([row["label"] for row in model["panels"]],["keep-online"])
        self.assertEqual(panels.removed_ids(),{ids["remove-a"],ids["remove-b"],ids["recovered"]})
        replay = panels.card(work,"remove",*picks)
        self.assertEqual(replay["removal"]["deleted"],0)
        self.assertEqual(replay["removal"]["alreadyRemoved"],3)
        probe.assert_not_called()

        online.add("keep.invalid")
        refreshed = card_model(panels.card(work,"list"))
        self.assertEqual(probe.call_count,2)
        self.assertEqual([row["label"] for row in refreshed["panels"]],["keep","keep-online"])

    def test_remove_without_a_previous_list_leaves_other_statuses_pending(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(panels,"vault",return_value=root))
        rows = [{"id":"a"*32,"kind":"3x-ui","name":"移除","model":{}},
                {"id":"b"*32,"kind":"s-ui","name":"待刷新","model":{}}]
        with patch.object(panels,"catalog",return_value=rows), patch.object(panels,"probe") as probe:
            result = panels.card(root/"work","remove","a"*32)
        probe.assert_not_called()
        self.assertEqual(result["pendingCount"],1)
        model = card_model(result)
        self.assertEqual([row["label"] for row in model["pending"]],["待刷新"])
        self.assertIsNone(model["pending"][0]["online"])
        self.assertEqual(model["offline"],[])

    def test_batch_reports_a_marker_write_failure_and_allows_retry(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(panels,"vault",return_value=root))
        first, second = "a"*32,"b"*32
        rows = [{"id":first,"name":"第一台"},{"id":second,"name":"第二台"}]

        def save(path, value):
            if path.stem==second:
                raise OSError("fixture directory error")
            save_private(path,value)

        with patch.object(panels,"save_private",side_effect=save):
            result = panels.remove_panels([first,second],rows)
        self.assertEqual(result,{"deleted":1,"alreadyRemoved":0,"failures":[
            {"label":"第二台","reason":"暂时无法保存本机删除记录"}]})
        self.assertEqual(panels.removed_ids(),{first})
        self.assertEqual(panels.remove_panels([first,second],rows),
                         {"deleted":1,"alreadyRemoved":1,"failures":[]})


class XrayPanel:
    def __init__(self):
        self.config = {"outbounds":[{"protocol":"freedom","tag":"direct"}],"routing":{"rules":[
            {"type":"field","domain":["full:exception.invalid"],"outboundTag":"direct"},
            {"type":"field","network":"tcp,udp","outboundTag":"direct"}]}}
        self.inbounds = [{"id":1,"tag":"first","protocol":"vless","enable":True,"port":443},
                         {"id":2,"tag":"other","protocol":"vless","enable":True,"port":8443}]
        self.writes = []
        self.proxy_ok = True
        self.route_ok = True

    def initialize(self):
        pass

    def request(self, method, payload, identifier):
        data = self.call(payload["name"],**payload["arguments"])
        return {"content":[{"type":"text","text":json.dumps(json.dumps(data))}]}

    def call(self, tool, **args):
        if tool=="get_server_status":
            return {"panelGuid":"native-identity","xray":{"state":"running"}}
        if tool=="get_xray_config":
            if args["kind"]=="template":
                return {"xraySetting":json.dumps(self.config),"outboundTestUrl":"https://example.test/"}
            return {**deepcopy(self.config),"inbounds":self.inbounds}
        if tool=="list_inbounds":
            return self.inbounds
        if tool=="test_outbounds":
            return [{"success":self.proxy_ok,"httpStatus":204,"delay":30,"egress":{"ipv4":"203.0.113.2"}}]
        if tool=="update_xray_template":
            self.config = deepcopy(args["xray_setting"])
            self.writes.append(self.config)
            return {}
        if tool=="call_api":
            assert args["path"]=="/xray/routeTest"
            form = args["form"]
            for rule in self.config["routing"]["rules"]:
                if rule.get("inboundTag") and (form["inboundTag"] not in rule["inboundTag"] or not self.route_ok):
                    continue
                if rule.get("domain") and "full:"+form["domain"] not in rule["domain"]:
                    continue
                if rule.get("network") and form["network"] not in rule["network"].split(","):
                    continue
                return {"matched":True,"outboundTag":rule["outboundTag"]}
        raise AssertionError(tool)


class RelayTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.work = self.root/"workspaces"/"codex"/("1"*64)/"work"
        self.row = {"id":"c"*32,"kind":"3x-ui","name":"香港演示"}
        self.panel = XrayPanel()
        self.enterContext(patch.object(relay,"find_panel",return_value=self.row))
        self.enterContext(patch.object(relay,"open_mcp",return_value=nullcontext(self.panel)))

    def form(self):
        return seal(card_model(relay.make_form(self.work,"chat",self.row["id"])),
                    {"inbound":1,"protocol":"socks5","address":"socks5://demo:fixture-relay-secret@203.0.113.10:1080",
                     "port":"","username":"","password":""},relay.HEADING)

    def test_xray_checks_controls_replays_and_recreates_receipt(self):
        wire = self.form()
        with self.assertRaisesRegex(ValueError,"原聊天"):
            relay.submit(self.work,"different-chat",wire)
        result = relay.submit(self.work,"chat",wire)
        self.assertEqual(result["status"],"relay_applied")
        self.assertEqual(len(self.panel.writes),1)
        self.assertEqual(self.panel.config["routing"]["rules"][1]["inboundTag"],["first"])
        self.assertEqual(self.panel.config["routing"]["rules"][1]["network"],"tcp")
        self.assertEqual(card_model(result)["egress"],"203.0.113.2")
        self.assertNotIn("fixture-relay-secret",Path(result["visualPath"]).read_text(encoding="utf-8"))
        state = self.work/"residential-relay"/wire.splitlines()[0].rsplit(" · ",1)[1]/"operation.bin"
        self.assertNotIn("fixture-relay-secret",json.dumps(read_private(state)))
        Path(result["visualPath"]).unlink()
        self.assertTrue(Path(relay.submit(self.work,"chat",wire)["visualPath"]).exists())
        self.assertEqual(len(self.panel.writes),1)

    def test_xray_failed_proxy_and_failed_route_leave_previous_config(self):
        original = deepcopy(self.panel.config)
        self.panel.proxy_ok = False
        with self.assertRaisesRegex(ValueError,"住宅代理访问测试地址"):
            relay.submit(self.work,"chat",self.form())
        self.assertEqual(self.panel.writes,[])
        self.panel.proxy_ok = True
        self.panel.route_ok = False
        with self.assertRaisesRegex(ValueError,"选路样本未通过"):
            relay.submit(self.work,"chat",self.form())
        self.assertEqual(self.panel.config,original)
        self.assertEqual(len(self.panel.writes),2)

    def test_sui_http_proof_missing_rolls_back_and_replay_writes_once(self):
        folder = self.work/"3x-ui-deploy"/("a"*32)
        folder.mkdir(parents=True)
        self.row.update(kind="s-ui",folder=folder,model={"name":"S-UI"})
        panel = ExamplePanel()
        self.enterContext(patch.object(relay,"SuiSession",return_value=panel))
        self.enterContext(patch.object(sui_routes,"wait_restart"))
        self.enterContext(patch.object(relay,"sui_receipt",side_effect=OSError))
        model = card_model(relay.make_form(self.work,"chat",self.row["id"]))
        wire = seal(model,{"inbound":1,"protocol":"http","address":"203.0.113.21:3128:demo:fixture-proxy-secret",
                           "port":"","username":"","password":""},relay.HEADING)
        panel.test_ok = False
        with self.assertRaisesRegex(ValueError,"连通性测试未通过"):
            relay.submit(self.work,"chat",wire)
        self.assertEqual(panel.writes,[("outbounds","new"),("outbounds","del")])
        panel.test_ok = True
        result = relay.submit(self.work,"chat",wire)
        self.assertEqual(result,relay.submit(self.work,"chat",wire))
        self.assertEqual(panel.writes[2:],[("outbounds","new"),("config","edit")])
        self.assertEqual(panel.config["route"]["rules"][-1]["inbound"],["in-one"])
        self.assertEqual(card_model(result)["relay"],True)


class HiddifyRelayPanel:
    def __init__(self):
        self.users = [
            {"id":7,"uuid":"77777777-7777-7777-7777-777777777777","name":"目标用户",
             "enable":True,"status":"active","preferred_outbound":2},
            {"id":8,"uuid":"88888888-8888-8888-8888-888888888888","name":"对照用户",
             "enable":True,"status":"active","preferred_outbound":None},
        ]
        self.outbounds = [
            {"id":2,"name":"原出站","mode":"direct","enabled":True,"is_default":False},
            {"id":1,"name":"Direct","mode":"direct","enabled":True,"is_default":True},
        ]
        self.events = []
        self.proxy_ok = True
        self.lose_patch = False
        self.lost_create = False

    def close(self):
        pass

    def api(self, endpoint, *, method="GET", payload=None):
        self.events.append((method,endpoint))
        if endpoint=="users/":
            return {"users":deepcopy(self.users),"outbounds":deepcopy(self.outbounds)}
        if endpoint=="outbounds/":
            if method=="POST":
                row = {"id":3, "name":payload["name"],"mode":payload["mode"],"enabled":payload["enabled"],
                       "host":payload["host"],"port":payload["port"],"username":payload["username"],
                       "has_password":bool(payload["password"]),"has_rules":False,"active":False,"is_default":False}
                assert payload["sites"]==payload["geosites"]==payload["rule_sets"]==[] and not payload["domestic"]
                assert len(self.outbounds)==2
                self.outbounds.insert(-1,row)
                if self.lost_create:
                    self.lost_create = False
                    raise TimeoutError("simulated missing create response")
            return {"managed_by_parent":False,"outbounds":deepcopy(self.outbounds),"addable_modes":["socks"],
                    **({"created_id":3} if method=="POST" else {})}
        if endpoint==f"users/{self.users[0]['uuid']}/":
            if method=="PATCH":
                assert payload=={"preferred_outbound":3}
                self.users[0].update(payload)
                if self.lose_patch:
                    self.lose_patch = False
                    raise TimeoutError("simulated missing bind response")
            return {"user":deepcopy(self.users[0])}
        if endpoint=="config-tester/":
            proxy = json.loads(payload["content"])["outbounds"][0]
            assert proxy["type"]=="socks" and proxy["server_port"]==1080
            self.probe_tag = proxy["tag"]
            return {"job":"a"*32}
        if endpoint.startswith("config-tester/"):
            return {"done":True,"events":[{"event":"result","index":0,"tag":self.probe_tag,
                                           "ok":self.proxy_ok,"status":204,"delay_ms":50}]}
        if endpoint=="apply/apply/":
            assert self.users[0]["preferred_outbound"]==3
            return {"log":"0-install.log","started":123}
        if endpoint.startswith("apply/log/"):
            return {"finished":True}
        if endpoint=="apply/":
            return {"running":[]}
        raise AssertionError((method,endpoint))


class HiddifyRelayTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.work = root/"work"
        folder = self.work/"3x-ui-deploy"/("b"*32)
        folder.mkdir(parents=True)
        self.row = {"id":"b"*32,"kind":"hiddify","name":"隔离测试","folder":folder}
        self.service = HiddifyRelayPanel()
        self.enterContext(patch.object(relay,"find_panel",return_value=self.row))
        self.enterContext(patch.object(h_relay,"open_relay",return_value=self.service))
        self.enterContext(patch.object(h_relay,"sample_user",return_value={
            "node":"VLESS","user":"目标用户","verified":True,"httpStatus":204,"egress":"203.0.113.17"}))

    def form(self, protocol="socks5"):
        model = card_model(relay.make_form(self.work,"chat",self.row["id"]))
        self.assertTrue(model["userScoped"])
        self.assertIn("目标用户",model["nodes"][0]["label"])
        return seal(model,{"inbound":7,"protocol":protocol,"address":"198.51.100.7","port":"1080",
                           "username":"demo","password":"private-hiddify-relay-secret"},relay.HEADING)

    def test_bind_existing_user_preserves_default_and_replays_lost_writes(self):
        wire = self.form()
        self.service.lost_create = True
        self.service.lose_patch = True
        with self.assertRaises(TimeoutError):
            relay.submit(self.work,"chat",wire)
        with self.assertRaises(TimeoutError):
            relay.submit(self.work,"chat",wire)
        result = relay.submit(self.work,"chat",wire)
        view = card_model(result)
        self.assertEqual(result["status"],"relay_applied")
        self.assertTrue(view["configVerified"])
        self.assertEqual(view["relayScope"],"user")
        self.assertEqual(view["egress"],"203.0.113.17")
        self.assertEqual(self.service.users[0]["preferred_outbound"],3)
        self.assertIsNone(self.service.users[1]["preferred_outbound"])
        self.assertTrue(self.service.outbounds[-1]["is_default"])
        self.assertNotIn("private-hiddify-relay-secret",json.dumps(view))
        token = wire.splitlines()[0].rsplit(" · ",1)[1]
        self.assertNotIn("proxy",read_private(self.work/"residential-relay"/token/"operation.bin"))
        relay.submit(self.work,"chat",wire)
        self.assertEqual(self.service.events.count(("POST","outbounds/")),1)
        self.assertEqual(self.service.events.count(("POST","apply/apply/")),1)
        self.assertEqual(len([e for e in self.service.events if e[0]=="PATCH"]),1)

    def test_invalid_proxy_and_changed_user_stop_before_writes(self):
        with self.assertRaisesRegex(ValueError,"SOCKS5"):
            relay.submit(self.work,"chat",self.form("http"))
        self.service.proxy_ok = False
        with self.assertRaisesRegex(ValueError,"未能通过住宅"):
            relay.submit(self.work,"chat",self.form())
        wire = self.form()
        self.service.users[0]["preferred_outbound"] = None
        with self.assertRaisesRegex(ValueError,"出口或启用状态已变"):
            relay.submit(self.work,"chat",wire)
        self.assertNotIn(("POST","outbounds/"),self.service.events)
        self.assertFalse(any(method=="PATCH" for method,_ in self.service.events))


class HiddifyProfiles(unittest.TestCase):
    def test_selectable_domains_use_native_modes_and_transport_state(self):
        session = Mock(host="local.invalid")
        session.api.return_value = [{"domain":"entry.invalid","mode":"direct","fake_mode":"valid"},
                                    {"domain":"cdn.invalid","mode":"cdn","fake_mode":"valid"},
                                    {"domain":"real.invalid","mode":"direct","fake_mode":"reality"}]
        switches = {name:{"enabled":True,"apply_mode":"nothing"} for key in PROFILES.values() for name in key.switches}
        choices = {row["id"]:row for row in options(switches,native_domains(session))}
        self.assertEqual(choices["vless-cdn-ws"]["domains"],["cdn.invalid"])
        self.assertEqual(choices["vless-reality"]["domains"],["real.invalid"])
        self.assertFalse(choices["vless-reality"]["blocked"])
        self.assertTrue(next(item for item in options() if item["id"]=="vless-reality")["blocked"])

    def test_exact_ws_choice_never_returns_other_transport_or_admin_host(self):
        session = HiddifySession("https://8.8.8.8/admin-path/11111111-1111-1111-1111-111111111111/","8.8.8.8")
        uuid = "22222222-2222-2222-2222-222222222222"
        links = [f"vless://{uuid}@edge.invalid:443/?security=tls&type=tcp",
                 f"vless://{uuid}@8.8.8.8:443/?security=tls&type=ws",
                 f"vless://{uuid}@edge.invalid:443/?security=tls&type=ws&path=%2Fexample"]
        plan = {"profile":"vless-cdn-ws", "family":"vless","uuid":uuid,"domain":"edge.invalid"}
        config = {"type":"vless","server":"edge.invalid","port":443,"uuid":uuid,"tls":True,
                  "network":"ws","ws-opts":{"path":"/example"}}
        bodies = {"/user/sub64/":base64.b64encode("\n".join(links).encode()),
                  "/user/clashmeta/":json.dumps({"proxies":[config]}).encode()}
        with patch.object(session,"request",side_effect=lambda method,path,auth:(200,None,bodies[path])),\
                patch.object(hiddify.shutil,"which",return_value=None):
            result = hiddify.deliver(session,"/user/",plan,Path("."))
            self.assertEqual(result["uri"],links[-1])
            self.assertTrue(result["subscriptions"]["clash"]["verified"])
            bodies.update({"/user/sub64/":base64.b64encode("\n".join(links[:2]).encode()),"/user/clashmeta/":b""})
            result = hiddify.deliver(session,"/user/",plan,Path("."))
        self.assertFalse(result.get("uri"))
        self.assertFalse(result["subscriptions"]["sub"]["verified"])


if __name__=="__main__":
    unittest.main()
