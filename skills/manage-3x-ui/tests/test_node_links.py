import base64
import json
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from urllib.parse import quote,urlencode

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from hy2_local import prepare
from node_links import agrees,outbound,parse_link
from subscriptions import check_body,clash_matches,public_url,verify


HOST="node.example"
AUTH="00000000-0000-4000-8000-123456789abc"
PUB="test-public-key"
SID="0123456789abcdef"
BASE={"protocol":"vless","port":443,"network":"tcp","security":"reality","auth":AUTH,"publicKey":PUB,
      "shortIds":[SID],"names":["sni.example"],"flow":"xtls-rprx-vision"}
LINK="vless://"+AUTH+"@"+HOST+":443?"+urlencode(dict(type="tcp",security="reality",sni="sni.example",sid=SID,pbk=PUB,fp="chrome",flow=BASE["flow"]))
CLASH={"type":"vless","server":HOST,"port":443,"network":"tcp","uuid":AUTH,"tls":True,"servername":"sni.example","flow":BASE["flow"],
       "reality-opts":{"public-key":PUB,"short-id":SID}}


class ProtocolTests(unittest.TestCase):
    def test_sip022_both_panel_encodings_with_reserved_base64_characters(self):
        method="2022-blake3-aes-128-gcm"
        first=base64.b64encode(b"\xff"*16).decode()
        second=base64.b64encode(b"\xfb"*16).decode()
        plain=method+":"+first+":"+second
        for user in (":".join(quote(s,safe="") for s in (method,first,second)),base64.urlsafe_b64encode(plain.encode()).decode().rstrip("=")):
            p=parse_link("ss://"+user+"@node.example:443?type=tcp")
            result=outbound(p)["settings"]["servers"][0]
            self.assertEqual((result["method"],result["password"]),(method,first+":"+second))

    def test_psk_lengths_and_uniqueness(self):
        with tempfile.TemporaryDirectory() as d:
            for key,n in [("ss-2022-aes128",16),("ss-2022-aes256",32)]:
                a=prepare(dict(create=True,region="HK",profile=key,code="SS",timeZone="Asia/Shanghai",turnKey="x"),Path(d))
                self.assertNotEqual(a["serverPassword"],a["auth"])
                for x in (a["serverPassword"],a["auth"]): self.assertEqual(len(base64.b64decode(x,validate=True)),n)

    def test_xhttp_panel_extra_is_preserved_and_compared(self):
        base=LINK.replace("type=tcp","type=xhttp").replace("&flow=xtls-rprx-vision","")
        good=base+"&"+urlencode({"mode":"auto","path":"/a","x_padding_bytes":"100-200",
              "extra":json.dumps({"mode":"auto","xPaddingBytes":"100-200"})})
        p=parse_link(good)
        self.assertEqual(outbound(p)["streamSettings"]["xhttpSettings"]["xPaddingBytes"],"100-200")
        self.assertTrue(agrees(p,dict(BASE,network="xhttp",path="/a",mode="auto",flow="",padding="100-200"),[HOST]))
        with self.assertRaises(ValueError):parse_link(base+"&extra="+quote('{"downloadSettings":{"address":"elsewhere"}}'))

    def test_wrong_identity_and_insecure_options(self):
        self.assertFalse(agrees(parse_link(LINK.replace(PUB,"another")),BASE,[HOST]))
        with self.assertRaises(ValueError):parse_link(LINK+"&allowInsecure=true")
        with self.assertRaises(ValueError):parse_link(LINK+"&sid=other")

    def test_raw_and_base64_sub_and_mihomo_match_only_the_requested_identity(self):
        import yaml
        for raw in ((LINK+"\n").encode(),base64.b64encode((LINK+"\n").encode())):check_body(raw,"sub",BASE,[HOST])
        check_body(yaml.safe_dump({"proxies":[dict(CLASH,uuid="wrong"),CLASH]}).encode(),"clash",BASE,[HOST])
        with self.assertRaises(ValueError):check_body(yaml.safe_dump({"proxies":[dict(CLASH,uuid="wrong")]}).encode(),"clash",BASE,[HOST])
        with self.assertRaises(ValueError):check_body(LINK.replace(SID,"deadbeef").encode(),"sub",BASE,[HOST])

    def test_configured_prefix_and_reverse_proxy_origin_and_disabled_formats(self):
        cfg=dict(subEnable=True,subClashEnable=True,subURI="https://public.example:8443/mysub",subClashPath="/format/")
        self.assertEqual(public_url(cfg,"sub","one/two"),"https://public.example:8443/mysub/one%2Ftwo")
        self.assertEqual(public_url(cfg,"clash","user"),"https://public.example:8443/format/user")
        self.assertEqual(public_url(dict(cfg,subClashURI="https://clash.example/c"),"clash","user"),"https://clash.example/c/user")
        self.assertIsNone(public_url(dict(cfg,subClashEnable=False),"clash","user"))

    def test_clash_transport_cipher_and_obfuscation_cannot_change(self):
        p={"server":HOST,"port":443,"type":"ss","password":"pw","cipher":"aes-128-gcm"}
        e={"protocol":"shadowsocks","port":443,"auth":"pw","method":"aes-128-gcm","network":"tcp","security":"none"}
        self.assertTrue(clash_matches(p,e,[HOST]))
        self.assertFalse(clash_matches(dict(p,plugin="obfs"),e,[HOST]))
        vm={"type":"vmess","server":HOST,"port":443,"uuid":AUTH,"network":"ws","tls":True,"servername":HOST,"cipher":"auto",
            "ws-opts":{"path":"/a","headers":{"Host":HOST}}}
        want={"protocol":"vmess","port":443,"auth":AUTH,"network":"ws","security":"tls","sni":HOST,"path":"/a","wsHost":HOST}
        self.assertTrue(clash_matches(vm,want,[HOST]))
        self.assertFalse(clash_matches(dict(vm,alterId=1),want,[HOST]))
        self.assertFalse(clash_matches(vm,dict(want,wsHost="other.example"),[HOST]))
        hy={"type":"hysteria2","port":443,"server":HOST,"sni":HOST,"password":"pw","obfs":"salamander","obfs-password":"mask"}
        want={"protocol":"hysteria","port":443,"auth":"pw","sni":HOST,"obfs":"mask"}
        self.assertTrue(clash_matches(hy,want,[HOST]))
        self.assertFalse(clash_matches(dict(hy,obfs="other"),want,[HOST]))

    def test_real_loopback_fetch_handles_partial_failure_and_hides_urls_in_verify(self):
        import yaml
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith("/redirect/"):
                    self.send_response(302);self.send_header("Location","/unexpected");self.end_headers();return
                matches={"/sub/user":base64.b64encode(LINK.encode()),"/clash/user":yaml.safe_dump({"proxies":[CLASH]}).encode()}
                self.send_response(200 if self.path in matches else 404);self.end_headers();self.wfile.write(matches.get(self.path,b""))
            def log_message(self,*args): pass
        srv=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        th=threading.Thread(target=srv.serve_forever,daemon=True);th.start()
        try:
            cfg=dict(subEnable=True,subClashEnable=True,subPort=srv.server_port,fallbackHost="127.0.0.1",tls=False,subPath="/sub/",subClashPath="/clash/")
            good=verify(cfg,"user",BASE,[HOST],False)
            self.assertTrue(all(r["verified"] and "url" not in r for r in good.values()))
            mixed=verify(dict(cfg,subClashPath="/redirect/"),"user",BASE,[HOST],True)
            self.assertTrue(mixed["sub"]["verified"]);self.assertTrue(mixed["sub"]["url"].endswith("/sub/user"))
            self.assertFalse(mixed["clash"]["verified"]);self.assertEqual(mixed["clash"]["httpStatus"],302)
        finally:
            srv.shutdown();srv.server_close();th.join(2)


if __name__=="__main__":unittest.main()
