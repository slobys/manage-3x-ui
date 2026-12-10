"""Select and create a node through the installed S-UI panel's own API."""
import argparse
from base64 import b64decode, b64encode, urlsafe_b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from http.client import HTTPSConnection, HTTPException
from http.cookiejar import CookieJar
import json
from pathlib import Path
from queue import Empty, Full, LifoQueue
import re
import secrets
import ssl
from statistics import median
import sys
import time
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from card_file import script_json, write_fragment
from deploy_form import ASSETS, private_dir, read_private, save_private
from node_links import decode64
from node_receipt import render as render_receipt
from panel_deploy import locked
from sui_probe import verify_node
from sui_subscriptions import can_enable, subscription_results, subscription_target


PROFILES = {
    "vless-ws-tls": ("VLESS", "WebSocket + TLS", "TCP", "vless", "ws", "VL-WS"),
    "vless-vision-reality": ("VLESS", "TCP + Vision + REALITY", "TCP", "vless", None, "VL-VR"),
    "vless-tcp-reality": ("VLESS", "TCP + REALITY", "TCP", "vless", None, "VL-R"),
    "vless-grpc-reality": ("VLESS", "gRPC + REALITY", "TCP", "vless", "grpc", "VL-GR"),
    "vless-tcp-tls": ("VLESS", "TCP + TLS", "TCP", "vless", None, "VL"),
    "vless-vision-tls": ("VLESS", "TCP + Vision + TLS", "TCP", "vless", None, "VL-VISION"),
    "vless-grpc-tls": ("VLESS", "gRPC + TLS", "TCP", "vless", "grpc", "VL-GRPC"),
    "vless-upgrade-tls": ("VLESS", "HTTPUpgrade + TLS", "TCP", "vless", "httpupgrade", "VL-UP"),
    "vmess-ws-tls": ("VMess", "WebSocket + TLS", "TCP", "vmess", "ws", "VM-WS"),
    "vmess-tcp-tls": ("VMess", "TCP + TLS", "TCP", "vmess", None, "VM"),
    "vmess-grpc-tls": ("VMess", "gRPC + TLS", "TCP", "vmess", "grpc", "VM-GRPC"),
    "vmess-upgrade-tls": ("VMess", "HTTPUpgrade + TLS", "TCP", "vmess", "httpupgrade", "VM-UP"),
    "trojan-tcp-tls": ("Trojan", "TCP + TLS", "TCP", "trojan", None, "TJ"),
    "trojan-ws-tls": ("Trojan", "WebSocket + TLS", "TCP", "trojan", "ws", "TJ-WS"),
    "trojan-grpc-tls": ("Trojan", "gRPC + TLS", "TCP", "trojan", "grpc", "TJ-GRPC"),
    "trojan-upgrade-tls": ("Trojan", "HTTPUpgrade + TLS", "TCP", "trojan", "httpupgrade", "TJ-UP"),
    "hysteria2-tls": ("Hysteria 2", "UDP + TLS", "UDP", "hysteria2", None, "HY2"),
    "hysteria2-salamander": ("Hysteria 2", "UDP + TLS + Salamander", "UDP", "hysteria2", None, "HY2-SAL"),
    "ss2022-aes128": ("Shadowsocks", "2022 + AES-128-GCM", "TCP / UDP", "shadowsocks", None, "SS22-128"),
    "ss2022-aes256": ("Shadowsocks", "2022 + AES-256-GCM", "TCP / UDP", "shadowsocks", None, "SS22-256"),
    "tuic-bbr-tls": ("TUIC", "UDP + TLS + BBR", "UDP", "tuic", None, "TUIC-BBR"),
    "tuic-cubic-tls": ("TUIC", "UDP + TLS + Cubic", "UDP", "tuic", None, "TUIC-CUBIC"),
    "anytls-tcp": ("AnyTLS", "TCP + TLS", "TCP", "anytls", None, "ANYTLS"),
}
FAMILY_ALIASES = {"hy2":"hysteria2", "ss":"shadowsocks", "ss2022":"shadowsocks", "vlessreality":"reality"}
SS_KEY_LENGTH = {"ss2022-aes128":16,"ss2022-aes256":32}
VISION = "xtls-rprx-vision"
VISION_PROFILES = {"vless-vision-tls","vless-vision-reality"}
REALITY_HOST = "www.apple.com"
RECENT_REALITY_AGE = 24*60*60
REALITY_CANDIDATES = (
    REALITY_HOST, "www.cloudflare.com", "www.microsoft.com", "www.nvidia.com", "www.sony.com",
    "www.amazon.com", "aws.amazon.com", "dl.google.com", "www.amd.com", "www.intel.com", "www.samsung.com",
)
FINGERPRINT = {"enabled":True,"fingerprint":"chrome"}
VMESS_GRPC_CIPHER = "aes-128-gcm"
PREFERRED_NODE_PORTS = range(20000,30000)
TOKEN = r"[a-f0-9]{32}"
NEW_CLIENT = "新建独立客户端"
NEW_USER = "新建用户"


def profile_label(key):
    title, combination, *_ = PROFILES[key]
    return title + " + " + combination


class SuiSession:
    def __init__(self, receipt, *, timeout=12):
        if receipt.get("panel")!="s-ui" or not receipt.get("public") or not receipt.get("https"):
            raise ValueError("请使用本机已有并通过 HTTPS 验收的 S-UI 部署回执")
        url=urlsplit(receipt.get("url") or "")
        if (url.scheme!="https" or not url.hostname or url.username or url.query or url.fragment
                or not re.fullmatch(r"/[A-Za-z0-9_-]+/",url.path)):
            raise ValueError("S-UI 管理入口无效")
        self.receipt=receipt
        self.host=url.hostname
        self.port=url.port or 443
        self.origin="https://"+url.netloc
        self.prefix=url.path+"api/"
        self.cookies=CookieJar()
        self.context=ssl.create_default_context()
        self.connections=LifoQueue(maxsize=4)
        self.timeout=timeout

    def __enter__(self):
        try:
            self.request("login", values={"user":self.receipt["admin"],"pass":self.receipt["password"]})
        except Exception:
            self.close()
            raise
        return self

    def __exit__(self, *args):
        try:
            with suppress(OSError,HTTPException,ValueError):
                self.request("logout")
        finally:
            self.close()

    def close(self):
        while not self.connections.empty():
            self.connections.get_nowait().close()

    def exchange(self, request, target, data, *, fresh=False):
        try:
            connection = None if fresh else self.connections.get_nowait()
        except Empty:
            connection = None
        reused = connection is not None
        if not reused:
            connection = HTTPSConnection(self.host,self.port,context=self.context,timeout=self.timeout)
        keep = False
        try:
            connection.request(request.get_method(),target,body=data,headers=dict(request.header_items()))
            with connection.getresponse() as response:
                if response.status!=200:
                    raise ValueError(f"S-UI 接口返回 HTTP {response.status}，请检查登录状态和面板可达性")
                self.cookies.extract_cookies(response,request)
                body=response.read(4_000_001)
                if len(body)>4_000_000:
                    raise ValueError("S-UI 接口响应超过大小限制")
                keep=connection.sock is not None and not response.will_close
                return body
        except ConnectionError:
            # Only repeat reads on a stale pooled socket. A write may already have been applied.
            if reused and data is None and target!=self.prefix+"logout":
                return self.exchange(request,target,data,fresh=True)
            raise
        finally:
            if keep:
                try:
                    self.connections.put_nowait(connection)
                except Full:
                    connection.close()
            else:
                connection.close()

    def request(self, action, *, query=None, values=None):
        target=self.prefix+action+("?" + urlencode(query) if query else "")
        headers={"Accept":"application/json","Origin":self.origin,"X-Requested-With":"XMLHttpRequest"}
        data=None
        if values is not None:
            data=urlencode(values).encode()
            headers["Content-Type"]="application/x-www-form-urlencoded"
        request=Request(self.origin+target,data=data,headers=headers)
        self.cookies.add_cookie_header(request)
        try:
            result=json.loads(self.exchange(request,target,data))
        finally:
            if action=="restartApp":
                self.close()
        if not result.get("success"):
            message=str(result.get("msg","")).lower()
            if "address already in use" in message:
                raise ValueError("所选端口已被占用，请重新打开选择卡并使用其他端口")
            raise ValueError("S-UI 未接受本次操作，请查看面板状态后再试")
        return result.get("obj") or {}

    def rows(self, kind, identifier=None):
        return self.request(kind,query={"id":identifier} if identifier is not None else None).get(kind) or []

    def save(self, kind, data, *, action="new", init_client=None):
        values={"object":kind,"action":action,"data":json.dumps(data,ensure_ascii=False)}
        if init_client is not None:
            values["initUsers"]=str(init_client)
        return self.request("save",values=values)


def deployment(work, token):
    path=work/"3x-ui-deploy"/token/"result.bin"
    if not path.is_file():
        raise ValueError("找不到这张 S-UI 部署回执")
    return read_private(path)


def reserved_ports(session, rows, settings):
    return {row.get("listen_port") for row in rows}|{22,80,session.port,int(settings.get("subPort") or 0)}


def free_port(session, rows, settings):
    used=reserved_ports(session,rows,settings)
    available=[port for port in PREFERRED_NODE_PORTS if port not in used]
    if not available:
        available=[port for port in range(2053,65536) if port not in used]
    if not available:
        raise ValueError("面板没有可推荐的监听端口")
    return secrets.choice(available)


def node_form(work, thread, deploy_id, family=None):
    family=re.sub(r"[\s_-]+","",family.casefold()) if family else None
    family=FAMILY_ALIASES.get(family,family)
    profile_keys=[key for key,value in PROFILES.items()
                  if not family or value[3]==family or (family=="reality" and key.endswith("-reality"))]
    if not profile_keys:
        raise ValueError("此协议暂无 S-UI 创建方案。可选 VLESS、VMess、Trojan、Hysteria 2、Shadowsocks、TUIC、AnyTLS")
    receipt=deployment(work,deploy_id)
    with SuiSession(receipt) as session:
        rows=session.rows("clients")
        inbounds=session.rows("inbounds")
        settings=session.request("settings")
        port=free_port(session,inbounds,settings)
    allow_subscription=can_enable(settings,receipt,rows,inbounds)
    clients=[{"number":row["id"],"name":row["name"],"label":str(row.get("desc") or "").strip()[:32],
              "count":len(row.get("inbounds") or []),"status":"可用"}
             for row in rows if row.get("enable") and isinstance(row.get("name"),str)
             and re.fullmatch(r"[^\r\n]{1,64}",row["name"]) and type(row.get("id")) is int and row["id"]>0]
    token=secrets.token_hex(16)
    folder=private_dir(work/"s-ui-nodes"/token)
    profiles=[{"key":key,"label":profile_label(key),"title":PROFILES[key][0],
               "combination":PROFILES[key][1],"network":PROFILES[key][2]}
              for key in profile_keys]
    region=receipt.get("name")
    model={"subject":"S-UI · "+token,"family":profiles[0]["title"] if family else "S-UI",
           "region":" · ".join(part for part in ("S-UI",region) if part) if region!="S-UI" else "S-UI",
           "profiles":profiles,"recommended":profile_keys[0],"profile":None,
           "clients":clients,"client":None,
           "sui":{"defaultPort":port,
                  "enableSubscriptionPort":int(settings["subPort"]) if allow_subscription else None}}
    save_private(folder/"card.bin",{"thread":thread,"deploy":deploy_id,"issued":time.time(),"clients":clients,
                                    "family":family,"profiles":profile_keys,"allowSubscription":allow_subscription,
                                    "autoReality":True})
    stem="s-ui-node-"+token
    fragment=(ASSETS/"node-picker.html").read_text(encoding="utf-8").replace("__PICKER_ID__",stem)
    return {"status":"awaiting_choice","visualPath":str(write_fragment(folder,fragment.replace("__PUBLIC_MODEL__",script_json(model)),stem))}


def selected_client(record, value):
    if value in (NEW_USER,NEW_CLIENT):
        return 0
    for item in record["clients"]:
        if value in {f'{item["number"]} · {item["name"]}',f'{item["number"]} · {item.get("label") or item["name"]}'}:
            return item["number"]
    raise ValueError("用户与原卡不匹配，请在卡片中重新选择")


def reality_domain(value):
    try:
        domain=value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        domain=""
    label=r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(domain)>253 or not re.fullmatch(rf"(?:{label}\.)+[a-z][a-z0-9-]*[a-z0-9]",domain):
        raise ValueError(f"请填写 REALITY 握手域名，例如 {REALITY_HOST}")
    return domain


def measure_reality_host(session, host):
    samples=[]
    for _ in range(2):
        start=time.monotonic()
        try:
            reply=session.request("getCertPing",values={"domain":host,"port":"443"})
        except (OSError,HTTPException,ValueError):
            return None
        if not isinstance(reply,dict) or not reply.get("leafHash"):
            return None
        samples.append(time.monotonic()-start)
    return median(samples)


def rank_reality_hosts(session):
    with ThreadPoolExecutor(max_workers=5) as pool:
        measured=list(pool.map(lambda host:measure_reality_host(session,host),REALITY_CANDIDATES))
    ranked=sorted((seconds,host) for host,seconds in zip(REALITY_CANDIDATES,measured) if seconds is not None)
    return [host for _,host in ranked]


def recent_reality(deploy_dir):
    try:
        last=read_private(deploy_dir/"reality-recent.bin")
        domain=last.get("domain")
        age=time.time()-last["verifiedAt"]
        if domain in REALITY_CANDIDATES and 0<=age<=RECENT_REALITY_AGE:
            return domain
    except (OSError,ValueError,KeyError,TypeError,AttributeError):
        pass
    return None


def remember_verified_reality(deploy_dir, result):
    domain=(result.get("realitySelection") or {}).get("verifiedDomain")
    if domain in REALITY_CANDIDATES and result["nodeVerification"].get("verified") is True:
        with suppress(OSError,ValueError):
            save_private(deploy_dir/"reality-recent.bin",{"domain":domain,"verifiedAt":time.time()})


def new_reality(domain):
    key=X25519PrivateKey.generate()
    private=urlsafe_b64encode(key.private_bytes_raw()).decode().rstrip("=")
    public=urlsafe_b64encode(key.public_key().public_bytes_raw()).decode().rstrip("=")
    short_id=secrets.token_hex(8)
    return {"server":{"enabled":True,"server_name":domain,
                      "reality":{"enabled":True,"handshake":{"server":domain,"server_port":443},
                                 "private_key":private,"short_id":[short_id]}},
            "client":{"enabled":True,"server_name":domain,"utls":FINGERPRINT,
                      "reality":{"enabled":True,"public_key":public,"short_id":short_id}}}


def with_reality_target(plan, domain):
    server,client=plan["reality"]["server"],plan["reality"]["client"]
    handshake={**server["reality"]["handshake"],"server":domain}
    reality={"server":{**server,"server_name":domain,"reality":{**server["reality"],"handshake":handshake}},
             "client":{**client,"server_name":domain}}
    return {**plan,"realityDomain":domain,"reality":reality}


def make_plan(record, lines, token):
    if (not 4<=len(lines)<=6 or not lines[1].startswith("协议 · ")
            or not lines[2].startswith(("用户 · ","客户端 · ")) or not lines[3].startswith("端口 · ")):
        raise ValueError("请按节点卡提交完整的协议、用户和端口")
    label,client,raw_port=(line.split(" · ",1)[1] for line in lines[1:4])
    profile=next((key for key in record.get("profiles",PROFILES) if profile_label(key)==label),None)
    if profile is None or not re.fullmatch(r"[0-9]{1,5}",raw_port) or not 1<=int(raw_port)<=65535:
        raise ValueError("协议组合或端口无效")
    extras=lines[4:]
    domain=None
    reality=profile.endswith("-reality")
    automatic=reality and bool(record.get("autoReality"))
    if reality and not automatic:
        prefix="REALITY 握手域名 · "
        if not extras or not extras[0].startswith(prefix):
            raise ValueError("请从选择卡提交 REALITY 握手域名")
        domain=reality_domain(extras.pop(0).removeprefix(prefix))
    subscription=extras==["订阅 · 启用 HTTPS"]
    if extras and (not subscription or not record.get("allowSubscription")):
        raise ValueError("订阅选择与原卡不匹配，请重新打开表单")
    day=datetime.now(timezone(timedelta(hours=8))).strftime("%y%m%d")
    title,_,_,family,_,suffix=PROFILES[profile]
    client_id=selected_client(record,client)
    name=f"{day}-{suffix}-{token[:8]}"
    credential={"uuid":str(uuid4())} if family in ("vless","vmess","tuic") else {}
    if family not in ("vless","vmess"):
        length=SS_KEY_LENGTH.get(profile)
        credential["password"]=b64encode(secrets.token_bytes(length)).decode() if length else secrets.token_urlsafe(24)
    if profile in VISION_PROFILES:
        credential["flow"]=VISION
    description="Vision" if profile in VISION_PROFILES else "REALITY" if reality else title
    # The native subscription uses this username as a bearer secret.
    prefixes={"vless":"vl","vmess":"vm","trojan":"tj","hysteria2":"hy","shadowsocks":"ss","tuic":"tu","anytls":"at"}
    return {"profile":profile,"client":client_id,"port":int(raw_port),"name":name,
            "username":prefixes[family]+"-"+secrets.token_urlsafe(12),
            "description":f"{description} {int(raw_port)}","realityName":f"R-{int(raw_port)}-{token[:4]}",
            "credential":credential,"wsPath":"/"+token[:14],
            "extras":secrets.token_urlsafe(24),"ssServerKey":b64encode(secrets.token_bytes(SS_KEY_LENGTH[profile])).decode()
            if profile in SS_KEY_LENGTH else None,"enableSubscription":subscription,
            "subscriptionPath":secrets.token_urlsafe(24) if subscription else None,
            "realityDomain":domain,"reality":new_reality(domain or REALITY_HOST) if reality else None,
            "autoReality":automatic,
            "vmessSecurity":VMESS_GRPC_CIPHER if profile=="vmess-grpc-tls" else None,
            "tlsAlpn":["h3"] if family in ("hysteria2","tuic") else []}


def find(rows,key,value):
    return next((item for item in rows if item.get(key)==value),None)


def tls_profile(session, *, vision=False, alpn=None):
    cert,key=session.receipt.get("cert"),session.receipt.get("key")
    if not cert or not key:
        raise ValueError("部署回执中缺少可复用的证书路径")
    alpn=alpn or []
    profiles=session.rows("tls")
    for item in profiles:
        server,client=item.get("server") or {},item.get("client") or {}
        if (server.get("certificate_path")==cert and server.get("key_path")==key
                and server.get("enabled") is True and client.get("enabled") is True
                and server.get("server_name")==session.host
                and client.get("server_name")==session.host and client.get("insecure") is not True
                and not any((options.get(feature) or {}).get("enabled")
                            for options in (server,client) for feature in ("reality","ech"))
                and (server.get("alpn") or [])==alpn and (client.get("alpn") or [])==alpn
                and (not vision or client.get("utls")==FINGERPRINT)):
            return item["id"]
    base="TLS-Vision" if vision else "TLS-H3" if alpn else "TLS-Cert"
    taken={str(row.get("name") or "").casefold() for row in profiles}
    name=base
    for number in range(2,len(profiles)+2):
        if name.casefold() not in taken:
            break
        name=f"{base}-{number}"
    client={"enabled":True,"server_name":session.host,"insecure":False}
    server={"enabled":True,"server_name":session.host,"certificate_path":cert,"key_path":key}
    if vision:
        client["utls"]=FINGERPRINT
    if alpn:
        server["alpn"]=alpn
        client["alpn"]=alpn
    session.save("tls",{"name":name,"server":server,"client":client})
    item=find(session.rows("tls"),"name",name)
    if not item:
        raise ValueError("TLS 配置尚未回读成功，请重试原选择")
    return item["id"]


def reality_name(plan):
    return plan.get("realityName") or "Codex REALITY "+plan["name"]


def reality_profile(session, plan):
    config=plan["reality"]
    name=reality_name(plan)
    item=find(session.rows("tls"),"name",name)
    if not item:
        session.save("tls",{"name":name,**config})
        item=find(session.rows("tls"),"name",name)
    if not item or any(item.get(side)!=options for side,options in config.items()):
        raise ValueError("REALITY 配置回读不一致，请检查面板后重试原选择")
    return item


def compatible_reality(item, domain):
    if not item or not domain:
        return False
    server,client=item.get("server") or {},item.get("client") or {}
    server_options=server.get("reality") or {}
    client_options=client.get("reality") or {}
    private=server_options.get("private_key")
    short_id=client_options.get("short_id")
    if not isinstance(private,str) or not isinstance(short_id,str) or not re.fullmatch("[0-9a-fA-F]{16}",short_id):
        return False
    if (server!={"enabled":True,"server_name":domain,"reality":server_options}
            or server_options!={"enabled":True,"handshake":{"server":domain,"server_port":443},
                                "private_key":private,"short_id":server_options.get("short_id")}
            or not isinstance(server_options["short_id"],list) or short_id not in server_options["short_id"]):
        return False
    try:
        raw=b64decode(private+"="*(-len(private)%4),altchars=b"-_",validate=True)
        public=urlsafe_b64encode(X25519PrivateKey.from_private_bytes(raw).public_key().public_bytes_raw())
    except ValueError:
        return False
    return client=={"enabled":True,"server_name":domain,"utls":FINGERPRINT,
                    "reality":{"enabled":True,"public_key":public.decode().rstrip("="),"short_id":short_id}}


def automatic_reality_plan(session, plan, recent=None):
    domains=plan.get("realityTargets")
    strategy=plan.get("realityStrategy","ranked")
    if not domains:
        strategy="recent" if recent else "ranked"
        domains=[recent] if recent else rank_reality_hosts(session)
    if not domains:
        raise ValueError("所有候选的 TLS 探测均未通过，请重试原选择")
    selected=with_reality_target({**plan,"realityTargets":domains,"realityStrategy":strategy},
                                 plan.get("realityDomain") or domains[0])
    saved=find(session.rows("tls"),"name",reality_name(plan))
    # An interrupted retry may already have applied an authorized candidate to this dedicated TLS profile.
    if saved:
        active=(saved.get("server") or {}).get("server_name")
        if active in domains:
            candidate=with_reality_target(selected,active)
            if all(saved.get(side)==value for side,value in candidate["reality"].items()):
                return candidate
    return selected


def validate_reality_link(link, plan, transport):
    client=plan["reality"]["client"]
    reality=client["reality"]
    expected={"security":["reality"],"sni":[client["server_name"]],"fp":[client["utls"]["fingerprint"]],
              "pbk":[reality["public_key"]],"sid":[reality["short_id"]],"type":[transport or "tcp"]}
    if transport=="grpc":
        expected["serviceName"]=[inbound_options(plan,transport)["transport"]["service_name"]]
    uri=urlsplit(link)
    fields=parse_qs(uri.query)
    flow=[VISION] if plan["profile"] in VISION_PROFILES else None
    if (uri.scheme!="vless" or uri.port!=plan["port"] or fields.get("flow")!=flow
            or any(fields.get(key)!=value for key,value in expected.items())):
        raise ValueError("S-UI 导入链接中的 REALITY 参数与回读配置不一致")


def credential_key(profile, family):
    return "shadowsocks16" if profile=="ss2022-aes128" else family


def client_inbounds(session, row):
    ids=set(row.get("inbounds") or [])
    inbounds=session.rows("inbounds",",".join(map(str,sorted(ids)))) if ids else []
    if {item["id"] for item in inbounds}!=ids:
        raise ValueError("无法核对该用户原有的入站，请刷新用户列表后重选")
    return inbounds


def save_client_config(session, row, config):
    session.save("clients",{**row,"config":config},action="edit")
    updated=find(session.rows("clients",row["id"]),"id",row["id"])
    preserved=("name","enable","desc","remark","group","volume","expiry","created_at")
    if (not updated or any(updated.get(key)!=row.get(key) for key in preserved)
            or updated.get("config")!=config
            or set(updated.get("inbounds") or [])!=set(row.get("inbounds") or [])
            or not all(link in (updated.get("links") or []) for link in (row.get("links") or []))):
        raise ValueError("原用户的配置、绑定或链接未通过回读校验，请检查面板")
    return updated


def enable_client_vision(session, row):
    # The panel omits Vision for transported VLESS, but shares the setting across raw VLESS TLS inbounds.
    if any(
            item.get("type")=="vless" and item.get("tls_id") and not (item.get("transport") or {}).get("type")
            for item in client_inbounds(session,row)):
        raise ValueError("该用户原有的 VLESS 入站设置可能受 Vision 影响，请选择新建用户")
    config={**row["config"],"vless":{**row["config"]["vless"],"flow":VISION}}
    return save_client_config(session,row,config)


def node_client(session, record, plan, family, transport):
    key=credential_key(plan["profile"],family)
    if plan["client"]:
        snapshot=find(record["clients"],"number",plan["client"])
        row=find(session.rows("clients",plan["client"]),"id",plan["client"])
        if not row or not row.get("enable") or row.get("name")!=snapshot["name"]:
            raise ValueError("原用户已变化，请刷新用户列表后重选")
        configs=row.get("config") or {}
        if key not in configs:
            if any(item.get("type")==family for item in client_inbounds(session,row)):
                raise ValueError("补充协议凭据会影响该用户原有的同协议入站，请选择新建用户")
            return save_client_config(session,row,{**configs,key:{"name":row["name"],**plan["credential"]}})
        config=configs.get(key) or {}
        if not all(config.get(field) for field in plan["credential"] if field!="flow"):
            raise ValueError("该用户已有的协议凭据不完整，请从卡片选择新建用户")
        if family=="vless" and not transport:
            flow=config.get("flow")
            wants_vision=plan["profile"] in VISION_PROFILES
            if wants_vision and not flow:
                return enable_client_vision(session,row)
            if (flow==VISION)!=wants_vision:
                raise ValueError("该用户的 Vision 设置与所选方案不同，请选择新建用户")
        return row
    username=plan["username"]
    row=find(session.rows("clients"),"name",username)
    if not row:
        saved=session.save("clients",{"name":username,"enable":True,"volume":0,"expiry":0,
                                      "desc":plan.get("description",""),"inbounds":[],"links":[],
                                      "config":{key:{"name":username,**plan["credential"]}}})
        row=find(saved.get("clients") or [],"name",username) if isinstance(saved,dict) else None
        if not row:
            row=find(session.rows("clients"),"name",username)
    if row:
        row=find(session.rows("clients",row["id"]),"id",row["id"])
    config=((row or {}).get("config") or {}).get(key) or {}
    if (not row or row.get("name")!=username or not row.get("enable")
            or any(config.get(k)!=v for k,v in plan["credential"].items())):
        raise ValueError("用户或凭据未通过回读校验，请检查面板")
    return row


def inbound_options(plan, transport):
    profile=plan["profile"]
    if profile in SS_KEY_LENGTH:
        return {"method":f"2022-blake3-aes-{SS_KEY_LENGTH[profile]*8}-gcm","password":plan["ssServerKey"]}
    if profile=="hysteria2-salamander":
        return {"obfs":{"type":"salamander","password":plan["extras"]}}
    if profile.startswith("tuic-"):
        return {"congestion_control":profile.split("-")[1]}
    if transport=="grpc":
        options={"transport":{"type":transport,"service_name":"node"+plan["wsPath"].removeprefix("/")}}
        if plan.get("vmessSecurity"):
            options["out_json"]={"security":plan["vmessSecurity"]}
        return options
    if transport:
        return {"transport":{"type":transport,"path":plan["wsPath"]}}
    return {}


def matches_inbound_options(inbound, options):
    fields={key:value for key,value in options.items() if key!="out_json"}
    outbound=inbound.get("out_json") or {}
    return (all(inbound.get(key)==value for key,value in fields.items()) and
            all(outbound.get(key)==value for key,value in options.get("out_json",{}).items()))


def set_vmess_link_cipher(link, cipher):
    if not cipher or not link.startswith("vmess://"):
        return link
    config=json.loads(decode64(link.removeprefix("vmess://")))
    config["scy"]=cipher
    return "vmess://"+b64encode(json.dumps(config,ensure_ascii=False,separators=(",",":")).encode("utf-8")).decode("ascii")


def save_node(session, record, plan, folder):
    _,_,_,family,transport,_=PROFILES[plan["profile"]]
    rows=session.rows("inbounds")
    inbound=find(rows,"tag",plan["name"])
    port=plan["port"]
    settings=session.request("settings")
    if not inbound and port in reserved_ports(session,rows,settings):
        raise ValueError("该端口已用于面板、证书验证或其他入站，请换一个端口")
    client=node_client(session,record,plan,family,transport) if plan["client"] else None
    tls=0
    dedicated_plan=plan
    if plan.get("reality"):
        profiles=session.rows("tls")
        if inbound:
            profile=find(profiles,"id",inbound.get("tls_id"))
            domain=((profile or {}).get("server") or {}).get("server_name")
            if domain not in (plan.get("realityTargets") or [plan["realityDomain"]]) or not compatible_reality(profile,domain):
                raise ValueError("原入站的 REALITY 配置已变化，请检查面板")
        else:
            # Prefer an interrupted creation's own profile, then an existing compatible profile for this target.
            profile=find(profiles,"name",reality_name(plan))
            if profile:
                profile=reality_profile(session,plan)
            else:
                profile=next((item for item in profiles if compatible_reality(item,plan["realityDomain"])),None)
                if not profile:
                    profile=reality_profile(session,plan)
        tls=profile["id"]
        plan={**plan,"realityDomain":profile["server"]["server_name"],"reality":{key:profile[key] for key in ("server","client")}}
    elif family!="shadowsocks":
        tls=tls_profile(session,vision=plan["profile"] in VISION_PROFILES,alpn=plan.get("tlsAlpn"))
    if client is None:
        client=node_client(session,record,plan,family,transport)
    options=inbound_options(plan,transport)
    inbound_data={"type":family,"tag":plan["name"],"listen":"::","listen_port":port,"enable":True,"tls_id":tls,**options}
    if not inbound:
        saved=session.save("inbounds",inbound_data,init_client=client["id"])
        inbound=find(saved.get("inbounds") or [],"tag",plan["name"]) if isinstance(saved,dict) else None
        if not inbound:
            inbound=find(session.rows("inbounds"),"tag",plan["name"])
    if inbound:
        inbound=find(session.rows("inbounds",inbound["id"]),"id",inbound["id"])
    if (not inbound or inbound.get("type")!=family or inbound.get("listen_port")!=port
            or not inbound.get("enable") or (inbound.get("tls_id") or 0)!=tls
            or not matches_inbound_options(inbound,options)):
        raise ValueError("入站配置回读不一致，请检查当前面板状态")
    client=find(session.rows("clients",client["id"]),"id",client["id"])
    if not client or inbound["id"] not in (client.get("inbounds") or []):
        raise ValueError("尚未回读到用户绑定，请以同一张卡重试")
    return deliver_node(session,settings,plan,folder,inbound,client,dedicated_plan=dedicated_plan,record=record)


def probe_exports(session, settings, plan, folder, inbound, client):
    link=next((item.get("uri") for item in client.get("links") or []
               if item.get("type")=="local" and item.get("remark")==plan["name"]),None)
    if not link:
        raise ValueError("S-UI 尚未返回导入链接，请检查入站后重试原选择")
    _,_,_,family,transport,_=PROFILES[plan["profile"]]
    if plan.get("reality"):
        validate_reality_link(link,plan,transport)
    target, starting=subscription_target(session,settings,plan,client,inbound)
    client_link=set_vmess_link_cipher(link,plan.get("vmessSecurity"))
    credential=client["config"][credential_key(plan["profile"],family)]
    reality_client=(plan.get("reality") or {}).get("client")
    with ThreadPoolExecutor(max_workers=2) as executor:
        export=executor.submit(subscription_results,session,plan,client,inbound,link,target,starting)
        # Wait for the initial listener when it is still restarting. Existing subscriptions can probe in parallel.
        probe=None if starting else executor.submit(verify_node,session,inbound,credential,reality_client,
                                                   client_link,target,folder)
        subscriptions=export.result()
        proof=(probe.result() if probe else verify_node(session,inbound,credential,reality_client,client_link,
                                                         target,folder))
    return client_link,subscriptions,proof


def preserves_verification(original, exports):
    return exports[2]["verified"] and all(not previous.get("verified") or exports[1][key].get("verified")
                                         for key,previous in original[1].items())


def switch_reality_profile(session, inbound, client, tls_id):
    session.save("inbounds",{**inbound,"tls_id":tls_id},action="edit")
    current=find(session.rows("inbounds",inbound["id"]),"id",inbound["id"])
    user=find(session.rows("clients",client["id"]),"id",client["id"])
    old_links=[item for item in client["links"] if item.get("remark")!=inbound["tag"]]
    if (not current or current.get("tls_id")!=tls_id or not user or
            not all(item in (user.get("links") or []) for item in old_links)):
        raise ValueError("切换新入站的 REALITY 配置时回读失败")
    return current,user


def try_reality_from_shared(session, plan, folder, inbound, client, original, dedicated_plan):
    shared_id=inbound["tls_id"]
    alternatives=[domain for domain in plan["realityTargets"] if domain!=plan["realityDomain"]]
    prepared=dedicated_plan["realityDomain"]
    alternate=prepared if prepared in alternatives else alternatives[0]
    candidate=with_reality_target({**dedicated_plan,"enableSubscription":False},alternate)
    private=reality_profile(session,candidate)
    if private["id"]==shared_id:
        return original
    accepted=False
    try:
        updated,user=switch_reality_profile(session,inbound,client,private["id"])
        exports=probe_exports(session,session.request("settings"),candidate,folder,updated,user)
        if not preserves_verification(original,exports):
            # This private profile can now be tried with the remaining ranked targets.
            candidate["realityTargets"]=alternatives
            exports=try_reality_targets(session,candidate,folder,updated,user,exports)
        accepted=preserves_verification(original,exports)
        return exports if accepted else original
    finally:
        if not accepted:
            switch_reality_profile(session,inbound,client,shared_id)
            if not any(row.get("tls_id")==private["id"] for kind in ("inbounds","services") for row in session.rows(kind)):
                session.save("tls",private["id"],action="del")


def try_reality_targets(session, plan, folder, inbound, client, original, dedicated_plan=None):
    tls_id=inbound["tls_id"]
    baseline=find(session.rows("tls"),"id",tls_id)
    if not baseline:
        return original
    if (baseline.get("name")!=reality_name(plan)
            or any(baseline.get(side)!=config for side,config in plan["reality"].items())
            or any(row.get("tls_id")==tls_id and row.get("id")!=inbound["id"] for row in session.rows("inbounds"))
            or any(row.get("tls_id")==tls_id for row in session.rows("services"))):
        if dedicated_plan is not None and baseline.get("name")!=reality_name(plan):
            return try_reality_from_shared(session,plan,folder,inbound,client,original,dedicated_plan)
        return original
    baseline=baseline.copy()
    previous_links=[item for item in client["links"] if item.get("remark")!=plan["name"]]
    settings=session.request("settings")
    changed=False
    accepted=False
    try:
        for domain in plan["realityTargets"]:
            if domain==plan["realityDomain"]:
                continue
            candidate=with_reality_target({**plan,"enableSubscription":False},domain)
            changed=True
            session.save("tls",{**baseline,**candidate["reality"]},action="edit")
            active=find(session.rows("tls"),"id",tls_id)
            if not active or any(active.get(side)!=value for side,value in candidate["reality"].items()):
                raise ValueError("REALITY 候选配置回读不一致，请检查面板")
            updated=find(session.rows("clients",client["id"]),"id",client["id"])
            if not updated or not all(item in (updated.get("links") or []) for item in previous_links):
                raise ValueError("原用户的链接回读不一致，请检查面板")
            exports=probe_exports(session,settings,candidate,folder,inbound,updated)
            if preserves_verification(original,exports):
                plan.update(realityDomain=domain,reality=candidate["reality"])
                accepted=True
                return exports
        return original
    finally:
        if changed and not accepted:
            session.save("tls",baseline,action="edit")
            restored=find(session.rows("tls"),"id",tls_id)
            if not restored or any(restored.get(side)!=baseline[side] for side in ("server","client")):
                raise ValueError("REALITY 原配置回读不一致，请检查面板")


def deliver_node(session, settings, plan, folder, inbound, client, *, dedicated_plan=None, record=None):
    exports=probe_exports(session,settings,plan,folder,inbound,client)
    proof=exports[2]
    if (dedicated_plan and plan.get("autoReality") and not proof["verified"]
            and proof.get("attempted")):
        if plan.get("realityStrategy")=="recent" and not plan.get("realityRankedAfterFailure"):
            ranked=rank_reality_hosts(session)
            candidates=list(dict.fromkeys([*plan["realityTargets"],*ranked]))
            expanded={"realityTargets":candidates,"realityRankedAfterFailure":True}
            plan={**plan,**expanded}
            dedicated_plan={**dedicated_plan,**expanded}
            # Persist all newly authorized candidates before changing the new inbound.
            record["plan"]=dedicated_plan
            save_private(folder/"card.bin",record)
        if len(plan["realityTargets"])>1:
            exports=try_reality_targets(session,plan,folder,inbound,client,exports,dedicated_plan)
    link,subscriptions,proof=exports
    info={"name":plan["name"],"protocol":profile_label(plan["profile"]),"region":"S-UI",
          "account":client.get("desc") or client["name"],
          "port":inbound["listen_port"],"id":inbound["id"],"created":True}
    path=render_receipt(info,{**proof,"uri":link,"subscriptions":subscriptions},folder)
    result={"status":"created","visualPath":str(path),"profile":plan["profile"],"port":inbound["listen_port"],
            "nodeVerification":proof,
            "subscriptions":{kind:{key:value for key,value in item.items() if key!="url"}
                             for kind,item in subscriptions.items()}}
    if plan.get("reality"):
        selection={"strategy":plan.get("realityStrategy","manual") if dedicated_plan else "recheck",
                   "rankedAfterFailure":bool(plan.get("realityRankedAfterFailure"))}
        if proof["verified"]:
            selection["verifiedDomain"]=parse_qs(urlsplit(link).query)["sni"][0]
        result["realitySelection"]=selection
    return result


def node_reply(work, thread, wire):
    lines=wire.strip().splitlines()
    match=re.fullmatch(r"(创建节点|刷新(?:用户|客户端)|取消创建) · S-UI · ("+TOKEN+")",lines[0] if lines else "")
    if not match:
        raise ValueError("请从 S-UI 节点选择卡提交操作")
    action,token=match.groups()
    folder=work/"s-ui-nodes"/token
    path=folder/"card.bin"
    if not path.is_file():
        raise ValueError("找不到本聊天的节点选择卡")
    with locked(folder):
        record=read_private(path)
        if record["thread"]!=thread or time.time()-record["issued"]>86400 or record.get("cancelled"):
            raise ValueError("此节点选择卡已失效，请重新打开表单")
        if record.get("result"):
            return record["result"]
        if action=="取消创建":
            record["cancelled"]=True
            save_private(path,record)
            return {"status":"cancelled"}
        if action in ("刷新用户","刷新客户端"):
            return node_form(work,thread,record["deploy"],record.get("family"))
        plan=make_plan(record,lines,token)
        if record.get("plan"):
            keys=("profile","client","port","enableSubscription","autoReality")
            if not plan.get("autoReality"):
                keys+=("realityDomain",)
            if any(plan.get(key,False)!=record["plan"].get(key,False) for key in keys):
                raise ValueError("此卡已提交过其他选择，请打开新卡调整选项")
            plan=record["plan"]
        else:
            record["plan"]=plan
            save_private(path,record)
        receipt=deployment(work,record["deploy"])
        deploy_dir=work/"3x-ui-deploy"/record["deploy"]
        with locked(deploy_dir), SuiSession(receipt) as session:
            if plan.get("autoReality"):
                plan=automatic_reality_plan(session,plan,recent_reality(deploy_dir))
                record["plan"]=plan
                save_private(path,record)
            result=save_node(session,record,plan,folder)
            remember_verified_reality(deploy_dir,result)
        record["result"]=result
        save_private(path,record)
        return result


def verify_reply(work, thread, token):
    folder=work/"s-ui-nodes"/token
    path=folder/"card.bin"
    if not path.is_file():
        raise ValueError("找不到原节点结果卡")
    with locked(folder):
        record=read_private(path)
        if record["thread"]!=thread or not record.get("result") or not record.get("plan"):
            raise ValueError("请在原聊天中复验已经创建的 S-UI 节点")
        plan={**record["plan"],"enableSubscription":False}
        receipt=deployment(work,record["deploy"])
        deploy_dir=work/"3x-ui-deploy"/record["deploy"]
        with locked(deploy_dir), SuiSession(receipt) as session:
            row=find(session.rows("inbounds"),"tag",plan["name"])
            inbound=find(session.rows("inbounds",row["id"]),"id",row["id"]) if row else None
            _,_,_,family,transport,_=PROFILES[plan["profile"]]
            if (not inbound or not inbound.get("enable") or inbound.get("listen_port")!=plan["port"]
                    or inbound.get("type")!=family
                    or not matches_inbound_options(inbound,inbound_options(plan,transport))):
                raise ValueError("原节点已变化或停用，请检查面板")
            client_id=plan["client"]
            if not client_id:
                account=find(session.rows("clients"),"name",plan["username"])
                client_id=account["id"] if account else None
            client=find(session.rows("clients",client_id),"id",client_id) if client_id else None
            if not client or not client.get("enable") or inbound["id"] not in (client.get("inbounds") or []):
                raise ValueError("原用户或入站绑定已变化，请检查面板")
            if plan.get("reality"):
                active=find(session.rows("tls"),"id",inbound.get("tls_id"))
                options=(active or {}).get("client") or {}
                domain=options.get("server_name")
                if not domain or not (options.get("reality") or {}).get("enabled"):
                    raise ValueError("原节点的 REALITY 配置已变化，请检查面板")
                plan["reality"]={key:active[key] for key in ("server","client")}
                plan["realityDomain"]=domain
            result=deliver_node(session,session.request("settings"),plan,folder,inbound,client)
            remember_verified_reality(deploy_dir,result)
        record["result"]=result
        save_private(path,record)
        return result


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=("form","reply","verify"))
    parser.add_argument("thread")
    parser.add_argument("deploy_id",nargs="?")
    parser.add_argument("family",nargs="?")
    args=parser.parse_args()
    work=Path.cwd()/"work"
    try:
        if args.mode in ("form","verify"):
            if not re.fullmatch(TOKEN,args.deploy_id or ""):
                raise ValueError("请提供有效的 S-UI 部署或选择卡 ID")
            result=(node_form(work,args.thread,args.deploy_id,args.family) if args.mode=="form"
                    else verify_reply(work,args.thread,args.deploy_id))
        else:
            result=node_reply(work,args.thread,sys.stdin.buffer.read(8193).decode("utf-8-sig"))
    except (OSError,HTTPException,ValueError,KeyError,TypeError) as error:
        message=str(error)
        result={"status":"error","message":message if type(error) is ValueError and message and ord(message[0])>127
                else "S-UI 连接或回读失败，请检查面板并从原卡重试"}
    print(json.dumps(result,ensure_ascii=True))


if __name__=="__main__":
    main()
