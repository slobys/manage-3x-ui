"""Use the pinned Hiddify admin login and HTTPS API with the deployment's peer identity."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
import hashlib
from html.parser import HTMLParser
from http.client import HTTPException
from http.cookiejar import CookieJar
import ipaddress
import json
import re
import ssl
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import Request
from https_pool import HTTPSPool


UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
ADMIN_PATH = re.compile(rf"/([A-Za-z0-9_-]{{1,128}})/({UUID})/", re.I)
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
LIMIT = 4_000_000


class HiddifyResponse(Exception):
    def __init__(self, status):
        self.status = status
        super().__init__(f"Hiddify HTTP {status}")


class LoginForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.inside = False
        self.csrf = None

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "form":
            self.inside = attributes.get("id") == "login-form" and not attributes.get("action")
        if self.inside and tag == "input" and attributes.get("name") == "csrf_token":
            self.csrf = attributes.get("value")

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside = False


class HiddifySession:
    def __init__(self, admin_url, expected_ip, leaf="", *, timeout=15):
        url = urlsplit(admin_url)
        path = ADMIN_PATH.fullmatch(url.path)
        if (url.scheme != "https" or not url.hostname or url.port not in (None,443)
                or url.username is not None or url.query or url.fragment or not path):
            raise ValueError("Hiddify 官方管理员入口格式有误")
        self.admin_path, self.uuid = path.groups()
        self.host = url.hostname
        self.origin = f"https://{url.netloc}"
        self.ip = ipaddress.ip_address(expected_ip)
        self.leaf = leaf
        self.context = ssl.create_default_context()
        self.cookies = CookieJar()
        self.csrf = None
        self.tls_verified = False
        self.public_status = None
        self.timeout = timeout
        self.transport = HTTPSPool(self.host,443,self.context,timeout,self.cookies,verify_peer=self.verify_peer)

    def close(self):
        self.transport.close()

    def verify_peer(self, sock):
        if ipaddress.ip_address(sock.getpeername()[0]) != self.ip:
            raise ValueError("Hiddify HTTPS 地址已指向其他服务器")
        if self.leaf and hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest() != self.leaf:
            raise ValueError("Hiddify HTTPS 证书与 VPS 回读不同")
        self.tls_verified = True

    def safe_target(self, url):
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or parsed.hostname != self.host or parsed.port not in (None,443)
                or parsed.username is not None or parsed.fragment):
            raise ValueError("Hiddify 响应指向了不同的 HTTPS 站点")
        return parsed.path + ("?" + parsed.query if parsed.query else "")

    def request(self, method, target, *, data=None, content_type=None, auth=True, referer=None):
        if not target.startswith("/") or target.startswith("//"):
            raise ValueError("Hiddify 请求路径有误")
        url = self.origin + target
        headers={"User-Agent":CHROME}
        if data is not None:
            headers.update({"Content-Type":content_type,"Origin":self.origin,
                            "Referer":referer or self.origin + "/" + self.admin_path + "/admin/v2/"})
            if self.csrf:
                headers["X-CSRFToken"] = self.csrf
        request = Request(url,data=data,method=method,headers=headers)
        return self.transport.read(request,LIMIT,retry_read=method=="GET",auth=auth)

    def login(self, password):
        target = f"/{self.admin_path}/{self.uuid}/"
        prefix = f"/{self.admin_path}/"
        for _ in range(4):
            status, location, content = self.request("GET",target)
            if status not in (301,302,303,307,308):
                break
            next_target = self.safe_target(urljoin(self.origin+target,location or ""))
            if not next_target.startswith(prefix) or next_target == target:
                raise ValueError("Hiddify 登录跳转超出了管理员入口")
            target = next_target
        self.public_status = status
        if status != 200:
            raise HiddifyResponse(status)
        if password:
            form = LoginForm()
            form.feed(content.decode("utf-8"))
            # Password-bearing deployments must prove a fresh password login.
            if not form.csrf:
                raise ValueError("官方 Hiddify 登录页缺少有效的密码表单")
            self.csrf = form.csrf
            body = urlencode({"username":self.uuid,"password":password,"csrf_token":self.csrf,
                              "next":prefix+"admin/v2/"}).encode()
            status, location, _ = self.request("POST",target,data=body,content_type="application/x-www-form-urlencoded",
                                               referer=self.origin+target)
            if status not in (302,303):
                raise HiddifyResponse(status)
            if not self.safe_target(urljoin(self.origin+target,location or "")).startswith(prefix):
                raise ValueError("Hiddify 登录响应超出了管理员入口")
        me = self.api("me/")
        if me.get("uuid","").lower() != self.uuid.lower() or me.get("mode") != "super_admin":
            raise ValueError("Hiddify 管理员身份回读不一致")

    def api(self, endpoint, *, method="GET", payload=None, expected=dict):
        body = json.dumps(payload).encode() if payload is not None else None
        path = f"/{self.admin_path}/api/v2/admin/{endpoint}"
        status, _, content = self.request(method,path,data=body,content_type="application/json")
        if status not in (200,201):
            raise HiddifyResponse(status)
        result = json.loads(content)
        if not isinstance(result,expected):
            raise ValueError("Hiddify 管理接口返回了无效数据")
        return result


CLIENT_ERRORS = (OSError, HTTPException, ValueError, HiddifyResponse)


def user_base(session, metadata, uuid):
    if not isinstance(uuid, str) or not re.fullmatch(UUID,uuid,re.I):
        raise ValueError("Hiddify 用户标识无效")
    entries=metadata.get("link_domains")
    for entry in entries if isinstance(entries,list) else ():
        base=entry.get("base") if isinstance(entry,dict) else None
        if isinstance(base,str):
            with suppress(ValueError):
                path=session.safe_target(base)
                if re.fullmatch(r"/[A-Za-z0-9_-]{1,128}/",path):
                    return path+uuid+"/"
    raise ValueError("Hiddify 未返回同一 HTTPS 地址的用户入口")


def read_sub(session, path):
    try:
        status, _, body=session.request("GET",path,auth=False)
        return status,body if status==200 else b""
    except CLIENT_ERRORS:
        return None,b""


def subscription_exports(session, base):
    import yaml
    from node_links import decode64

    paths={"sub":base+"sub64/","clash":base+"clashmeta/"}
    with ThreadPoolExecutor(max_workers=2) as pool:
        values=dict(zip(paths,pool.map(lambda path:read_sub(session,path),paths.values())))
    subscriptions={key:{"url":session.origin+path,"httpStatus":values[key][0],"verified":False}
                   for key,path in paths.items()}
    links,proxies=[],[]
    with suppress(ValueError,UnicodeError):
        links=decode64(b"".join(values["sub"][1].split()).decode("ascii")).splitlines()
    with suppress(yaml.YAMLError,ValueError):
        body=yaml.safe_load(values["clash"][1])
        if isinstance(body,dict) and isinstance(body.get("proxies"),list):
            proxies=body["proxies"]
    return subscriptions,links,proxies


def default_subscriptions(session):
    metadata=session.api("users/")
    rows=metadata.get("users")
    if not isinstance(rows,list):
        return {}
    defaults=[row for row in rows if isinstance(row,dict) and row.get("name")=="default"]
    if len(defaults)!=1 or defaults[0].get("enable") is not True:
        return {}
    base=user_base(session,metadata,defaults[0].get("uuid"))
    subscriptions,links,proxies=subscription_exports(session,base)
    available={
        "sub":any(link.startswith(("vless://","vmess://","trojan://","ss://","hy2://","hysteria2://",
                                  "hysteria://","tuic://","anytls://","wireguard://","ssh://")) for link in links),
        "clash":any(isinstance(proxy,dict) and proxy.get("type") and proxy.get("server") for proxy in proxies),
    }
    return {kind:subscriptions[kind]["url"] for kind in available if available[kind]}
