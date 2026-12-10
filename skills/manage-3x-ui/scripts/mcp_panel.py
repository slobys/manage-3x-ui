"""Authenticated 3X-UI web API and native, stateless MCP transport."""
import hashlib
import http.client
import http.cookiejar
import json
import re
import socket
import ssl
import queue
import time
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit, urlunsplit
from urllib.request import build_opener, getproxies, HTTPCookieProcessor, HTTPRedirectHandler, HTTPSHandler, proxy_bypass, Request

from https_pool import HTTPSPool


class ConnectError(Exception):
    """Only caller-supplied fixed diagnostics may cross the display boundary."""


class TokenRejected(ConnectError):
    pass


class EndpointHidden(ConnectError):
    pass


class TemporaryConnectError(ConnectError):
    pass


def transport_failure(action,exc):
    cause=exc.reason if isinstance(exc,URLError) else exc
    if isinstance(cause,ssl.SSLCertVerificationError):
        return ConnectError(f"{action}失败，HTTPS 证书校验错误 {cause.verify_code}。")
    if isinstance(cause,socket.gaierror):
        return ConnectError(f"{action}失败，DNS 解析错误 {cause.errno}。")
    if isinstance(cause,TimeoutError):
        return TemporaryConnectError(action+"超时。")
    if isinstance(cause,ConnectionRefusedError):
        return TemporaryConnectError(action+"失败，目标端口拒绝连接。")
    if isinstance(cause,(ConnectionError,http.client.RemoteDisconnected)):
        return TemporaryConnectError(action+"失败，连接已中断。")
    if isinstance(cause,ssl.SSLError):
        return ConnectError(action+"失败，TLS 握手未完成。")
    return ConnectError(action+"失败，请检查 HTTPS 服务及网络连接。")


def panel_base(value):
    if not isinstance(value,str) or not value.strip() or len(value)>2048 or any(ord(c)<33 for c in value.strip()):
        raise ConnectError("请填写完整的 HTTPS 面板登录地址，包括面板入口路径。")
    try:
        url=urlsplit(value.strip())
        host=url.hostname
        port=url.port or 443
        if (url.scheme!="https" or not host or not 1<=port<=65535 or url.username is not None or
                url.password is not None or url.query or url.fragment or any(c in host for c in "\\/%")):
            raise ValueError()
        host=host.encode("idna").decode("ascii").lower()
        authority="["+host+"]" if ":" in host else host
        if port!=443:
            authority+=":"+str(port)
        path=url.path.rstrip("/")
        if ("\\" in unquote(path) or re.search(r"%2f|%5c",path,re.I) or
                any(part in (".","..") for part in unquote(path).split("/")) or
                any(ord(c)<32 for c in unquote(path))):
            raise ValueError()
        return urlunsplit(("https",authority,path+"/","",""))
    except (ValueError,UnicodeError):
        raise ConnectError("请填写可信 HTTPS 面板登录地址，不含查询参数或账号密码。") from None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


class WebPanel:
    def __init__(self,base):
        self.base=panel_base(base)
        self.csrf=""
        origin=urlsplit(self.base)
        context=ssl.create_default_context()
        cookies=http.cookiejar.CookieJar()
        self.transport=None
        if getproxies().get("https") and not proxy_bypass(origin.netloc):
            self.opener=build_opener(NoRedirect(),HTTPSHandler(context=context),HTTPCookieProcessor(cookies))
        else:
            self.transport=HTTPSPool(origin.hostname,origin.port or 443,context,16,cookies)

    def close(self):
        if self.transport:
            self.transport.close()

    def api(self, route, label, data=None):
        headers={"Accept":"application/json","Content-Type":"application/json","X-Requested-With":"XMLHttpRequest"}
        if self.csrf:
            headers["X-CSRF-Token"]=self.csrf
        body=None if data is None else json.dumps(data).encode()
        req=Request(self.base+route,data=body,headers=headers)
        try:
            if self.transport:
                read_only=(req.get_method()=="GET" and route!="logout") or route=="panel/api/setting/all"
                status,_,raw=self.transport.read(req,4_194_304,retry_read=read_only)
                if status>=300:
                    raise HTTPError(req.full_url,status,"",None,None)
            else:
                with self.opener.open(req,timeout=16) as resp:
                    raw=resp.read(4_194_305)
            if len(raw)>4_194_304:
                raise ValueError()
            value=json.loads(raw)
        except HTTPError as exc:
            error = TemporaryConnectError if exc.code in (502,503,504) else ConnectError
            raise error(f"{label}失败（HTTP {exc.code}）。请核对面板地址与登录权限。") from None
        except (OSError,URLError,http.client.HTTPException) as exc:
            raise transport_failure(label,exc) from None
        except (ValueError,TypeError):
            raise ConnectError(f"{label}未返回面板 JSON，请检查登录入口路径。") from None
        if not isinstance(value,dict) or value.get("success") is not True:
            raise ConnectError(f"{label}被面板拒绝。"+("请核对管理员账号、密码或当期验证码。" if route=="login" else ""))
        return value.get("obj")

    def refresh_csrf(self):
        self.csrf=self.api("csrf-token","获取会话校验码")
        if not isinstance(self.csrf,str) or not self.csrf:
            raise ConnectError("面板未返回有效的会话校验码。")

    def login(self,user,password,otp=""):
        self.refresh_csrf()
        self.api("login","管理员登录",{"username":user,"password":password,"twoFactorCode":otp})
        self.refresh_csrf()

    def enable_mcp(self):
        def snapshot():
            data=self.api("panel/api/setting/all","读取面板设置",{})
            if not isinstance(data,dict) or type(data.get("mcpEnable")) is not bool:
                raise ConnectError("当前面板未提供原生 MCP 开关。")
            return data
        initial=snapshot()
        if initial["mcpEnable"]:
            return False
        current=snapshot()
        if current["mcpEnable"]:
            return False
        if current!=initial:
            raise ConnectError("面板设置正在变化，请稍后重试，以保留其他设置。")
        # This endpoint takes the complete browser view. Empty redacted secrets are
        # preserved by 3X-UI unless the corresponding explicit clear flag is set.
        payload={k:v for k,v in current.items() if not k.startswith(("has","clear"))}
        payload["mcpEnable"]=True
        self.api("panel/api/setting/update","开启面板 MCP",payload)
        after=snapshot()
        if not after["mcpEnable"]:
            raise ConnectError("面板已接收设置，但 MCP 开关回读未启用。")
        if any(after.get(k)!=initial[k] for k in initial if k!="mcpEnable" and not k.startswith("has")):
            raise ConnectError("MCP 已开启，回读时发现其他面板设置也发生变化，请复核面板设置。")
        return True

    def tokens(self):
        values=self.api("panel/api/setting/apiTokens","读取 Token 清单")
        if not isinstance(values,list):
            raise ConnectError("无法核对 Token 清单。")
        return values

    def create_token(self,label):
        token=self.api("panel/api/setting/apiTokens/create","签发 MCP Token",{"name":label,"scope":"admin","expiresAt":0})
        if (not isinstance(token,dict) or type(token.get("id")) is not int or token.get("id",0)<1 or
                token.get("name")!=label or token.get("scope")!="admin" or not token.get("enabled") or
                not isinstance(token.get("token"),str) or not re.fullmatch(r"[!-~]{12,512}",token["token"])):
            raise ConnectError("面板未返回可保存的专用 Token；已保留本次签发记录供重试。")
        return token

    def remove_lost_token(self,tid):
        self.api(f"panel/api/setting/apiTokens/delete/{tid}","恢复上次未保存的专用 Token",{"expectedScope":"admin"})


def tool_value(raw):
    value=raw.get("structuredContent") or next((v.get("text") for v in raw.get("content",[]) if v.get("type")=="text"),None)
    for _ in range(6):
        if isinstance(value,str):
            try: value=json.loads(value)
            except ValueError: break
        elif isinstance(value,dict) and value.get("success") is True and "obj" in value:
            value=value["obj"]
        else:
            break
    return value


class NativeMcp:
    def __init__(self,base,token):
        self.url=urlsplit(panel_base(base)+"panel/api/mcp")
        self.token=token
        self.version=None
        self.session=None
        self.trust=ssl.create_default_context()
        self.idle=None
        self.timeout=120

    def keep_alive(self):
        self.idle=queue.LifoQueue(maxsize=8)

    def close(self):
        if self.idle is not None:
            while True:
                try: self.idle.get_nowait()[1].close()
                except queue.Empty: break

    def connection(self):
        if self.idle is not None:
            while True:
                try: stamp,conn=self.idle.get_nowait()
                except queue.Empty: break
                if time.monotonic()-stamp<5 and conn.sock is not None:
                    return conn
                conn.close()
        return http.client.HTTPSConnection(self.url.hostname,self.url.port or 443,context=self.trust,timeout=self.timeout)

    def exchange(self,message):
        conn=self.connection()
        reuse=False
        headers={"Authorization":"Bearer "+self.token,"Content-Type":"application/json","Accept":"application/json, text/event-stream"}
        if self.version:
            headers["MCP-Protocol-Version"]=self.version
        if self.session:
            headers["Mcp-Session-Id"]=self.session
        try:
            conn.request("POST",self.url.path,body=json.dumps(message,ensure_ascii=False).encode(),headers=headers)
            response=conn.getresponse()
            if response.status in (401,403):
                raise TokenRejected(f"MCP Token 被拒绝（HTTP {response.status}）。")
            if response.status==404:
                raise EndpointHidden("MCP 入口未开放（HTTP 404）。")
            if not 200<=response.status<300:
                error=TemporaryConnectError if response.status in (502,503,504) else ConnectError
                raise error(f"MCP 请求失败（HTTP {response.status}）。请检查 MCP 开关和 Token 状态。")
            if "id" not in message:
                if self.idle is not None:
                    reuse=len(response.read(65537))<=65536 and not response.will_close
                return None
            raw=response.read(32*1024*1024+1)
            if len(raw)>32*1024*1024:
                raise ConnectError("MCP 响应超过大小限制。")
            reply=json.loads(raw)
            if not isinstance(reply,dict) or reply.get("jsonrpc")!="2.0" or reply.get("id")!=message["id"]:
                raise ValueError()
            if message.get("method")=="initialize" and "result" in reply:
                self.version=reply["result"]["protocolVersion"]
                self.session=response.getheader("Mcp-Session-Id")
            reuse=self.idle is not None and not response.will_close
            return reply
        except (http.client.HTTPException,OSError) as exc:
            raise transport_failure("连接面板 MCP",exc) from None
        except (ValueError,TypeError,KeyError):
            raise ConnectError("面板未返回有效的 MCP 协议响应。") from None
        finally:
            if reuse:
                try: self.idle.put_nowait((time.monotonic(),conn))
                except queue.Full: conn.close()
            else: conn.close()

    def request(self,method,params,idx):
        reply=self.exchange({"jsonrpc":"2.0","id":idx,"method":method,"params":params})
        if "error" in reply or not isinstance(reply.get("result"),dict) or reply["result"].get("isError"):
            raise ConnectError("面板 MCP 调用失败（"+method+"）。")
        return reply["result"]

    def initialize(self):
        result=self.request("initialize",{"protocolVersion":"2025-06-18","capabilities":{},
                            "clientInfo":{"name":"codex-3x-ui","version":"1.0"}},1)
        if result.get("serverInfo",{}).get("name")!="3x-ui" or "tools" not in result.get("capabilities",{}):
            raise ConnectError("该地址没有返回可调用的 3X-UI MCP 服务。")
        self.exchange({"jsonrpc":"2.0","method":"notifications/initialized"})
        return result["serverInfo"]

    def verify(self, *, required_tools=()):
        server=self.initialize()
        names=set()
        cursor=None
        for page in range(32):
            tools=self.request("tools/list",{"cursor":cursor} if cursor else {},2+page)
            names.update(t["name"] for t in tools.get("tools",[]) if isinstance(t,dict) and isinstance(t.get("name"),str))
            cursor=tools.get("nextCursor")
            if not cursor:
                break
        if "get_server_status" not in names:
            raise ConnectError("MCP 工具清单缺少 get_server_status。")
        if not set(required_tools)<=names:
            raise ConnectError("该 MCP 连接没有开通中转所需的管理接口。")
        raw=self.request("tools/call",{"name":"get_server_status","arguments":{}},40)
        value=tool_value(raw)
        if not isinstance(value,dict) or not isinstance(value.get("xray"),dict):
            raise ConnectError("已连通 MCP，但 Xray 状态回读未通过。")
        def version(val):
            return val if isinstance(val,str) and re.fullmatch(r"[vV]?[0-9][a-zA-Z0-9._+-]{0,39}",val) else ""
        state=value["xray"].get("state")
        return {"toolCount":len(names),"panelVersion":version(server.get("version")),
                "xrayState":state if state in ("running","stop","stopped","error","unknown") else "unknown",
                "xrayVersion":version(value["xray"].get("version"))}


def endpoint_id(base):
    return hashlib.sha256(panel_base(base).encode()).hexdigest()
