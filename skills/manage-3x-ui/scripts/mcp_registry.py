"""User-scoped encrypted MCP credentials and Codex's version-checked settings API."""
import concurrent.futures
import contextlib
import io
import json
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import subprocess
import sys
import threading
import tomllib
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from deploy_form import atomic,private_dir,read_private,save_private
from client_host import host_name, is_claude, profile_dir, registry_path
from mcp_panel import ConnectError,EndpointHidden,NativeMcp,TokenRejected,WebPanel,endpoint_id,panel_base


def config_path():
    return registry_path()


def vault():
    return private_dir(profile_dir()/"3x-ui-credentials")


def entries():
    path=config_path()
    if not path.is_file():
        return {}
    raw=path.read_text(encoding="utf-8-sig")
    return json.loads(raw).get("mcpServers",{}) if is_claude() else tomllib.loads(raw).get("mcp_servers",{})


def bridge_path():
    return profile_dir() / "3x-ui-bridge" / "server.pyz"


def install_bridge():
    # MCP servers are registered at user scope and must survive removing a project checkout.
    dest=bridge_path()
    source=Path(__file__).resolve().parent
    payload=io.BytesIO()
    with ZipFile(payload,"w") as package:
        for name in ("card_file.py","client_host.py","deploy_form.py","https_pool.py","mcp_panel.py","mcp_registry.py"):
            package.writestr(ZipInfo(name), (source/name).read_bytes(), compress_type=ZIP_DEFLATED)
        main=b"from runpy import run_module\nrun_module('mcp_registry',run_name='__main__')\n"
        package.writestr(ZipInfo("__main__.py"),main,compress_type=ZIP_DEFLATED)
    content=payload.getvalue()
    if not dest.is_file() or dest.read_bytes()!=content:
        atomic(private_dir(dest.parent)/dest.name,content)


def descriptor(identity):
    entry={"command":sys.executable,"args":["-B","-E","-u","-X","utf8",str(bridge_path()),"serve",identity]}
    if is_claude():
        env={"XUI_AGENT_HOST":"claude-code"}
        if "CLAUDE_CONFIG_DIR" in os.environ:
            env["CLAUDE_CONFIG_DIR"]=str(profile_dir())
        return dict(entry, type="stdio", env=env)
    return dict(entry, env={"CODEX_HOME":str(profile_dir()),"XUI_AGENT_HOST":"codex"},enabled=True)


def owned(conf,identity):
    args=conf.get("args") or []
    expected=descriptor(identity)["args"]
    old_paths={str(Path(__file__).resolve()), str(profile_dir()/"skills/manage-3x-ui/scripts/mcp_registry.py")}
    valid_args=(args==expected or (len(args)==len(expected) and args[:-3]==expected[:-3] and
                                   args[-3] in old_paths and args[-2:]==expected[-2:]))
    return valid_args and re.fullmatch(r"python(?:3(?:\.\d+)?)?(?:\.exe)?",Path(conf.get("command") or ".").name.lower()) is not None


def alias_for(requested,label,available):
    reserved={n.lower().replace("-","_") for n in available}
    if requested:
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?",requested):
            raise ConnectError("连接名请使用 1–32 位小写字母、数字和连字符。")
        if requested.replace("-","_") in reserved:
            raise ConnectError("该连接名已被其他 MCP 使用，请更换名称。")
        return requested
    slug=re.sub(r"[^a-z0-9]+","-",label.lower()).strip("-") if isinstance(label,str) else ""
    if len(slug)>20 or not re.search("[a-z]",slug) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9 _-]{0,32}",label or ""):
        slug=""
    prefix="3x-ui"+("-"+slug if slug else "")
    candidate=prefix
    for i in range(2,10000):
        if candidate.replace("-","_") not in reserved:
            return candidate
        candidate=f"{prefix}-{i:02d}"
    raise ConnectError("没有可用的 MCP 连接名。")


def normalized_legacy(conf):
    url=conf.get("url","")
    suffix="panel/api/mcp"
    if not isinstance(url,str) or not url.rstrip("/").endswith("/"+suffix):
        return ""
    try:return panel_base(url.rstrip("/")[:-len(suffix)])
    except ConnectError:return ""


class CodexConfig:
    def __enter__(self):
        binary=shutil.which("codex.exe") or shutil.which("codex")
        if not binary:
            raise ConnectError("未找到本机 Codex，连接凭据可在修复后重试。")
        self.proc=subprocess.Popen([binary,"app-server","--stdio"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
        self.next_id=0
        self.events=queue.Queue()
        def receive():
            try:
                for line in self.proc.stdout:
                    try:self.events.put(json.loads(line))
                    except ValueError:pass
            finally:self.events.put(None)
        threading.Thread(target=receive,daemon=True).start()
        try:
            self.call("initialize",{"clientInfo":{"name":"three-x-ui-connect","version":"1.0"},"capabilities":{"experimentalApi":True}})
            self.send({"method":"initialized"})
        except BaseException:
            self.__exit__(None,None,None)
            raise
        return self

    def send(self,message):
        self.proc.stdin.write(json.dumps(message).encode()+b"\n")
        self.proc.stdin.flush()

    def call(self,method,params,timeout=28):
        import time
        self.next_id+=1
        self.send({"id":self.next_id,"method":method,"params":params})
        deadline=time.monotonic()+timeout
        while True:
            try:message=self.events.get(timeout=max(0,deadline-time.monotonic()))
            except queue.Empty:raise ConnectError(f"Codex 在 {timeout} 秒内未返回 {method} 的结果。") from None
            if message is None:
                raise ConnectError("Codex 注册接口已断开。")
            if message.get("id")==self.next_id:
                if "error" in message:
                    code=(message.get("error") or {}).get("code")
                    detail=f"，RPC {code}" if type(code) is int else ""
                    raise ConnectError("Codex 拒绝本次操作（"+method+detail+"）。")
                return message["result"]

    def __exit__(self,*args):
        with contextlib.suppress(OSError):self.proc.stdin.close()
        try:self.proc.wait(3)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            self.proc.wait(5)
        self.proc.stdout.close()

    def register(self,alias,identity):
        # The same API backs Codex's MCP settings. Pin the user-layer version to
        # avoid replacing a concurrent edit by another process or Settings.
        cfg=self.call("config/read",{"includeLayers":True})
        layers=[v for v in cfg.get("layers",[]) if v.get("name",{}).get("type")=="user"]
        if len(layers)!=1 or not layers[0].get("version"):
            raise ConnectError("无法核对 Codex 用户配置版本，已保留连接供重试。")
        latest=entries()
        current=latest.get(alias)
        if current:
            if not owned(current,identity) or current.get("enabled") is False:
                raise ConnectError("所选名称的 MCP 配置已变更，请检查连接名称和启用状态。")
            return
        if any(n.replace("-","_")==alias.replace("-","_") for n in latest):
            raise ConnectError("该连接名与已有的 MCP 工具名冲突。")
        self.call("config/value/write",{"keyPath":"mcp_servers."+alias,"mergeStrategy":"replace",
                  "filePath":str(config_path()),"expectedVersion":layers[0]["version"],"value":descriptor(identity)})
        if not owned(entries().get(alias,{}),identity):
            raise ConnectError("Codex 设置未回读到新连接。")

    def tool_map(self,alias,thread_id=None,*,reload=True):
        params={"serverName":alias,"detail":"toolsAndAuthOnly"}
        if thread_id:
            params["threadId"]=thread_id
        elif reload:
            self.call("config/mcpServer/reload",{})
        response=self.call("mcpServerStatus/list",params,45)
        item=next((s for s in response.get("data",[]) if s.get("name")==alias),{})
        tools=item.get("tools") or {}
        if "get_server_status" not in tools:
            if not reload and not thread_id:
                return self.tool_map(alias,reload=True)
            raise ConnectError("已保存到 Codex，工具清单尚未加载完成，可以重试验证。")
        return tools

    def inventory(self,alias,*,reload=True):
        return len(self.tool_map(alias,reload=reload))


def proof(record):
    with contextlib.closing(NativeMcp(record["base"],record["token"])) as client:
        client.keep_alive()
        return client.verify()


def register_claude(alias, identity):
    current=entries()
    if alias not in current:
        if any(n.lower().replace("-","_")==alias.replace("-","_") for n in current):
            raise ConnectError("该连接名与已有 MCP 重名。")
        binary=shutil.which("claude.exe") or shutil.which("claude")
        if not binary:
            raise ConnectError("未找到 Claude Code CLI，可在安装后重试接入。")
        try:
            attempt=subprocess.run([binary,"mcp","add-json","--scope","user",alias,json.dumps(descriptor(identity))],
                                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=25)
        except (OSError,subprocess.TimeoutExpired):
            attempt=None
        current=entries()
        if alias not in current and (attempt is None or attempt.returncode!=0):
            raise ConnectError("Claude Code 未完成 MCP 注册，已保留凭据供重试。")
    if not owned(current.get(alias,{}),identity):
        raise ConnectError("Claude Code 中的连接名称已被占用或指向其他入口。")


def register_verified(result,alias,identity=None):
    if identity:
        install_bridge()
    if is_claude():
        if identity:
            register_claude(alias,identity)
        result["host"]=host_name()
    else:
        with CodexConfig() as app:
            if identity:
                app.register(alias,identity)
            result["codexTools"]=app.inventory(alias)


def legacy_client(conf):
    token=""
    headers=conf.get("headers",{}) if is_claude() else conf.get("http_headers",{})
    hdr=next((v for k,v in headers.items() if k.lower()=="authorization"),"")
    if is_claude() and isinstance(hdr,str):
        hdr=re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}",lambda m:os.getenv(m[1],m[2] or ""),hdr)
    for k,v in conf.get("env_http_headers",{}).items():
        if k.lower()=="authorization":hdr=os.environ.get(v,"")
    if isinstance(hdr,str) and hdr.lower().startswith("bearer "):token=hdr[7:].strip()
    if not token:token=os.environ.get(conf.get("bearer_token_env_var") or "","")
    if not token or conf.get("enabled") is False:
        raise ConnectError("请检查原 MCP 连接的启用状态和 Bearer 认证。")
    return NativeMcp(normalized_legacy(conf),token)


def legacy_proof(conf):
    with contextlib.closing(legacy_client(conf)) as client:
        client.keep_alive()
        return client.verify()


class NeedLogin(ConnectError):
    pass


def verify_login(base,user,password,otp):
    with contextlib.closing(WebPanel(base)) as panel:
        panel.login(user,password,otp)
        with contextlib.suppress(ConnectError):
            panel.api("logout","关闭临时面板会话",{})


def remember_login(folder,identity,user,password):
    with contextlib.suppress(OSError,ValueError):
        logins=private_dir(folder/"panel-logins")
        save_private(logins/(identity+".bin"),{"admin":user,"password":password})
        return True
    return False


def attach(base,user="",password="",otp="",requested="",label="",*,remember=False,native_enabled=False):
    from panel_deploy import locked
    base=panel_base(base)
    identity=endpoint_id(base)
    folder=vault()
    path=folder/(identity+".bin")
    try:
        with locked(folder):
            configs=entries()
            for name,conf in configs.items():
                if normalized_legacy(conf)==base:
                    result=legacy_proof(conf)
                    if remember:
                        verify_login(base,user,password,otp)
                    register_verified(result,name)
                    if remember:
                        result["loginSaved"]=remember_login(folder,identity,user,password)
                    return dict(result,alias=name,managed=False,reused=True)
            record=read_private(path) if path.is_file() else {}
            if record:
                alias=record["alias"]
                if requested and requested!=alias:
                    raise ConnectError("这个面板已有保留的连接名 "+alias+"。")
                current=configs.get(alias)
                if current and (not owned(current,identity) or current.get("enabled") is False):
                    raise ConnectError("原连接名被其他配置使用或已停用，请检查 MCP 设置。")
            else:
                names=set(configs)
                for other in folder.glob("*.bin"):
                    names.add(read_private(other)["alias"])
                alias=alias_for(requested,label,names)
                record={"base":base,"alias":alias,"label":host_name().replace(" ","-")+"-"+alias+"-"+secrets.token_hex(8)}
            reused=bool(record.get("token"))
            result=None
            authenticated=False
            if reused:
                try:
                    result=proof(record)
                except (TokenRejected,EndpointHidden):
                    if not user or not password:
                        raise NeedLogin("原连接的授权或 MCP 开关已变化，请用面板管理员重新接入。") from None
            if result is None:
                if not user or not password:
                    raise NeedLogin("请填写面板管理员登录信息。")
                panel=WebPanel(base)
                try:
                    panel.login(user,password,otp)
                    authenticated=True
                    if not native_enabled:
                        panel.enable_mcp()
                    if record.get("token"):
                        try:
                            result=proof(record)
                        except TokenRejected:
                            # A deliberate re-attach with admin credentials may replace a
                            # revoked token; never alter or enable the old panel entry.
                            record={"base":base,"alias":alias,"label":host_name().replace(" ","-")+"-"+alias+"-"+secrets.token_hex(8)}
                            reused=False
                    if result is None:
                        matches=[x for x in panel.tokens() if x.get("name")==record["label"]]
                        if matches:
                            if (not record.get("issuing") or len(matches)!=1 or matches[0].get("scope")!="admin" or
                                    type(matches[0].get("id")) is not int):
                                raise ConnectError("Token 名称已被使用，请核对本次连接记录。")
                            panel.remove_lost_token(matches[0]["id"])
                        record["issuing"]=True
                        save_private(path,record)
                        minted=panel.create_token(record["label"])
                        record.update(token=minted["token"],tokenId=minted["id"],issuing=False)
                        save_private(path,record)
                finally:
                    if authenticated:
                        with contextlib.suppress(Exception):panel.api("logout","关闭临时面板会话",{})
                    panel.close()
            if result is None:
                result=proof(record)
            if remember and not authenticated:
                verify_login(base,user,password,otp)
            register_verified(result,alias,identity)
            if remember:
                result["loginSaved"]=remember_login(folder,identity,user,password)
            return dict(result,alias=alias,managed=True,tokenId=record["tokenId"],reused=reused,scope="admin")
    except ValueError as exc:
        raise ConnectError("本机 MCP 注册记录正在使用或无法读取，请稍后重试。") from None


def serve(identity):
    if not re.fullmatch("[a-f0-9]{64}",identity):
        return 2
    record=read_private(vault()/(identity+".bin"))
    if endpoint_id(record["base"])!=identity:
        return 2
    client=NativeMcp(record["base"],record["token"])
    outlock=threading.Lock()
    def handle(msg):
        try:reply=client.exchange(msg)
        except Exception as exc:
            if "id" not in msg:return
            reply={"jsonrpc":"2.0","id":msg["id"],"error":{"code":-32000,"message":str(exc) if isinstance(exc,ConnectError) else "3X-UI MCP 连接失败"}}
        if reply is not None:
            with outlock:
                sys.stdout.buffer.write(json.dumps(reply,ensure_ascii=False,separators=(",",":")).encode()+b"\n")
                sys.stdout.buffer.flush()
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for line in sys.stdin.buffer:
            try:msg=json.loads(line)
            except ValueError:continue
            if not isinstance(msg,dict) or "method" not in msg:continue
            if msg["method"]=="initialize" or "id" not in msg:handle(msg)
            else:pool.submit(handle,msg)
    return 0


if __name__=="__main__":
    try:
        sys.exit(serve(sys.argv[2]) if len(sys.argv)==3 and sys.argv[1]=="serve" else 2)
    except Exception:
        sys.exit(1)
