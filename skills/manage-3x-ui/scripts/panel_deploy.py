"""Create, consume and re-open one 3X-UI deployment card. CLI output is display metadata only."""
import argparse
import base64
import contextlib
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
from http.cookiejar import CookieJar
import ipaddress
import json
import os
import re
import shlex
import socket
import ssl
import sys
import webbrowser
import zlib
from pathlib import Path
from time import monotonic, sleep
from urllib.parse import urljoin, urlsplit
from urllib.request import Request

from deploy_form import PANELS, open_form, panel_form, private_dir, read_private, render, save_private, split_wire


ERRORS = {
    "DNS":"域名的 A / AAAA 记录尚未指向填写的服务器 IP。请核对 DNS 后重试。",
    "SSH_AUTH":"SSH 身份验证失败，请核对 SSH 账号、密码或本机密钥。",
    "SSH_CONNECT":"无法建立 SSH 连接，请核对服务器 IP、SSH 端口和入站规则。",
    "KEY_FILE":"无法读取指定的本机 SSH 私钥，请检查路径、格式或口令。",
    "ROOT_SYSTEMD":"需要运行 systemd 的服务器，以及 root 或可免密 sudo 的 SSH 用户。",
    "PLATFORM":"当前安装包支持 Debian / Ubuntu 的 amd64 和 arm64。",
    "PORT80_BUSY":"TCP 80 已被占用，独立 HTTP-01 验证无法监听。请协调现有 Web 服务后重试。",
    "PANEL_PORT_BUSY":"所填面板端口已被占用，请打开新卡选择其他端口。",
    "SUB_PORT":"未找到可用的订阅 TCP 端口，请核对服务器监听。",
    "PORT_CHECK":"服务器缺少 ss 或无法读取监听端口。","UFW":"本机 UFW 规则未能应用。",
    "APT":"系统软件包安装失败，请核对 APT 源、网络和软件包锁。",
    "ACME":"证书机构未完成签发，可检查 VPS 专用 ACME 日志后重试。",
    "ACME_PORT":"证书机构无法连接公网 TCP 80，请检查云安全组、主机防火墙和入站路由。",
    "ACME_VALIDATION":"HTTP-01 验证内容或 DNS 不匹配，请检查域名解析、代理和 TCP 80。",
    "ACME_RATE":"证书机构触发频率限制，请遵循 ACME 日志中的重试时间。",
    "CERTBOT":"无法准备支持所选证书类型的 Certbot。","IP_CERTBOT_PYTHON":"独立 IP 签发客户端需要 Python 3.10 或更新版本。",
    "ACME_CONFLICT":"此 VPS 已有其他任务占用专用证书配置或续期服务。","CERT_ID":"证书标识、有效期、私钥或续期记录未通过核验。",
    "RENEW":"自动续期定时器未能启用。","RELEASE":"官方下载失败，请检查 VPS 到 GitHub 的 HTTPS 连接。",
    "ARCHIVE":"官方发布包结构不符合预期。","DIGEST":"官方发行包 SHA-256 校验失败。",
    "CONFIG":"面板配置回读失败，未确认管理员或 HTTPS 配置。","SYSTEMD":"无法查询系统服务。",
    "CONFIG_CONFLICT":"配置期间检测到已经启动的服务。","SERVICE":"x-ui 系统服务启动失败。",
    "LOCAL_HTTPS":"VPS 上的服务、续期或可信 HTTPS 检查未通过。","BUSY":"这台 VPS 正在执行另一份部署，请稍后复查。",
    "REMOTE_IO":"远端执行或读取部署记录失败。","SSH_INTERRUPTED":"SSH 执行中断，重试会先复查同一任务。",
    "PRIOR_OPERATION":"这台 VPS 留有另一张卡的未完成部署，请从原卡重试。",
    "LOCAL_IO":"本机部署运行环境或私有记录不可用。",
    "OTHER_PANEL":"检测到可能冲突的面板。请为此次部署使用另一台干净的 VPS。",
    "HIDDIFY_PLATFORM":"Hiddify Manager 支持 Ubuntu 22.04 / 24.04 / 26.04（amd64 或 arm64）。",
    "HIDDIFY_PORT":"Hiddify 需要 UDP 443 和本机 TCP 9000；其中一个端口已有监听，请使用干净的 VPS。",
    "HIDDIFY_INSTALL":"Hiddify 官方安装器未正常结束。可检查 VPS 上 /opt/hiddify-manager/data/log/ 中的安装日志，再用原卡重试。",
    "HIDDIFY_PASSWORD":"Hiddify 拒绝了管理员密码，请使用符合其规则且与账户名称无关的强密码。",
    "HIDDIFY_CONFIG":"Hiddify 未确认首次设置写入。请检查面板配置并重试原任务。",
    "HIDDIFY_APPLY":"Hiddify 配置应用命令返回错误，且部署状态尚未通过验证。请检查 VPS 应用日志后重试原任务。",
    "HIDDIFY_HEALTH":"未同时确认 Hiddify 的版本、面板服务、代理入口服务和官方管理员链接。可检查 VPS 上的 Hiddify 日志后重试。",
    "HIDDIFY_CERT":"Hiddify 尚未为所选地址提供可信证书。请检查公网 TCP 80、域名解析（如填写）和面板证书状态，再重试原任务。",
}


class DeployError(Exception):
    pass


def check_dns(d):
    if not d["domain"]:
        return
    try:
        addresses = {ipaddress.ip_address(a[4][0]) for a in socket.getaddrinfo(d["domain"],None,type=socket.SOCK_STREAM)}
    except OSError:
        addresses = set()
    if ipaddress.ip_address(d["ip"]) not in addresses:
        raise DeployError("DNS")


def connect(d):
    import paramiko
    client = paramiko.SSHClient()
    # A deployment trusts the key presented on this connection only. With no
    # host-key files loaded, AutoAddPolicy cannot read or write a disk cache.
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    options = {"allow_agent":False,"look_for_keys":False}
    if d["auth"]=="password":
        options["password"] = d["sshPassword"]
    elif d["keyPath"]:
        p=Path(d["keyPath"]).expanduser()
        if not p.is_file():
            raise DeployError("KEY_FILE")
        options.update(key_filename=str(p),passphrase=d["sshPassword"] or None)
    else:
        options.update(allow_agent=True,look_for_keys=True,passphrase=d["sshPassword"] or None)
    try:
        client.connect(d["ip"], port=d["sshPort"], username=d["sshUser"],timeout=12,banner_timeout=15,auth_timeout=18,**options)
    except Exception as exc:
        client.close()
        if isinstance(exc,DeployError):
            raise
        if isinstance(exc,paramiko.AuthenticationException):
            raise DeployError("SSH_AUTH") from None
        raise DeployError("KEY_FILE" if d["keyPath"] and isinstance(exc,paramiko.SSHException) else "SSH_CONNECT") from None
    return client


def remote(d, token):
    started=monotonic()
    check_dns(d)
    timings={"dns":round((monotonic()-started)*1000)}
    panel=d.get("panel","3x-ui")
    payload={k:d[k] for k in ("ip","domain","panelPort","ufw")}
    payload.update(id=token,panel=panel)
    source=Path(__file__).with_name("deploy_remote.py").read_bytes()
    if panel=="3x-ui":
        payload.update(admin=d["admin"],password=d["password"],dualSubscriptions=d.get("dualSubscriptions",False))
        if d.get("autoMcp") is True:
            payload["autoMcp"]=True
    else:
        worker=Path(__file__).with_name("deploy_extra_remote.py").read_bytes()
        source=("import sys,types\ncore=types.ModuleType('deploy_remote')\nsys.modules[core.__name__]=core\n"
                f"exec(compile({source!r},'deploy_remote.py','exec'),core.__dict__)\n"
                f"exec(compile({worker!r},'deploy_extra_remote.py','exec'))\n").encode()
        if panel=="s-ui":
            import bcrypt
            payload.update(admin=d["admin"],adminHash=bcrypt.hashpw(d["password"].encode(),bcrypt.gensalt(rounds=12,prefix=b"2a")).decode())
        elif d.get("hiddifySetup"):
            payload.update(hiddifySetup=d["hiddifySetup"],password=d["password"])
    program = "import base64,zlib;exec(zlib.decompress(base64.b64decode("+repr(base64.b64encode(zlib.compress(source)).decode())+")))"
    command = ("" if d["sshUser"]=="root" else "sudo -n -- ")+"python3 -c "+shlex.quote(program)
    started=monotonic()
    with connect(d) as ssh:
        timings["sshConnect"]=round((monotonic()-started)*1000)
        started=monotonic()
        try:
            with ssh.get_transport().open_session(timeout=15) as chan:
                chan.settimeout(4500 if panel=="hiddify" else 1800)
                chan.set_combine_stderr(True)
                chan.exec_command(command)
                chan.sendall(json.dumps(payload).encode())
                chan.shutdown_write()
                data=bytearray()
                while block:=chan.recv(4096):
                    data.extend(block)
                    if len(data)>64000:
                        raise DeployError("SSH_INTERRUPTED")
                if chan.recv_exit_status()!=0:
                    raise DeployError("ROOT_SYSTEMD" if b"sudo:" in data or b"python3: " in data else "SSH_INTERRUPTED")
                info=json.loads(data)
        except DeployError:
            raise
        except Exception:
            raise DeployError("SSH_INTERRUPTED") from None
    if info.get("kind")=="failed":
        raise DeployError(info.get("code","REMOTE_IO"))
    if info.get("kind") not in ("existing","created"):
        raise DeployError("REMOTE_IO")
    info["timingsMs"]={**info.get("timingsMs",{}),**timings,"remoteWorker":round((monotonic()-started)*1000)}
    return info


def public_https(identity, port, path, leaf="", *, expected_ip=None, require_leaf=True, hiddify_session=False,
                 timeout=7):
    if type(port) is not int or not 1<=port<=65535 or not path:
        return {"https":False,"public":False}
    authority="["+identity+"]" if ":" in identity else identity
    origin=f"https://{authority}:{port}"
    target=path
    # Hiddify trades the one-time admin link for a same-origin, path-scoped session.
    cookies=CookieJar() if hiddify_session else None
    prefix="/"+path.split("/")[1]+"/" if hiddify_session else path
    visited=set()
    trust=ssl.create_default_context()
    verified=False
    for _ in range(4):
        visited.add(target)
        conn = http.client.HTTPSConnection(identity,port,timeout=timeout,context=trust)
        try:
            conn.connect()
            if expected_ip and ipaddress.ip_address(conn.sock.getpeername()[0])!=ipaddress.ip_address(expected_ip):
                return {"https":False,"public":False}
            if require_leaf and not leaf:
                return {"https":True,"public":False,"missingLeaf":True}
            if leaf and hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()!=leaf:
                return {"https":False,"public":False,"differentCert":True}
            verified=True
            headers={"User-Agent":"Panel deployment check","Connection":"close"}
            if cookies is not None:
                request=Request(origin+target,headers=headers)
                cookies.add_cookie_header(request)
                headers=dict(request.header_items())
            conn.request("GET",target,headers=headers)
            response=conn.getresponse()
            if cookies is not None:
                cookies.extract_cookies(response,request)
            result={"https":True,"public":response.status==200,"http":response.status}
            if response.status not in (301,302,303,307,308):
                return result
            dest=urlsplit(urljoin(origin+target,response.getheader("Location") or ""))
            if (dest.scheme!="https" or dest.hostname!=identity or (dest.port or 443)!=port or
                    dest.username is not None or dest.password is not None or not dest.path.startswith(prefix)):
                return result
            target=dest.path+("?"+dest.query if dest.query else "")
            if target in visited:
                return result
        except (OSError,ValueError,http.client.HTTPException):
            return {"https":verified,"public":False}
        finally:
            conn.close()
    return result


def hiddify_links(d, candidates):
    # The pinned upstream emits exactly /<admin-path>/<UUID>/ in current.json.
    # Allow only the submitted host/IP or Hiddify's deterministic bootstrap DNS
    # name. Never accept an arbitrary remote redirect, credential or authority.
    ip=ipaddress.ip_address(d["ip"])
    bootstrap=(str(ip) if ip.version==4 else ip.exploded.replace(":","-"))+".sslip.io"
    priority=[d["domain"],bootstrap,str(ip)]
    links={}
    for raw in (candidates if isinstance(candidates,list) else [])[:16]:
        if not isinstance(raw,str) or len(raw)>512 or not re.fullmatch(r"[\x21-\x7e]+",raw):
            continue
        try:
            u=urlsplit(raw)
            if (u.scheme!="https" or u.hostname not in priority or u.username is not None or u.password is not None or
                    u.port not in (None,443) or u.query or u.fragment or not re.fullmatch(
                        r"/[A-Za-z0-9_-]{1,128}/[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}/",u.path)):
                continue
        except ValueError:
            continue
        links.setdefault(u.hostname,u.path)
    for host in dict.fromkeys(priority):
        if host in links:
            authority=f"[{host}]" if ":" in host else host
            yield host,links[host],f"https://{authority}{links[host]}"


def verify_hiddify_setup(result, leaf=""):
    from hiddify_client import CLIENT_ERRORS, HiddifyResponse, HiddifySession, default_subscriptions
    started=monotonic()
    result.update(adminLoginVerified=False,setupVerified=False)
    result.pop("hiddifyUdpPort",None)
    result.pop("hiddifySubscriptions",None)
    timings=result.setdefault("timingsMs",{})
    timings.pop("publicAdminFirstAttempt",None)
    for attempt in range(2):
        result.update(adminLoginVerified=False,setupVerified=False)
        with contextlib.closing(HiddifySession(result["url"],result["expectedIp"],leaf)) as session:
            try:
                session.login(result["password"])
                result["adminLoginVerified"]=True
                with ThreadPoolExecutor(max_workers=2) as pool:
                    ports=pool.submit(session.api,"all-public-port/")
                    result["setupVerified"]=session.api("quick-setup/").get("needs_setup") is False
                    with contextlib.suppress(*CLIENT_ERRORS):
                        udp=ports.result().get("udp")
                        actual=[int(port) for port,service in udp.items()
                                if re.fullmatch(r"[0-9]{1,5}",port) and 1<=int(port)<=65535
                                and re.fullmatch(r"hysteria2(?:-[a-z0-9_-]+)?",str(service),re.I)] if isinstance(udp,dict) else []
                        if len(actual)==1:
                            result["hiddifyUdpPort"]=actual[0]
            except HiddifyResponse as error:
                if attempt==0 and session.tls_verified and error.status in (502,503,504):
                    timings["publicAdminFirstAttempt"]=round((monotonic()-started)*1000)
                    sleep(.4)
                    continue
            except CLIENT_ERRORS:
                pass
            result.update(https=session.tls_verified,public=session.public_status==200,http=session.public_status)
            timings["publicAdminSetup"]=round((monotonic()-started)*1000)
            if result["kind"]=="created" and result["public"] and result["setupVerified"]:
                started=monotonic()
                with contextlib.suppress(*CLIENT_ERRORS):
                    result["hiddifySubscriptions"]=default_subscriptions(session)
                timings["hiddifySubscriptions"]=round((monotonic()-started)*1000)
            return


def make_hiddify_receipt(d, info, result):
    if info["kind"]=="existing":
        return result
    result["setupRequired"]=True
    result["port"]=443
    result["expectedIp"]=d["ip"]
    for key in ("timingsMs","hiddifyServicesSeconds","hiddifyWarpWarning","hiddifyWarpDeferred","settingsBeforeRender",
                "hiddifyApplyRecovered","hiddifyPanelWheel"):
        if key in info:
            result[key]=info[key]
    managed=info.get("certificateIdentity")
    leaf=info.get("leaf","")
    if managed:
        result["certificateMode"]="域名证书" if d["domain"] else "IP 证书"
        result["mode"]=result["certificateMode"]
        result["localHttps"]=bool(info.get("localHttps") and leaf and managed==(d["domain"] or d["ip"]))
    for host,path,url in hiddify_links(d,info.get("panelLinks")):
        if managed and host!=managed:
            continue
        if d.get("hiddifySetup") and info.get("setupApplied") and leaf and info.get("running"):
            result.update(url=url,password=d["password"],setupRequired=False)
            verify_hiddify_setup(result,leaf)
            break
        verified=public_https(host,443,path,leaf,expected_ip=d["ip"],require_leaf=bool(managed),
                              hiddify_session=True) if info.get("running") else {}
        if not result.get("url") or (verified.get("https") and not result.get("https")) or verified.get("public"):
            result.update({"https":False,"public":False,**verified,"url":url})
        if result.get("public"):
            break
    return result


def sui_admin_verified(model):
    from sui_nodes import SuiSession
    try:
        with SuiSession(model) as session:
            return bool(session.request("settings"))
    except (OSError, http.client.HTTPException, ValueError, KeyError):
        return False


def make_receipt(d, info):
    panel=d.get("panel","3x-ui")
    identity = d["domain"] or d["ip"]
    result = {"name":d["name"] or d["ip"],"identity":identity,"mode":"域名证书" if d["domain"] else "IP 证书",
              "serverIp":d["ip"],
              "kind":info["kind"],"version":info.get("version"),"running":info.get("running"),
              "renewal":info.get("renewal"),"port":info.get("port"),"subPort":info.get("subPort"),
              "incomplete":info.get("incomplete",False),"distribution":info.get("distribution")}
    if d.get("auth")=="key" and d.get("keyPath"):
        result["sshKeyPath"]=str(Path(d["keyPath"]).expanduser())
    if panel!="3x-ui":
        result.update(panel=panel,label=PANELS[panel][0])
    if panel=="hiddify":
        result["mode"]="首次配置域名"
    if info["kind"]=="failed":
        code=info.get("code")
        result.update(code=code if code in ERRORS else "REMOTE_IO",detail=ERRORS.get(code,ERRORS["REMOTE_IO"]))
        return result
    if panel=="hiddify":
        return make_hiddify_receipt(d,info,result)
    path=info.get("path") or ""
    if not re.fullmatch(r"/(?:[a-zA-Z0-9_.~-]+/)*",path) or any(x in (".","..") for x in path.split("/")):
        path=""
    port=info.get("port")
    options={"expected_ip":d["ip"]} if panel=="s-ui" else {}
    started=monotonic()
    verified=public_https(identity,port,path,info.get("leaf",""),**options) if info.get("running") and info.get("cert") else {"https":False,"public":False}
    result.update(verified)
    result["localHttps"] = info.get("localHttps") is True
    if path and port and info.get("cert"):
        host="["+identity+"]" if ":" in identity else identity
        result["url"]=f"https://{host}:{port}{path}"
    result.update(cert=info.get("cert"),key=info.get("key"))
    if info["kind"]=="created":
        result.update(admin=d["admin"],password=d["password"])
        result["timingsMs"]={**info.get("timingsMs",{}),"publicHttps":round((monotonic()-started)*1000)}
        if panel=="3x-ui" and info.get("mcpPrepared"):
            result["mcpPrepared"]=True
    if panel=="s-ui" and info["kind"]=="created":
        if result.get("public"):
            started=monotonic()
            result["adminLoginVerified"]=sui_admin_verified(result)
            result["timingsMs"]["adminLogin"]=round((monotonic()-started)*1000)
    return result


@contextlib.contextmanager
def locked(folder):
    with open(folder/"lock","a+b") as lock:
        if os.name=="nt":
            import msvcrt
            if not lock.tell():
                lock.write(b"0")
                lock.flush()
            lock.seek(0)
            try:
                msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
            except OSError:
                raise ValueError("同一张部署卡正在执行") from None
        else:
            import fcntl
            try:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError("同一张部署卡正在执行") from None
        yield


def receipt(folder, token):
    model=read_private(folder/"result.bin")
    if model.get("autoMcpPending"):
        from mcp_onboard import attach_deployment
        attach_deployment(folder.parent,token,automatic=True)
        model=read_private(folder/"result.bin")
    model["id"]=token
    if model["kind"]!="failed":
        # Replay also finishes cleanup if the first process stopped between these writes.
        request_path=folder/"request.bin"
        saved=read_private(request_path)
        if "fields" in saved:
            save_private(request_path,{"hash":saved["hash"]})
        (folder/"key.bin").unlink(missing_ok=True)
    # Result HTML is private, like other import receipts; never place it in outputs or the skill.
    visual=render(folder,"panel-result.html",model,"panel-result-"+token)
    result={"status":model["kind"],"code":model.get("code"),"receiptPath":visual}
    if model.get("panel"):
        result["panel"]=model["panel"]
    if model.get("panel","3x-ui")=="3x-ui":
        for key in ("version","running","localHttps","https","public","http","port","subPort","renewal","timingsMs"):
            if key in model:
                result[key]=model[key]
        if model.get("mcp"):
            mcp=model["mcp"]
            result["mcpAlias"]=mcp["alias"]
            result["mcpTools"]=mcp.get("codexTools",mcp.get("toolCount"))
            result.update({key:mcp[key] for key in ("xrayState","xrayVersion") if key in mcp})
        elif model.get("mcpNotice"):
            result["mcpNotice"]=model["mcpNotice"]
    if model.get("panel")=="s-ui":
        for key in ("version","running","localHttps","https","public","http","renewal","port","mode",
                    "adminLoginVerified","timingsMs","incomplete"):
            if key in model:
                result[key]=model[key]
    if model.get("panel")=="hiddify":
        fields=("id","panel","label","kind","code","version","running","incomplete",
                "https","localHttps","public","http","port","setupRequired","certificateMode",
                "adminLoginVerified","setupVerified","hiddifyUdpPort","timingsMs","hiddifyServicesSeconds",
                "hiddifyWarpWarning","hiddifyWarpDeferred","settingsBeforeRender","hiddifyApplyRecovered","hiddifyPanelWheel")
        preview={key:model[key] for key in fields if key in model}
        result.update({key:preview[key] for key in fields if key not in ("id","label","kind") and key in preview})
        preview["hasAdminLink"]=bool(model.get("url"))
        if model["kind"]=="created" and model.get("public") and model.get("setupVerified") and model.get("adminLoginVerified"):
            links=model.get("hiddifySubscriptions",{})
            preview["hiddifySubscriptions"]={kind:links[kind] for kind in ("sub","clash") if links.get(kind)}
            result["subscriptions"]={kind:kind in preview["hiddifySubscriptions"] for kind in ("sub","clash")}
        if model["kind"]=="failed":
            preview["detail"]=ERRORS.get(model.get("code"),ERRORS["REMOTE_IO"])
        result["visualPath"]=render(folder,"panel-result.html",preview,"panel-preview-"+token)
    if model.get("setupRequired"):
        result["setupRequired"]=True
    return result


def process(state, mode, arg):
    if mode=="submit":
        label=arg.strip().partition(" · ")[0]
        panel=next((key for key,(name,_) in PANELS.items() if label=="部署 "+name),None)
        if panel is None:
            raise ValueError("部署提交格式无效")
        token,parts=split_wire(arg,heading=label)
        fingerprint=hashlib.sha256(arg.strip().replace("\r\n","\n").encode()).hexdigest()
    else:
        token=arg.strip()
        if not re.fullmatch(r"[0-9a-f]{32}",token):
            raise ValueError("原卡标识无效")
    folder=state/token
    if not folder.is_dir():
        raise ValueError("找不到当前工作区的原部署卡")
    with locked(folder):
        saved=folder/"request.bin"
        result=folder/"result.bin"
        if mode in ("receipt","open"):
            if not result.is_file():
                raise ValueError("本次部署尚未产生结果")
            if mode=="open":
                model=read_private(result)
                if not model.get("public") or not model.get("url","").startswith("https://"):
                    raise ValueError("此面板尚无通过公网验证的 HTTPS 地址")
                if not webbrowser.open(model["url"],new=2):
                    raise ValueError("系统浏览器未打开，请使用结果卡中的复制地址")
                return {"status":"opened"}
            return receipt(folder,token)
        if saved.is_file():
            record=read_private(saved)
            if mode=="submit" and record["hash"]!=fingerprint:
                raise ValueError("这张卡已经提交；更换服务器或凭据请打开新卡")
            if result.exists():
                if mode!="retry":
                    return receipt(folder,token)
                model=read_private(result)
                if model["kind"]!="failed":
                    if model.get("panel")=="hiddify" and model.get("password") and model.get("url"):
                        verify_hiddify_setup(model)
                        save_private(result,model)
                    return receipt(folder,token)
            d=record["fields"]
        elif mode=="submit":
            d=open_form(folder,token,parts,panel)
            record={"hash":fingerprint,"fields":d}
            save_private(saved,record)
        else:
            raise ValueError("请先提交部署表单")
        try:
            info=remote(d,token)
        except DeployError as exc:
            info={"kind":"failed","code":str(exc)}
        model=make_receipt(d,info)
        if d.get("autoMcp") and model["kind"]=="created":
            model["autoMcpPending"]=True
        elif d.get("autoMcp") and model["kind"]=="existing":
            model["mcpNotice"]="点「添加 MCP」使用现有面板管理员接入。"
        save_private(result,model)
        return receipt(folder,token)


def main():
    from mcp_onboard import attach_deployment,check_named,connection_names,existing_form,submit_existing,valid_id
    from mcp_panel import ConnectError
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=["form","submit","retry","receipt","open","mcp-form","mcp-submit","mcp-add","mcp-list","mcp-status"])
    parser.add_argument("id",nargs="?")
    parser.add_argument("--state",type=Path,default=Path.cwd()/"work"/"3x-ui-deploy")
    parser.add_argument("--visual",type=Path)
    args=parser.parse_args()
    state=private_dir(args.state.resolve())
    try:
        if args.mode=="form":
            panel=args.id or "3x-ui"
            if panel not in PANELS:
                raise ValueError("请选择 3X-UI、S-UI 或 Hiddify Manager")
            result=panel_form(state,args.visual or state,panel)
        elif args.mode=="mcp-form":
            result=existing_form(state,args.visual)
        elif args.mode=="mcp-add":
            token=valid_id(args.id)
            folder=state/token
            if not (folder/"result.bin").is_file():
                raise ConnectError("找不到当前工作区的原部署回执。")
            with locked(folder):
                result=attach_deployment(state,token)
        elif args.mode=="mcp-list":
            result={"status":"mcp_list","aliases":connection_names()}
        elif args.mode=="mcp-status":
            result=check_named(state,args.id or "")
        elif args.mode=="mcp-submit":
            result=submit_existing(state,sys.stdin.buffer.read(18001).decode("utf-8-sig"))
        else:
            arg=sys.stdin.buffer.read(18001).decode("utf-8-sig") if args.mode=="submit" else args.id or ""
            result=process(state,args.mode,arg)
    except ConnectError as exc:
        result={"status":"error","message":str(exc)}
    except ValueError as exc:
        result={"status":"error","message":str(exc) if type(exc) is ValueError and str(exc) and ord(str(exc)[0])>127 else "部署卡或本机记录无效"}
    except Exception:
        result={"status":"error","message":ERRORS["LOCAL_IO"]}
    print(json.dumps(result,ensure_ascii=True))


if __name__=="__main__":
    main()
