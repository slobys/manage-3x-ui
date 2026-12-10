"""Provision a user and deliver one native VLESS or Hysteria 2 configuration."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

from deploy_form import PANELS, decrypt_form, new_form, private_dir, read_private, save_private, split_wire
from hiddify_client import CLIENT_ERRORS, HiddifyResponse, HiddifySession, subscription_exports, user_base
from hiddify_profiles import PROFILES, VLESS_TLS_TRANSPORTS, native_domains, options, switches
from node_links import parse_link
from node_receipt import render
from panel_deploy import locked
from panel_inventory import deployment_dir
from sui_probe import relay


HEADING = "创建节点 · Hiddify"
TOKEN = r"[a-f0-9]{32}"
PROTOCOLS = {"vless": ("vless_enable","VLESS"), "hysteria2": ("hysteria_enable","Hysteria 2"),
             "trojan": ("trojan_enable","Trojan")}
TRANSPORTS = {"tcp": "TCP", "ws": "WebSocket", "grpc": "gRPC", "httpupgrade": "HTTPUpgrade"}


def deployment(work, deploy_id):
    state = deployment_dir(work,deploy_id)
    result = read_private(state/"result.bin")
    if (result.get("panel") != "hiddify" or result.get("version") != PANELS["hiddify"][1]
            or result.get("kind") != "created" or not result.get("public") or not result.get("url")):
        raise ValueError("请使用通过公网 HTTPS 验收的 Hiddify v14.2.0 部署回执")
    try:
        result["expectedIp"] = str(ipaddress.ip_address(result.get("expectedIp") or result.get("identity")))
    except (ValueError,TypeError):
        raise ValueError("此旧回执缺少 VPS 地址，无法安全核对目标服务器") from None
    return state, result


def node_form(work, thread, deploy_id, family):
    _, panel = deployment(work,deploy_id)
    preferred = {"vless":"vless-auto", "hy2":"hy2-tls", "hysteria2":"hy2-tls", "hysteria 2":"hy2-tls",
                 "trojan":"trojan-tcp", "reality":"vless-reality", "cdn":"vless-cdn-ws"}.get(family,family)
    if preferred not in PROFILES:
        raise ValueError("请选择列表中的 Hiddify 节点方案")
    root = private_dir(work/"hiddify-node")
    label = PROTOCOLS[PROFILES[preferred].family][1]
    status, domains, ready = None, None, None
    password_required = not bool(panel.get("password"))
    if panel.get("password"):
        try:
            with contextlib.closing(HiddifySession(panel["url"], panel["expectedIp"], timeout=5)) as session:
                session.login(panel["password"])
                ready = session.api("quick-setup/").get("needs_setup") is False
                if ready:
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        state = pool.submit(switches, session)
                        domain_list = pool.submit(native_domains, session)
                        status, domains = state.result(), domain_list.result()
        except HiddifyResponse as error:
            password_required = error.status in (401,403)
        except (*CLIENT_ERRORS, KeyError, TypeError):
            pass
    choices = options(status, domains)
    return new_form(root,root,asset="hiddify-node-form.html",stem="hiddify-node-form",
                    status="awaiting_node",display={"preferred":preferred,"choices":choices,"server":panel["name"],
                    "account":label+" "+time.strftime("%m%d-%H%M"),"requirePassword":password_required,
                    "needsSetup":ready is False},
                    binding={"deploy":deploy_id,"thread":thread,
                             "choices":{row["id"]: row["domains"] for row in choices if not row["blocked"]}})


def validate(fields, binding=None):
    if not isinstance(fields,dict):
        raise ValueError("请提交原 Hiddify 节点表单")
    if binding and "choices" in binding:
        profile, domain = fields.get("profile"), fields.get("domain")
        allowed = binding["choices"]
        if (not isinstance(profile,str) or profile not in allowed or not isinstance(domain,str) or
                (allowed[profile] and domain not in allowed[profile]) or (not allowed[profile] and domain)):
            raise ValueError("请从原卡选择可用的方案和入口")
        if set(fields)!={"profile","domain","name","quota","days","enable","password"}:
            raise ValueError("请提交原 Hiddify 节点表单")
        fields = {**fields, "family": PROFILES[profile].family}
    elif set(fields)!={"family","name","quota","days","enable","password"}:
        raise ValueError("请提交原 Hiddify 节点表单")
    family,name,quota,days,enable,password = (fields[key] for key in ("family","name","quota","days","enable","password"))
    if (family not in tuple(PROTOCOLS) or not isinstance(name,str) or not 1<=len(name.strip())<=80 or
            not isinstance(password,str) or len(password)>100 or
            any(ord(character)<32 or ord(character)==127 for character in name+password) or type(enable) is not bool or
            type(quota) is not int or not 1<=quota<=1_000_000 or type(days) is not int or not 1<=days<=10_000):
        raise ValueError("请检查协议、用户名称、流量上限及有效期")
    return dict(fields,name=name.strip())


def finish_protocol_apply(session, key, plan, save):
    available = switches(session)
    keys = (key,) if isinstance(key,str) else key
    if any(name not in available for name in keys):
        raise ValueError("面板未提供该协议")
    missing = {name: available[name] for name in keys if not available[name].get("enabled")}
    if missing:
        if not plan["enable"]:
            raise ValueError("方案所需开关尚未启用，请在节点表单中明确允许为整台面板启用")
        if any(row.get("apply_mode") not in ("nothing","apply_config") for row in missing.values()):
            raise ValueError("该协议需要通过 Hiddify 管理面板完成安装")
        plan["applyPending"]=plan.get("applyPending") or any(row["apply_mode"]=="apply_config" for row in missing.values())
        save()
        session.api("protocols/",method="PUT",payload={"values":{name:True for name in missing}})
    finish_apply(session,plan,save)


def finish_apply(session, plan, save):
    if not plan.get("applyPending"):
        return
    if not plan.get("applyStarted"):
        job=session.api("apply/apply/",method="POST",payload={})
        if job.get("log")!="0-install.log" or type(job.get("started")) not in (int,float):
            raise ValueError("Hiddify 未返回有效的应用任务")
        plan["applyStarted"]=job["started"]
        save()
    started=plan["applyStarted"]
    log="apply/log/?"+urlencode({"file":"0-install.log","since":started,"tail":1})
    deadline=time.monotonic()+240
    while time.monotonic()<deadline:
        with contextlib.suppress(*CLIENT_ERRORS):
            if session.api(log).get("finished") is True and "apply" not in session.api("apply/").get("running",[]):
                plan["applyPending"]=False
                save()
                return
        time.sleep(3)
    raise ValueError("协议配置应用仍待核验，请稍后提交同一张卡重试")


def create_user(session, plan):
    endpoint=f"users/{plan['uuid']}/"
    try:
        user=session.api(endpoint)["user"]
    except HiddifyResponse as error:
        if error.status!=404:
            raise
        session.api("users/",method="POST",payload={"uuid":plan["uuid"],"name":plan["name"],
                    "usage_limit_GB":plan["quota"],"package_days":plan["days"]})
        user=session.api(endpoint)["user"]
    if (user.get("uuid")!=plan["uuid"] or user.get("name")!=plan["name"] or user.get("enable") is not True or
            user.get("usage_limit_GB")!=plan["quota"] or user.get("package_days")!=plan["days"]):
        raise ValueError("新增 Hiddify 用户的配置回读不一致")


def candidate(uri, family, host, uuid, profile=None):
    parts=urlsplit(uri)
    query=parse_qsl(parts.query,keep_blank_values=True)
    # Hiddify marks only its own share format with this option.
    clean=urlunsplit(parts._replace(query=urlencode([(k,v) for k,v in query if (k,v)!=("hiddify","1")])))
    params=parse_link(clean)
    expected="hysteria" if family=="hysteria2" else family
    security = profile.security if profile else "tls"
    if (parts.path not in ("","/") or params["host"]!=host or params["auth"]!=uuid or params["protocol"]!=expected or params["security"]!=security or
            params["encryption"]!="none" or params["flow"] not in (("", "xtls-rprx-vision") if security=="reality" else ("",)) or
            params["network"] not in (("hysteria",) if family=="hysteria2" else TRANSPORTS)):
        raise ValueError("Unsupported Hiddify share link")
    if profile and profile.network and params["network"] != profile.network:
        raise ValueError("Hiddify share link uses another transport")
    if params["network"]=="grpc" and (params["authority"] not in ("",params["sni"] or host) or
            dict(query).get("mode") in ("multi","multigun")):
        raise ValueError("Unsupported gRPC mode")
    return params


def clash_contains(proxies, params, family):
    for proxy in proxies:
        if not isinstance(proxy,dict) or proxy.get("skip-cert-verify") or proxy.get("type")!=family or \
                (proxy.get("server"),proxy.get("port"))!=(params["host"],params["port"]):
            continue
        if family=="hysteria2":
            if (proxy.get("password")==params["auth"] and (proxy.get("sni") or params["host"])==(params["sni"] or params["host"])
                    and (proxy.get("obfs") or "")==params["obfsType"] and (proxy.get("obfs-password") or "")==params["obfs"]):
                return True
            continue
        reality = proxy.get("reality-opts") or {}
        if (proxy.get("password" if family=="trojan" else "uuid")!=params["auth"] or proxy.get("tls") is not True or
                (proxy.get("flow") or "")!=params["flow"] or
                (proxy.get("servername") or proxy.get("sni") or params["host"])!=(params["sni"] or params["host"])):
            continue
        if params["security"]=="reality":
            if (reality.get("public-key"), reality.get("short-id") or "")!=(params["publicKey"],params["sid"]):
                continue
        elif reality:
            continue
        network=params["network"]
        if network=="tcp" and proxy.get("network","tcp")=="tcp":
            return True
        if network=="grpc" and proxy.get("network")=="grpc" and \
                (proxy.get("grpc-opts") or {}).get("grpc-service-name")==params["serviceName"]:
            return True
        if network in ("httpupgrade","ws") and proxy.get("network")=="ws":
            options=proxy.get("ws-opts") or {}
            host=(options.get("headers") or {}).get("Host") or ""
            if (options.get("path") or "/")== (params["path"] or "/") and host==params["wsHost"] and \
                    bool(options.get("v2ray-http-upgrade"))==(network=="httpupgrade"):
                return True
    return False


def outbound(params, family):
    server=params["host"]
    tls={"enabled":True,"server_name":params["sni"] or server}
    config={"type":family,"server":server,"server_port":params["port"],"tls":tls}
    if params["alpn"]:
        tls["alpn"]=params["alpn"].split(",")
    if family=="hysteria2":
        config["password"]=params["auth"]
        if params["obfsType"]=="salamander" and params["obfs"]:
            config["obfs"]={"type":"salamander","password":params["obfs"]}
        elif params["obfsType"] or params["obfs"]:
            raise ValueError("Unsupported Hysteria 2 obfuscation")
        return config
    config["password" if family=="trojan" else "uuid"]=params["auth"]
    if params["security"]=="reality":
        public, short, fingerprint = params["publicKey"], params["sid"], params["fingerprint"] or "chrome"
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}",public) or not re.fullmatch(r"(?:[a-fA-F0-9]{2}){0,8}",short) or not params["sni"]:
            raise ValueError("Invalid REALITY link")
        tls["reality"]={"enabled":True,"public_key":public,"short_id":short}
        tls["utls"]={"enabled":True,"fingerprint":fingerprint}
        if params["flow"]:
            config["flow"]=params["flow"]
    network=params["network"]
    if network=="grpc":
        config["transport"]={"type":"grpc","service_name":params["serviceName"]}
    elif network in ("ws","httpupgrade"):
        transport={"type":network,"path":params["path"] or "/"}
        if params["wsHost"]:
            if network=="httpupgrade":
                transport["host"]=params["wsHost"]
            else:
                transport["headers"]={"Host":params["wsHost"]}
        config["transport"]=transport
    return config


def deliver(session, base, plan, folder):
    subscriptions,links,proxies=subscription_exports(session,base)
    family=plan["family"]
    profile=PROFILES.get(plan.get("profile"))
    host=plan.get("domain") or session.host
    candidates=[]
    for link in dict.fromkeys(links):
        try:
            params=candidate(link,family,host,plan["uuid"],profile)
            config=outbound(params,family)
        except (ValueError,UnicodeError):
            continue
        candidates.append((link,params,config,clash_contains(proxies,params,family)))
    candidates.sort(key=lambda item:(not item[3], item[1]["network"] not in ("tcp","hysteria")))
    if not candidates:
        return {"subscriptions":subscriptions,"verified":False,"verificationLabel":"已创建用户 · 订阅未导出所选组合"}
    core=shutil.which(os.environ.get("SING_BOX_BIN") or "sing-box")
    curl=shutil.which("curl.exe") or shutil.which("curl")
    link,params,_,clash=candidates[0]
    probe={"verified":False}
    if core and curl:
        # Select from the panel's trusted TLS export and report the exact link that was tested.
        for link,params,config,clash in candidates[:3]:
            try:
                probe=relay(core,curl,config,folder)
            except (OSError,ValueError):
                probe={"verified":False}
            if probe["verified"]:
                break
    subscriptions["sub"]["verified"]=True
    subscriptions["clash"]["verified"]=clash
    network=TRANSPORTS.get(params["network"],"UDP")
    security = "REALITY" if params["security"]=="reality" else "TLS"
    suffix = " + Vision" if params["flow"] else ""
    return {**probe,"uri":link,"port":params["port"],"protocol":f"{PROTOCOLS[family][1]} + {network} + {security}{suffix}",
            "subscriptions":subscriptions}


def node_reply(work, thread, wire):
    token,parts=split_wire(wire,heading=HEADING)
    folder=work/"hiddify-node"/token
    if not folder.is_dir():
        raise ValueError("找不到当前聊天的 Hiddify 节点卡")
    digest=hashlib.sha256(wire.strip().replace("\r\n","\n").encode()).hexdigest()
    state=folder/"operation.bin"
    with locked(folder):
        if state.is_file():
            record=read_private(state)
            if record["digest"]!=digest or record["thread"]!=thread:
                raise ValueError("这张 Hiddify 节点卡已用于其他提交")
        else:
            fields,binding=decrypt_form(folder,token,parts)
            if not isinstance(binding,dict) or binding.get("thread")!=thread:
                raise ValueError("请在原聊天中提交 Hiddify 节点表单")
            record={"deploy":binding["deploy"],"thread":thread,"plan":{**validate(fields,binding),"uuid":str(uuid4())},"digest":digest}
            save_private(state,record)
        plan=record["plan"]
        deploy_dir,panel=deployment(work,record["deploy"])
        with locked(deploy_dir), contextlib.closing(HiddifySession(panel["url"],panel["expectedIp"])) as session:
            password=plan.get("password") or panel.get("password")
            if not password:
                raise ValueError("请在节点表单填写现有管理员密码")
            session.login(password)
            if session.api("quick-setup/").get("needs_setup") is not False:
                raise ValueError("请先完成 Hiddify 的首次设置")
            if not record.get("created"):
                meta=session.api("users/")
                if meta.get("read_only"):
                    raise ValueError("此 Hiddify 子面板的用户由主面板管理")
                base=user_base(session,meta,plan["uuid"])
                profile = PROFILES.get(plan.get("profile"))
                if profile:
                    hosts = native_domains(session)[profile.domain_mode]
                    if not hosts or (plan.get("domain") and plan["domain"] not in hosts):
                        raise ValueError("所选 Hiddify 入口已变化，请刷新节点选择卡")
                    if plan["profile"]=="vless-auto":
                        active_switches = switches(session)
                        if not any(active_switches.get(name,{}).get("enabled") for name in VLESS_TLS_TRANSPORTS):
                            raise ValueError("暂无已启用的 VLESS TLS 传输，请在更多方案中选择")
                    plan["domain"] = plan.get("domain") or (session.host if session.host in hosts else hosts[0])
                finish_protocol_apply(session,profile.switches if profile else PROTOCOLS[plan["family"]][0],
                                      plan,lambda:save_private(state,record))
                create_user(session,plan)
                record.update(created=True,base=base)
                save_private(state,record)
            result=deliver(session,record["base"],plan,folder)
        name=plan["name"]
        selected=PROFILES.get(plan.get("profile"))
        card=render({"name":name,"protocol":result.get("protocol") or (selected.combination if selected else PROTOCOLS[plan["family"]][1]),
                     "region":"Hiddify","account":name,"created":True,"port":result.get("port")},result,folder)
        # Discard an override when the deployment's encrypted receipt already has it.
        if plan.get("password")==panel.get("password") or not plan.get("password"):
            plan.pop("password",None)
            save_private(state,record)
        return {"status":"created","panel":"hiddify","visualPath":str(card),"port":result.get("port"),
                "nodeVerified":result["verified"],"hasNode":bool(result.get("uri")),
                "subscriptions":{key:item["verified"] for key,item in result["subscriptions"].items()}}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=("form","reply"))
    parser.add_argument("thread")
    parser.add_argument("deploy_id",nargs="?")
    parser.add_argument("family",nargs="?",default="vless")
    args=parser.parse_args()
    work=Path.cwd()/"work"
    try:
        if args.mode=="form":
            if not re.fullmatch(TOKEN,args.deploy_id or ""):
                raise ValueError("请提供有效的 Hiddify 部署卡 ID")
            result=node_form(work,args.thread,args.deploy_id,args.family)
        else:
            result=node_reply(work,args.thread,sys.stdin.buffer.read(18001).decode("utf-8-sig"))
    except (*CLIENT_ERRORS,KeyError,TypeError) as error:
        message=str(error)
        if isinstance(error,HiddifyResponse):
            message=f"Hiddify 管理接口返回 HTTP {error.status}，请核对管理员密码或从原卡重试"
        elif not (type(error) is ValueError and message and ord(message[0])>127):
            message="Hiddify 连接或回读失败，请从原卡重试"
        result={"status":"error","message":message}
    print(json.dumps(result,ensure_ascii=True))


if __name__=="__main__":
    main()
