"""Publish and verify the native S-UI subscription for the selected account."""
from base64 import b64decode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPSConnection, HTTPException
import json
import re
import time
from urllib.parse import quote, urldefrag, urlsplit, urlunsplit

import yaml


LOOPBACKS = {"127.0.0.1", "::1", "localhost"}
LIMIT = 1_000_000


def can_enable(settings, receipt, clients, inbounds):
    port=str(settings.get("subPort") or "")
    return (not clients and not inbounds and settings.get("subListen") in LOOPBACKS
            and not any(settings.get(key) for key in ("subURI","subDomain","subCertFile","subKeyFile"))
            and bool(re.fullmatch(r"[0-9]{1,5}",port)) and 1<=int(port)<=65535
            and bool(receipt.get("cert") and receipt.get("key")))


def public_base(settings, host):
    if settings.get("subURI"):
        base=urlsplit(settings["subURI"])
    elif (settings.get("subListen") not in LOOPBACKS and settings.get("subCertFile")
          and settings.get("subKeyFile")):
        domain=settings.get("subDomain") or host
        if ":" in domain and not domain.startswith("["):
            domain=f"[{domain}]"
        port=int(settings.get("subPort") or 0)
        base=urlsplit(f"https://{domain}{'' if port==443 else ':'+str(port)}{settings.get('subPath') or '/'}")
    else:
        return None
    if base.scheme!="https" or not base.hostname or base.username or base.password or base.query or base.fragment:
        return None
    return urlunsplit((base.scheme,base.netloc,base.path.rstrip("/")+"/","",""))


def decode64(value):
    return b64decode(value+b"="*(-len(value)%4),altchars=b"-_",validate=True)


def link_signature(link):
    url=urldefrag(link).url
    if not url.startswith("vmess://"):
        return url
    config=json.loads(decode64(url.removeprefix("vmess://").encode("ascii")))
    config.pop("ps",None)
    return config


def has_link(body, link):
    if b"://" not in body:
        body=decode64(b"".join(body.split()))
    expected=link_signature(link)
    for entry in body.decode("utf-8-sig").splitlines():
        try:
            if entry and link_signature(entry.strip())==expected:
                return True
        except (UnicodeError,ValueError,AttributeError):
            continue
    return False


def has_clash_proxy(body, host, inbound, credential, reality_client=None):
    config=yaml.safe_load(body)
    proxies=config.get("proxies") if isinstance(config,dict) else None
    if not isinstance(proxies,list):
        return False
    family=inbound["type"]
    expected_type="ss" if family=="shadowsocks" else family
    expected={key:credential[key] for key in ("uuid","password") if key in credential}
    if not expected:
        return False
    if family=="shadowsocks":
        expected.update(cipher=inbound["method"],password=inbound["password"]+":"+expected["password"])
    if family=="vless" and not inbound.get("transport") and credential.get("flow"):
        expected["flow"]=credential["flow"]
        expected["client-fingerprint"]="chrome"
    if reality_client:
        keys=reality_client["reality"]
        expected.update({"tls":True,"servername":reality_client["server_name"],
                         "client-fingerprint":reality_client["utls"]["fingerprint"],
                         "reality-opts":{"public-key":keys["public_key"],"short-id":keys["short_id"]}})
    if inbound.get("obfs"):
        expected.update(obfs=inbound["obfs"]["type"], **{"obfs-password":inbound["obfs"]["password"]})
    transport=inbound.get("transport") or {}
    if transport.get("type")=="grpc":
        expected.update(network="grpc", **{"grpc-opts":{"grpc-service-name":transport["service_name"]}})
    ws_expected={}
    if transport.get("type") in ("ws","httpupgrade"):
        expected["network"]="ws"
        ws_expected["path"]=transport["path"]
        if transport["type"]=="httpupgrade":
            ws_expected["v2ray-http-upgrade"]=True

    def has_ws_options(proxy):
        if not ws_expected:
            return True
        options=proxy.get("ws-opts")
        return isinstance(options,dict) and all(options.get(key)==value for key,value in ws_expected.items())

    return any(isinstance(proxy,dict) and proxy.get("type")==expected_type
               and proxy.get("server")==host and proxy.get("port")==inbound["listen_port"]
               and has_ws_options(proxy)
               and all(proxy.get(key)==value for key,value in expected.items()) for proxy in proxies)


def verify(url, validator, *, timeout=6):
    result={"url":url,"verified":False}
    try:
        parsed=urlsplit(url)
        target=urlunsplit(("","",parsed.path,parsed.query,""))
        with closing(HTTPSConnection(parsed.hostname,parsed.port or 443,timeout=timeout)) as connection:
            connection.request("GET",target,headers={"User-Agent":"manage-3x-ui","Accept-Encoding":"identity"})
            response=connection.getresponse()
            result["httpStatus"]=response.status
            if response.status==200:
                body=response.read(LIMIT+1)
                result["verified"]=len(body)<=LIMIT and validator(body)
        if not result["verified"]:
            result["diagnostic"]="订阅尚未返回此节点"
    except (OSError,HTTPException,UnicodeError,ValueError,yaml.YAMLError,RecursionError):
        result["diagnostic"]="订阅公网 HTTPS 尚未通过验证"
    return result


def verify_startup(url, validator):
    deadline=time.monotonic()+10
    while True:
        remaining=deadline-time.monotonic()
        result=verify(url,validator,timeout=max(.05,min(2,remaining)))
        remaining=deadline-time.monotonic()
        if result["verified"] or remaining<=0:
            return result
        time.sleep(min(.2,remaining))


def subscription_target(session, settings, plan, client, inbound):
    base=public_base(settings,session.host)
    starting=False
    if not base and plan.get("enableSubscription"):
        old_clients=[row for row in session.rows("clients") if row["id"]!=client["id"]]
        old_inbounds=[row for row in session.rows("inbounds") if row["id"]!=inbound["id"]]
        if can_enable(settings,session.receipt,old_clients,old_inbounds):
            # The card declares the new public listener before confirmation.
            # Persist a stable, opaque path so retrying the same save keeps the URL.
            changes={"subListen":"", "subPath":"/sub-"+plan["subscriptionPath"]+"/",
                     "subCertFile":session.receipt["cert"],"subKeyFile":session.receipt["key"]}
            try:
                session.save("settings",changes)
                settings=session.request("settings")
                if all(settings.get(key)==value for key,value in changes.items()):
                    base=public_base(settings,session.host)
                    starting=bool(base)
                    session.request("restartApp",values={})
            except (OSError,HTTPException,ValueError):
                pass
    return (base+quote(client["name"],safe="") if base else None),starting


def subscription_results(session, plan, client, inbound, link, url, starting=False):
    if not url:
        diagnostic="面板尚未提供公网 HTTPS 订阅"
        return {kind:{"verified":False,"diagnostic":diagnostic} for kind in ("sub","clash")}
    name=inbound["type"]
    key="shadowsocks16" if inbound.get("method")=="2022-blake3-aes-128-gcm" else name
    credential=(client.get("config") or {}).get(key) or plan["credential"]
    reality_client=(plan.get("reality") or {}).get("client")
    validate=verify_startup if starting else verify
    with ThreadPoolExecutor(max_workers=2) as executor:
        sub=executor.submit(validate,url,lambda body:has_link(body,link))
        clash=executor.submit(validate,url+"?format=clash",
                              lambda body:has_clash_proxy(body,session.host,inbound,credential,reality_client))
        return {"sub":sub.result(),"clash":clash.result()}
