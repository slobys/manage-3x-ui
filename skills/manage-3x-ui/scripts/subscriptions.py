"""Resolve the panel's two subscription publications and check their selected node privately."""
import base64
import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from node_links import select

LIMIT = 4 * 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def public_url(cfg, kind, sub_id):
    if not cfg.get("subEnable") or (kind=="clash" and not cfg.get("subClashEnable")):
        return None
    if not isinstance(sub_id,str) or not sub_id or len(sub_id)>256:
        raise ValueError("missing subscription identity")
    custom=cfg.get("subClashURI" if kind=="clash" else "subURI")
    if custom:
        prefix=custom.strip()
        if not prefix.endswith("/"): prefix+="/"
    else:
        path=cfg.get("subClashPath" if kind=="clash" else "subPath")
        if not path or "?" in path or "#" in path or "\\" in path: raise ValueError("invalid subscription path")
        base=None
        if kind=="clash" and cfg.get("subURI"):
            advertised=urlsplit(cfg["subURI"])
            if advertised.scheme in {"http","https"} and advertised.hostname and advertised.username is None:
                base=advertised.scheme+"://"+advertised.netloc
        if base is None:
            host=cfg.get("subDomain") or cfg.get("fallbackHost")
            if not host: raise ValueError("subscription hostname unavailable")
            try:
                addr=ipaddress.ip_address(host.strip("[]"))
                host=f"[{addr}]" if addr.version==6 else str(addr)
            except ValueError:
                if not re.fullmatch(r"[a-zA-Z0-9.-]+",host): raise ValueError("invalid subscription hostname") from None
            port=int(cfg["subPort"])
            if not 1<=port<=65535: raise ValueError("invalid subscription port")
            scheme="https" if cfg.get("tls") else "http"
            base=f"{scheme}://{host}:{port}"
        prefix=base+"/"+(path.strip("/")+"/" if path.strip("/") else "")
    u=urlsplit(prefix)
    if u.scheme not in {"https","http"} or not u.hostname or u.username is not None or u.fragment or any(c.isspace() for c in prefix):
        raise ValueError("invalid configured subscription URI")
    return prefix+quote(sub_id,safe="")


def clash_matches(proxy,e,hosts):
    if not isinstance(proxy,dict): return False
    kind={"shadowsocks":"ss","hysteria":"hysteria2"}.get(e["protocol"],e["protocol"])
    authkey="uuid" if kind in {"vless","vmess"} else "password"
    if (proxy.get("type")!=kind or proxy.get(authkey)!=e["auth"] or str(proxy.get("port"))!=str(e["port"]) or
        str(proxy.get("server","")).casefold() not in {h.casefold() for h in hosts if h} or proxy.get("skip-cert-verify")): return False
    if kind=="ss":
        return (proxy.get("cipher")==e["method"] and (proxy.get("network") or "tcp")=="tcp" and
                not any(proxy.get(k) for k in ("plugin","plugin-opts","tls")))
    if kind=="vmess" and (str(proxy.get("alterId",0))!="0" or (proxy.get("cipher") or "auto")!=e.get("cipher","auto")):
        return False
    sni=proxy.get("servername") or proxy.get("sni") or proxy.get("server")
    if kind=="hysteria2":
        return ((sni or "").casefold()==(e.get("sni") or proxy["server"]).casefold() and
                (proxy.get("obfs-password") or "")==e.get("obfs","") and (proxy.get("obfs") or "")==("salamander" if e.get("obfs") else ""))
    if (proxy.get("network") or "tcp")!=e["network"] or bool(proxy.get("tls"))!=(e["security"]!="none"): return False
    if kind=="vless" and (proxy.get("flow") or "")!=e.get("flow",""): return False
    if e["security"]=="reality":
        r=proxy.get("reality-opts") or {}
        if not (r.get("public-key")==e["publicKey"] and r.get("short-id") in e["shortIds"] and sni in e["names"]): return False
        if e.get("fingerprint") and proxy.get("client-fingerprint")!=e["fingerprint"]: return False
    elif e["security"]=="tls" and sni.casefold()!=(e.get("sni") or proxy["server"]).casefold(): return False
    if e["network"] in {"ws","xhttp"}:
        options=proxy.get(e["network"]+"-opts") or {}
        if (options.get("path") or "/")!=(e.get("path") or "/"):return False
        headers=options.get("headers") or {}
        host=options.get("host") or next((v for k,v in headers.items() if k.lower()=="host"),"")
        if host.lower()!=(e.get("wsHost") or "").lower():return False
        if e["network"]=="xhttp" and ((options.get("mode") or "auto")!=e.get("mode","auto") or
                options.get("download-settings") or str(options.get("x-padding-bytes") or "")!=e.get("padding","")):return False
    if e["network"]=="grpc" and (proxy.get("grpc-opts") or {}).get("grpc-service-name","")!=e.get("serviceName",""):return False
    return True


def check_body(data,kind,e,hosts):
    if kind=="sub":
        body=data.decode("utf-8-sig").strip()
        if "://" not in body:
            packed=b"".join(data.split())
            body=base64.b64decode(packed+b"="*(-len(packed)%4),altchars=b"-_",validate=True).decode()
        select(body.splitlines(),e,hosts)
        return
    import yaml
    doc=yaml.safe_load(data)
    if not isinstance(doc,dict) or not any(clash_matches(p,e,hosts) for p in (doc.get("proxies") or [])):
        raise ValueError("missing matching proxy")


def read_one(kind,cfg,sub_id,e,hosts,reveal):
    result={"verified":False}
    try:
        address=public_url(cfg,kind,sub_id)
        if not address: return dict(result,diagnostic="面板未启用该订阅格式")
        if reveal: result["url"]=address
        headers={"Accept":"text/plain" if kind=="sub" else "application/yaml","User-Agent":"v2rayN" if kind=="sub" else "mihomo"}
        with build_opener(NoRedirect()).open(Request(address,headers=headers),timeout=6) as response:
            result["httpStatus"]=response.status
            data=response.read(LIMIT+1)
            if len(data)>LIMIT: raise ValueError("response too large")
        check_body(data,kind,e,hosts)
        result["verified"]=True
    except HTTPError as err:
        result.update(httpStatus=err.code,diagnostic="订阅服务返回 HTTP "+str(err.code))
    except (URLError,OSError,TimeoutError):
        result["diagnostic"]="订阅连接或 TLS 校验失败"
    except ImportError:
        result["diagnostic"]="本机缺少 YAML 解析器，Clash 内容待验"
    except Exception:
        result["diagnostic"]="订阅地址或返回内容未匹配所选节点"
    return result


def verify(cfg,sub_id,e,hosts,reveal):
    with ThreadPoolExecutor(max_workers=2) as pool:
        tasks={k:pool.submit(read_one,k,cfg,sub_id,e,hosts,reveal) for k in ("sub","clash")}
        return {k:f.result() for k,f in tasks.items()}
