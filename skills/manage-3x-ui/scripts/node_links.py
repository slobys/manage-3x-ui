"""Decode supported direct share links into the exact native client parameters being tested."""
import base64
import json
from urllib.parse import parse_qs, unquote, urlsplit


def decode64(text):
    data = text.encode("ascii")
    return base64.b64decode(data + b"=" * (-len(data) % 4), altchars=b"-_", validate=True).decode()


def need(condition):
    if not condition:
        raise ValueError("unsupported or inconsistent node parameters")


def parse_link(uri):
    need(isinstance(uri,str) and not any(c.isspace() or ord(c)<32 for c in uri))
    scheme, sep, tail = uri.partition("://")
    need(sep and scheme in {"vless","vmess","trojan","ss","hysteria2","hy2"})
    if scheme=="vmess" and "@" not in tail.split("#",1)[0]:
        v=json.loads(decode64(tail.split("#",1)[0]))
        need(isinstance(v,dict) and str(v.get("aid",0))=="0")
        need(not any(v.get(k) for k in ("ech","pcs","vcn","finalmask","extra","downloadSettings")))
        need(not any(str(v.get(k,"0")).lower() not in {"0","false","no","off",""} for k in ("insecure","allowInsecure","skip-cert-verify")))
        net=v.get("net","tcp")
        need(v.get("type","none") in {"","none","gun"} and net in {"tcp","raw","ws","grpc"})
        p=dict(protocol="vmess",host=v["add"],port=int(v["port"]),auth=v["id"],network=net,
               security=v.get("tls") or "none",sni=v.get("sni") or "",cipher=v.get("scy") or "auto",
               path=v.get("path") or "",wsHost=v.get("host") or "",serviceName=v.get("path") or "",
               fingerprint=v.get("fp") or "",alpn=v.get("alpn") or "",authority=v.get("authority") or "")
    else:
        a=urlsplit(uri)
        q=parse_qs(a.query,keep_blank_values=True)
        need(all(len(v)==1 for v in q.values()))
        q={k:v[0] for k,v in q.items()}
        padding=""
        if q.get("type")=="xhttp":
            extra=json.loads(q.pop("extra","{}"))
            need(isinstance(extra,dict) and set(extra)<={"mode","xPaddingBytes"} and extra.get("mode",q.get("mode","auto"))==q.get("mode","auto"))
            padding=q.pop("x_padding_bytes",extra.get("xPaddingBytes",""))
            need(isinstance(padding,str) and extra.get("xPaddingBytes",padding)==padding)
        for key in list(q):
            if key.lower() in {"insecure","allowinsecure","allow_insecure","skip-cert-verify"}:
                need(q.pop(key).lower() in {"0","false","off","no"})
        allowed={"type","security","encryption","flow","fp","sni","alpn","pbk","sid","spx","support-x25519mlkem768",
                 "headerType","path","host","mode","serviceName","authority","obfs","obfs-password"}
        need(not (q.keys()-allowed) and q.get("headerType","none") in {"","none"} and q.get("support-x25519mlkem768","true")=="true")
        need(a.hostname and a.port and a.username)
        auth=unquote(a.username)
        hy=scheme in {"hysteria2","hy2"}
        net=q.get("type","hysteria" if hy else "tcp")
        p=dict(protocol="hysteria" if hy else "shadowsocks" if scheme=="ss" else scheme,host=a.hostname,port=a.port,
               network=net,security=q.get("security","tls" if hy or scheme=="trojan" else "none"),auth=auth,
               sni=q.get("sni",""),flow=q.get("flow",""),fingerprint=q.get("fp",""),alpn=q.get("alpn",""),
               publicKey=q.get("pbk",""),sid=q.get("sid",""),spider=q.get("spx","/"),path=q.get("path",""),
               mode=q.get("mode","auto"),padding=padding,wsHost=q.get("host",""),serviceName=q.get("serviceName",""),authority=q.get("authority",""),
               obfs=q.get("obfs-password",""),obfsType=q.get("obfs",""),encryption=q.get("encryption","none"))
        if scheme=="ss":
            userinfo=a.netloc.rsplit("@",1)[0]
            raw=unquote(userinfo) if ":" in unquote(userinfo) else decode64(unquote(userinfo))
            method,colon,password=raw.partition(":")
            need(colon and method and password)
            p.update(method=method,auth=password)
        else:
            need(a.password is None)
        if scheme=="vmess":
            p.update(cipher=q.get("encryption","auto"))
    if p["network"]=="raw":
        p["network"]="tcp"
    need(p["host"] and p["auth"] and 1<=p["port"]<=65535 and p["security"] in {"none","tls","reality"})
    return p


def agrees(p,e,hosts):
    if any(p.get(k)!=e.get(k) for k in ("protocol","network","security","auth","port")) or p["host"].lower() not in {h.lower() for h in hosts if h}:
        return False
    if e["protocol"]=="shadowsocks" and p.get("method")!=e["method"]: return False
    if e["protocol"]=="vmess" and p.get("cipher","auto")!=e.get("cipher","auto"): return False
    if e["protocol"]=="vless" and (p.get("flow","")!=e.get("flow","") or p.get("encryption","none")!="none"): return False
    if e["security"]=="reality":
        if not (p.get("publicKey")==e.get("publicKey") and p.get("sid") in e["shortIds"] and p.get("sni") in e["names"] and p.get("fingerprint")): return False
        if e.get("fingerprint") and p.get("fingerprint")!=e["fingerprint"]: return False
    if e["security"]=="tls":
        if (p.get("sni") or p["host"]).lower()!=(e.get("sni") or p["host"]).lower(): return False
        if p.get("alpn") and e.get("alpn") and p["alpn"].split(",")!=e["alpn"]: return False
    if e["network"] in {"ws","xhttp"}:
        if (p.get("path") or "/")!=(e.get("path") or "/") or (p.get("wsHost") or "").lower()!=(e.get("wsHost") or "").lower(): return False
    if e["network"]=="xhttp" and (p.get("mode","auto")!=e.get("mode","auto") or p.get("padding","")!=e.get("padding","")): return False
    if e["network"]=="grpc" and (p.get("serviceName")!=e.get("serviceName") or p.get("authority") or p.get("mode")=="multi"): return False
    if e["protocol"]=="hysteria" and (p.get("obfs","")!=e.get("obfs","") or
            p.get("obfsType","")!=("salamander" if e.get("obfs") else "")): return False
    return True


def select(links,e,hosts):
    hits={}
    for uri in links:
        try:
            p=parse_link(uri)
            if agrees(p,e,hosts): hits[uri.partition("#")[0]]=(uri,p)
        except (ValueError,KeyError,TypeError,UnicodeError):
            continue
    need(len(hits)==1)
    return next(iter(hits.values()))


def outbound(p):
    protocol=p["protocol"]
    endpoint={"address":p["host"],"port":p["port"]}
    if protocol in {"vless","vmess"}:
        user={"id":p["auth"]}
        if protocol=="vless":
            user.update(encryption=p.get("encryption","none"),flow=p.get("flow",""))
        else:
            user.update(security=p.get("cipher","auto"),alterId=0)
        settings={"vnext":[dict(endpoint,users=[user])]}
    else:
        need(protocol in {"trojan","shadowsocks"})
        server=dict(endpoint,password=p["auth"])
        if protocol=="shadowsocks": server["method"]=p["method"]
        settings={"servers":[server]}
    stream={"network":p["network"],"security":p["security"]}
    if p["security"]=="tls":
        tls={"serverName":p.get("sni") or p["host"],"allowInsecure":False}
        if p.get("fingerprint"): tls["fingerprint"]=p["fingerprint"]
        if p.get("alpn"): tls["alpn"]=p["alpn"].split(",")
        stream["tlsSettings"]=tls
    if p["security"]=="reality":
        stream["realitySettings"]={"serverName":p["sni"],"fingerprint":p["fingerprint"],"password":p["publicKey"],
                                   "shortId":p["sid"],"spiderX":p.get("spider","/")}
    if p["network"]=="ws":
        stream["wsSettings"]={"path":p.get("path") or "/","host":p.get("wsHost","")}
    if p["network"]=="grpc":
        stream["grpcSettings"]={"serviceName":p["serviceName"],"authority":p.get("authority",""),"multiMode":False}
    if p["network"]=="xhttp":
        stream["xhttpSettings"]={"path":p.get("path") or "/","host":p.get("wsHost",""),"mode":p.get("mode","auto")}
        if p.get("padding"): stream["xhttpSettings"]["xPaddingBytes"]=p["padding"]
    return {"protocol":protocol,"settings":settings,"streamSettings":stream}
