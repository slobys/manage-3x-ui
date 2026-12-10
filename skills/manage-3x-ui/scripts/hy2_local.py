"""Private stdin bridge for the standard Hysteria 2 workflow. Uses only the standard library."""
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from export_links import encode_links, export, naming_parts
import client_menu
import styled_picker
import node_receipt
import node_links
import subscriptions


HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class Diagnostic(Exception):
    """Only messages constructed here from safe fields may be returned to chat."""


def claim_path(root, key):
    if not re.fullmatch(r"[0-9a-f]{32}", key or ""):
        raise Diagnostic("创建请求标识无效")
    return root / "work" / "3x-ui-requests" / (key + ".json")


def prepare(data, root):
    try:
        zone = ZoneInfo(data["timeZone"])
    except ZoneInfoNotFoundError:
        if data["timeZone"] != "Asia/Shanghai":
            raise Diagnostic("系统缺少所选时区") from None
        zone = timezone(timedelta(hours=8))
    stamp = datetime.now(zone).strftime("%y%m%d%H%M%S")
    code=data.get("code","HY2")
    labels = [stamp[:length] + "-" + code + "-" + data["region"] for length in (6, 10, 12)]
    result = {"date": stamp, "localNames": [name for name in labels if (root / "outputs" / (name + ".txt")).exists()]}
    if not data["create"]:
        return result
    if not data.get("turnKey"):
        raise Diagnostic("缺少当前请求标识，无法安全识别重试")
    profile=data.get("profile","hy2")
    operation = data.get("operation") or data["turnKey"]
    key = hashlib.sha256((operation + "/" + profile + "/" + data["region"] + data.get("slot","")).encode()).hexdigest()[:32]
    def password():
        if profile.startswith("ss-2022-"):
            return base64.b64encode(secrets.token_bytes(16 if profile.endswith("128") else 32)).decode()
        return secrets.token_urlsafe(30)
    result.update(key=key, claimed=claim_path(root, key).exists(), email=code.lower() + "-" + data["region"].lower() + "-" + key[:16],
                  auth=password(),serverPassword=password(), obfsPassword=secrets.token_urlsafe(22),shortId=secrets.token_hex(8),
                  pathKey=secrets.token_hex(8),id=str(uuid.uuid4()),subId=secrets.token_hex(8))
    return result


def preflight(data, root):
    if data.get("sni"):
        context = ssl.create_default_context()
        with socket.create_connection((data["host"], int(data["webPort"])), timeout=5) as tcp:
            with context.wrap_socket(tcp, server_hostname=data["sni"]):
                pass
    if data.get("claim"):
        dest = claim_path(root, data["claim"])
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            with dest.open("x", encoding="ascii") as f:
                f.write('{"save":"reserved"}\n')
        except FileExistsError:
            raise Diagnostic("同一请求已有写入记录，请先回读") from None
    return {"strictTls": bool(data.get("sni"))}


def selected(data):
    hosts = {data["host"].casefold()}
    sni = data["sni"].casefold()
    if data["localTarget"]:
        hosts.add(sni)
    candidates = set()
    flags = {"insecure", "allowinsecure", "allow_insecure", "skip-cert-verify"}
    for uri in data["links"]:
        if not isinstance(uri, str):
            continue
        try:
            p = urlsplit(uri)
            if (p.scheme not in {"hy2", "hysteria2"} or (p.hostname or "").casefold() not in hosts
                    or p.port != data["port"] or p.password is not None or unquote(p.username or "") != data["auth"]):
                continue
            q = parse_qs(p.query, keep_blank_values=True)
            if [s.casefold() for s in q.get("sni", [p.hostname])] != [sni]:
                continue
            if any(v.casefold() not in {"false","0","off","no"} for k, vals in q.items() if k.lower() in flags for v in vals):
                continue
            # Fast path provisions ordinary HY2; all unrelated or trust-changing options need explicit handling.
            if set(q) - {"sni","alpn","security","insecure"} or q.get("security", ["tls"]) != ["tls"] or q.get("alpn", ["h3"]) != ["h3"]:
                continue
            candidates.add(uri.partition("#")[0])
        except (ValueError, UnicodeError):
            continue
    if len(candidates) != 1:
        raise Diagnostic("无法唯一匹配该身份、端口、端点及严格 TLS 参数的分享链接")
    stamp, sep, suffix = data["name"].partition("-")
    if not sep or suffix != "HY2-" + data["region"]:
        raise Diagnostic("节点短名不匹配")
    try:
        blob, _ = encode_links(list(candidates), compact=naming_parts(stamp, data["region"]))
    except ValueError:
        raise Diagnostic("导入链接格式或短名校验失败") from None
    return blob


def fetch(curl, port, country, *, include_address=False):
    args = [curl, "-q", "--silent", "--show-error", "--proxy", f"socks5h://127.0.0.1:{port}", "--noproxy", "",
            "--connect-timeout", "5", "--max-time", "9"]
    if country:
        args += ["--fail", "--max-filesize", "16384", "https://www.cloudflare.com/cdn-cgi/trace"]
    else:
        args += ["--output", os.devnull, "--write-out", "%{http_code}", "https://www.gstatic.com/generate_204"]
    response = subprocess.run(args, capture_output=True, timeout=11, creationflags=HIDDEN)
    body = response.stdout.decode("ascii", "ignore")
    if response.returncode:
        return None, response.returncode
    if country:
        match = re.search(r"^loc=([A-Z]{2})\s*$", body, re.MULTILINE)
        location = match[1] if match else None
        if include_address:
            address = re.search(r"^ip=([^\r\n]+)$",body,re.MULTILINE)
            return {"country":location,"address":address[1] if address else None}, 0
        return location, 0
    return (int(body) if re.fullmatch(r"\d{3}", body) else None), 0


def probe(uri, region, core, root, xray_out=None):
    before = time.monotonic()
    curl = shutil.which("curl.exe") or shutil.which("curl")
    if not core or not Path(core).is_file() or not curl:
        return {"verified": False, "diagnostic": "本机缺少对应的原生客户端或 curl"}
    markers = set()
    ready = threading.Event()
    phrases = {"x509:": "证书校验失败", "authentication failed": "认证失败", "authentication error": "认证失败",
               "no recent network activity": "QUIC 超时", "handshake did not complete": "QUIC 握手超时",
               "address already in use": "本机测试端口被占用", "no such host": "域名解析失败"}

    def read(log):
        with log:
            for line in log:
                line = line.lower()
                if "socks5 server listening" in line:
                    ready.set()
                for phrase, label in phrases.items():
                    if phrase in line:
                        markers.add(label)
        ready.set()

    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    work = root / "work"
    work.mkdir(parents=True, exist_ok=True)
    result = {"verified": False}
    with tempfile.TemporaryDirectory(prefix="hy2-check-", dir=work) as folder:
        config = Path(folder) / "client.json"
        if xray_out is None:
            client_config={"server":uri,"socks5":{"listen":f"127.0.0.1:{port}"}}
            command=[core,"client","--disable-update-check","-c",str(config)]
        else:
            client_config={"log":{"loglevel":"warning"},"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":port,
                           "settings":{"auth":"noauth","udp":False}}],"outbounds":[xray_out]}
            command=[core,"run","-config",str(config)]
        config.write_text(json.dumps(client_config), encoding="utf-8")
        child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 cwd=folder, text=True, encoding="utf-8", errors="replace", creationflags=HIDDEN)
        worker = threading.Thread(target=read, args=(child.stdout,), daemon=True)
        worker.start()
        try:
            if xray_out is not None:
                until=time.monotonic()+4
                while time.monotonic()<until and child.poll() is None:
                    try:
                        with socket.create_connection(("127.0.0.1",port),timeout=.2): pass
                        ready.set()
                        break
                    except OSError: time.sleep(.06)
            if ready.wait(0 if xray_out is not None else 10) and child.poll() is None:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    status_test = pool.submit(fetch, curl, port, False)
                    country_test = pool.submit(fetch, curl, port, True)
                    status, curl_http = status_test.result()
                    country, curl_geo = country_test.result()
                result.update(httpStatus=status, country=country, verified=status == 204 and country == region)
                if not result["verified"]:
                    result.update(diagnostic="HTTPS 转发或出口地区未通过", curlHttp=curl_http, curlGeo=curl_geo)
            else:
                result["diagnostic"] = "原生客户端未就绪"
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(4)
            worker.join(1)
            if markers:
                result["clientDiagnostics"] = sorted(markers)
            result["clientStopped"] = child.poll() is not None
    result["probeMs"] = round((time.monotonic() - before) * 1000)
    return result


def deliver(data, root):
    if "expected" in data:
        return deliver_profile(data,root)
    blob = selected(data)
    uri = blob.decode("utf-8").rstrip("\n")
    dest = root / "outputs" / (data["name"] + ".txt")
    checked_file = False
    if data["publish"]:
        try:
            export(dest, blob)
        except ValueError:
            raise Diagnostic("导入文件名已被不同内容占用") from None
        checked_file = True
    elif dest.exists():
        if dest.is_symlink() or not dest.is_file() or dest.read_bytes() != blob:
            raise Diagnostic("已交付的导入文件与面板回读不一致")
        checked_file = True
    result = probe(uri, data["region"], data["client"], root)
    result["fileChecked"] = checked_file
    if data["publish"]:
        result["uri"] = uri
    return result


def deliver_profile(data,root):
    e=data["expected"]
    try:
        original,parsed=node_links.select(data["links"],e,data["hosts"])
        name=data["name"]
        compact=None
        short=re.fullmatch(r"(\d{6}(?:\d{4}(?:\d{2})?)?)-(VL|VM|SS|HY2|TJ)-([A-Z]{2})",name)
        if short:
            compact=naming_parts(short[1],data["region"])
        blob,_=encode_links([original],compact=compact)
        uri=blob.decode().rstrip("\n")
        decoded=node_links.parse_link(uri)
        if decoded!=parsed: raise ValueError("renaming changed connection")
    except (ValueError,KeyError,TypeError,UnicodeError):
        raise Diagnostic("分享链接与回读的目标、身份、协议或传输参数不一致") from None
    checked=False
    file_issue=None
    if short:
        dest=root/"outputs"/(name+".txt")
        try:
            if data["publish"]: export(dest,blob)
            if dest.exists():
                if dest.is_symlink() or dest.read_bytes()!=blob: raise ValueError("mismatch")
                checked=True
        except (ValueError,OSError):
            file_issue="本地导入文件写入或逐字核对失败，链接取自本次面板回读"
    reveal=data["reveal"]
    hy=e["protocol"]=="hysteria"
    with ThreadPoolExecutor(max_workers=2) as pool:
        proof=pool.submit(probe,uri,data["region"],data["client"] if hy else data.get("xray"),root,
                          None if hy else node_links.outbound(decoded))
        subs=pool.submit(subscriptions.verify,data.get("subscriptions",{}),data.get("subId"),e,data["hosts"],reveal)
        try:
            result=proof.result()
        except (OSError,ValueError,subprocess.TimeoutExpired):
            result={"verified":False,"diagnostic":"本机原生客户端验证未完成"}
        result["subscriptions"]=subs.result()
    result["fileChecked"]=checked
    if file_issue: result["fileDiagnostic"]=file_issue
    if reveal: result["uri"]=uri
    return result


def run_action(data):
    try:
        root = Path(data["workspace"]).resolve()
        action = data["action"]
        if action in {"offer", "pick", "route", "reselect_client", "lock_choice", "binding_job", "finish_choice"}:
            result = client_menu.menu_action(data, root)
            if data.get("styledCards") and result.get("status") in {"awaiting_choices", "awaiting_client"}:
                try:
                    result["visualPath"] = str(styled_picker.render(result, root / "work" / "3x-ui-requests" / "cards"))
                except (OSError, ValueError):
                    result["visualFallback"] = True
        elif action == "inactive_delivery":
            result = {"verified": False, "subscriptions": {}}
            for kind in ("sub", "clash"):
                item = {"verified": False}
                try:
                    url = subscriptions.public_url(data["subscriptions"], kind, data.get("subId"))
                    if url:
                        item.update(url=url, diagnostic="客户端当前不可用")
                    else:
                        item["diagnostic"] = "面板未启用该订阅格式"
                except (TypeError, ValueError):
                    item["diagnostic"] = "订阅发布地址待核对"
                result["subscriptions"][kind] = item
        else:
            result = {"prepare": prepare, "preflight": preflight, "deliver": deliver}[action](data, root)
        if (data.get("styledCards") and data.get("receipt")
                and (action == "inactive_delivery" or (action == "deliver" and data.get("reveal")))):
            try:
                folder = root / "work" / "3x-ui-requests" / "receipts"
                result["receiptPath"] = str(node_receipt.render(data["receipt"], result, folder))
            except (OSError, TypeError, KeyError, ValueError):
                result["receiptFallback"] = True
    except (Diagnostic, client_menu.ChoiceError) as e:
        result = {"error": str(e)}
    except ssl.SSLCertVerificationError as e:
        result = {"error": f"TLS 证书校验失败（verify_code={e.verify_code}）"}
    except (TimeoutError, subprocess.TimeoutExpired):
        result = {"error": "本机 TLS 或客户端验证超时"}
    except OSError as e:
        result = {"error": f"本机系统或网络错误（{type(e).__name__}, errno={e.errno}）"}
    except (ValueError, TypeError, KeyError):
        result = {"error": "本机参数格式异常"}
    return result


def main():
    try:
        result = run_action(json.load(sys.stdin))
    except (ValueError, TypeError):
        result = {"error": "本机参数格式异常"}
    print(json.dumps(result, ensure_ascii=True))


if __name__ == "__main__":
    main()
