"""Check a managed S-UI node from the local client's network."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPSConnection, HTTPException
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

from hy2_local import fetch
from node_links import decode64


HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
RESPONSE_LIMIT = 1_000_000


def native_subscription(url):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.query or parsed.fragment:
        raise ValueError("Invalid HTTPS subscription endpoint")
    with closing(HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=6)) as connection:
        connection.request("GET", parsed.path + "?format=json")
        response = connection.getresponse()
        body = response.read(RESPONSE_LIMIT + 1) if response.status == 200 else b""
    if not body or len(body) > RESPONSE_LIMIT:
        raise ValueError("Invalid subscription response")
    return json.loads(body).get("outbounds") or []


def matching_outbound(rows, host, inbound, credential, reality_client=None):
    family = inbound["type"]
    transport = inbound.get("transport") or {}
    expected = {key: credential[key] for key in ("uuid", "password") if credential.get(key)}
    if not expected:
        return None
    if family == "shadowsocks":
        expected.update(method=inbound["method"], password=inbound["password"] + ":" + expected["password"])
    if inbound.get("obfs"):
        expected["obfs"] = inbound["obfs"]
    if family == "tuic":
        expected["congestion_control"] = inbound["congestion_control"]
    if family == "vmess" and (inbound.get("out_json") or {}).get("security"):
        expected["security"] = inbound["out_json"]["security"]
    matches = []
    for row in rows:
        if not isinstance(row, dict) or (row.get("type"), row.get("server"), row.get("server_port")) != (
                family, host, inbound["listen_port"]):
            continue
        if not all(row.get(key) == value for key, value in expected.items()):
            continue
        active_transport = row.get("transport") or {}
        if active_transport.get("type") != transport.get("type") or not all(
                active_transport.get(key) == value for key, value in transport.items()):
            continue
        if family == "vless" and (row.get("flow") or "") != ((credential.get("flow") or "") if not transport else ""):
            continue
        tls = row.get("tls") or {}
        if family != "shadowsocks" and (tls.get("enabled") is not True or tls.get("insecure") is True
                or tls.get("server_name") != (reality_client or {}).get("server_name", host)):
            continue
        if reality_client and (tls.get("reality") != reality_client["reality"] or tls.get("utls") != reality_client["utls"]):
            continue
        if not reality_client and (tls.get("reality") or {}).get("enabled"):
            continue
        matches.append(row)
    return matches[0] if len(matches) == 1 else None


def relay(core, curl, outbound, folder, *, include_address=False):
    with closing(socket.socket()) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    config = {"log": {"level": "warn"}, "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": port}],
              "outbounds": [outbound]}
    with tempfile.TemporaryDirectory(dir=folder, prefix="sui-probe-") as work:
        path = Path(work) / "config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        with (Path(work) / "probe.log").open("w+b") as log:
            client = subprocess.Popen([core, "run", "-c", str(path)], stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                      creationflags=HIDDEN)
            try:
                until = time.monotonic() + 5
                while client.poll() is None and time.monotonic() < until:
                    with closing(socket.socket()) as test:
                        if test.connect_ex(("127.0.0.1", port)) == 0:
                            break
                    time.sleep(.08)
                else:
                    return {"verified": False, "diagnostic": "本机验收客户端未启动"}
                with ThreadPoolExecutor(max_workers=2) as pool:
                    connectivity = pool.submit(fetch, curl, port, False)
                    options = {"include_address":True} if include_address else {}
                    location = pool.submit(fetch, curl, port, True, **options)
                    status, _ = connectivity.result()
                    country, _ = location.result()
                address = None
                if isinstance(country,dict):
                    address = country.get("address")
                    country = country.get("country")
                if status == 204 or country:
                    result = {"verified":True,"httpStatus":204 if status == 204 else 200,"country":country}
                    if address:
                        result["address"] = address
                    return result
                return {"verified": False, "attempted": True, "diagnostic": "本机经该节点访问 HTTPS 未通过"}
            finally:
                if client.poll() is None:
                    client.kill()
                client.wait(timeout=7)


def subscription_sources(url):
    if url:
        try:
            return native_subscription(url)
        except (ValueError, OSError, HTTPException, AttributeError):
            pass
    return []


def verify_node(session, inbound, credential, reality_client, link, sub_url, folder, *, sources=None):
    core = shutil.which(os.environ.get("SING_BOX_BIN") or "sing-box")
    curl = shutil.which("curl.exe") or shutil.which("curl")
    if not core or not curl:
        return {"verified": False, "diagnostic": "本机缺少 sing-box 或 curl，节点实连待验证"}
    if sources is None:
        sources = subscription_sources(sub_url)
    try:
        selected = matching_outbound(sources, session.host, inbound, credential, reality_client)
        if not selected:
            converted = session.request("linkConvert", values={"link": link})
            if isinstance(converted,dict) and converted.get("type")=="vmess" and link.startswith("vmess://"):
                converted["server_port"] = int(converted["server_port"])
                cipher = json.loads(decode64(link.removeprefix("vmess://"))).get("scy")
                if cipher in ("aes-128-gcm","chacha20-poly1305"):
                    converted["security"] = cipher
            selected = matching_outbound([converted], session.host, inbound, credential, reality_client)
        if not selected:
            return {"verified": False, "diagnostic": "客户端配置与面板回读的节点参数不一致"}
        return relay(core, curl, selected, folder)
    except (OSError, HTTPException, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        return {"verified": False, "diagnostic": "客户端实连验收未完成"}
