"""Read saved deployments and registered 3X-UI connections for the panel cards."""
import argparse
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, suppress
from hashlib import sha256
from http.client import HTTPException, HTTPSConnection
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
from time import time
from urllib.parse import urlsplit
import webbrowser
from zipfile import BadZipFile, ZipFile

from client_host import is_claude
from deploy_form import PANELS, private_dir, read_private, render, save_private
from hiddify_client import ADMIN_PATH
from mcp_onboard import credential_path
from mcp_panel import ConnectError, NativeMcp, endpoint_id, tool_value
from mcp_registry import entries, legacy_client, normalized_legacy, vault
from panel_deploy import locked, public_https


ID = re.compile(r"[a-f0-9]{32}")
READ_ERRORS = (OSError, ValueError, KeyError, TypeError, HTTPException, ConnectError)
XRAY_TYPES = {"vless":"VLESS", "vmess":"VMess", "trojan":"Trojan", "shadowsocks":"Shadowsocks",
              "hysteria":"Hysteria 2"}
RELAY_TOOLS = ("get_xray_config","list_inbounds","update_xray_template","test_outbounds","call_api")
REMOVALS = "panel-removals"
COUNTRY_CODE = re.compile(r"[A-Z]{2}")
COUNTRY_TTL = 7 * 24 * 60 * 60
FLAG_ARCHIVE = Path(__file__).resolve().parents[1] / "assets" / "panel-flags.zip"


def deploy_roots(work):
    yield work / "3x-ui-deploy"
    parent = work.parent.parent
    managed = parent.name in ("codex", "claude-code") and parent.parent.name == "workspaces"
    if managed:
        for area in parent.iterdir():
            if area != work.parent and re.fullmatch(r"[a-f0-9]{64}", area.name) and area.is_dir():
                yield area / "work" / "3x-ui-deploy"
    project = os.environ.get("XUI_PROJECT_DIR")
    if project and Path(project) / "work" != work:
        yield Path(project) / "work" / "3x-ui-deploy"
    if managed and not is_claude() and not os.environ.get("XUI_DATA_HOME"):
        # Early Codex versions saved these same receipts beside the originating chat's files.
        legacy = Path.home() / "Documents" / "Codex"
        yield from legacy.glob("20??-??-??/*/work/3x-ui-deploy")


def deployment_dir(work, deploy_id):
    if not ID.fullmatch(deploy_id):
        raise ValueError("面板部署 ID 无效")
    for root in deploy_roots(work):
        folder = root / deploy_id
        if (folder / "result.bin").is_file():
            return folder
    raise ValueError("本机找不到该面板的部署回执")


def read_deployments(work):
    rows = []
    for root in deploy_roots(work):
        for path in root.glob("*/result.bin"):
            if not ID.fullmatch(path.parent.name):
                continue
            with suppress(*READ_ERRORS):
                model = read_private(path)
                if model.get("kind") in ("created", "existing") and model.get("url"):
                    rows.append((path.stat().st_mtime, path.parent, model))
    return sorted(rows, key=lambda row: row[0])


def from_registry():
    for alias, conf in sorted(entries().items()):
        if conf.get("enabled") is False:
            continue
        with suppress(*READ_ERRORS):
            base = normalized_legacy(conf)
            if base:
                yield alias, base, conf, None
                continue
            path = credential_path(conf)
            if path:
                record = read_private(path)
                if record.get("alias") == alias and path.stem == endpoint_id(record["base"]):
                    yield alias, record["base"], conf, record


def removed_ids():
    return {path.stem for path in (vault() / REMOVALS).glob("*.bin") if ID.fullmatch(path.stem) and path.is_file()}


def recorded_ip(model, url):
    for value in (model.get("serverIp"), model.get("expectedIp"), model.get("identity"), urlsplit(url).hostname):
        if isinstance(value,str):
            with suppress(ValueError):
                return str(ip_address(value))
    return None


def catalog(work):
    panels = {}
    for _, folder, model in read_deployments(work):
        kind = model.get("panel", "3x-ui")
        if kind not in PANELS:
            continue
        with suppress(*READ_ERRORS):
            base = endpoint_id(model["url"])
            key = (kind, base)
            panels[key] = {"kind": kind, "url": model["url"], "name": model.get("name") or PANELS[kind][0],
                           "folder": folder, "model": model}
    for alias, url, conf, record in from_registry():
        key = ("3x-ui", endpoint_id(url))
        row = panels.setdefault(key, {"kind": "3x-ui", "url": url, "name": alias, "model": {}})
        if "alias" not in row:
            row.update(alias=alias, conf=conf, credential=record)
    for path in vault().glob("*.bin"):
        with suppress(*READ_ERRORS):
            record = read_private(path)
            identity = endpoint_id(record["base"])
            if record.get("token") and identity==path.stem:
                # A previously used connection can still have a working HTTPS entry.
                # Only active entries from the registry above become write-capable.
                panels.setdefault(("3x-ui",identity),{"kind":"3x-ui","url":record["base"],
                                                      "name":record["alias"],"model":{}})
    for (kind, identity), row in panels.items():
        row["id"] = sha256(f"{kind}:{identity}".encode()).hexdigest()[:32]
        row["ip"] = recorded_ip(row["model"],row["url"])
    removed = removed_ids()
    return sorted((row for row in panels.values() if row["id"] not in removed),
                  key=lambda row: (row["kind"], row["name"].casefold(), row["id"]))


def find_panel(work, panel_id):
    if ID.fullmatch(panel_id):
        for row in catalog(work):
            if row["id"] == panel_id:
                return row
    raise ValueError("本机找不到该面板，请刷新面板列表")


def open_mcp(row, timeout=20):
    if not row.get("alias"):
        raise ValueError("请先接入该 3X-UI 面板的 MCP")
    record = row["credential"]
    api = NativeMcp(record["base"], record["token"]) if record else legacy_client(row["conf"])
    api.timeout = timeout
    api.keep_alive()
    return closing(api)


def panel_summary(row, relay_only=False):
    return {"id": row["id"], "label": row["name"], "kind": PANELS[row["kind"]][0],
            "version": row["model"].get("version"), "alias": row.get("alias"),
            **({"ip":row.get("ip")} if not relay_only else {})}


def hiddify_relay_ready(model):
    return (model.get("version")==PANELS["hiddify"][1] and model.get("kind")=="created"
            and all(model.get(key) for key in ("public","setupVerified","adminLoginVerified","password")))


def probe(row, relay_only=False):
    model = row["model"]
    kind = row["kind"]
    online, eligible, state = False, False, ""
    version = model.get("version")
    if row.get("alias"):
        with suppress(*READ_ERRORS):
            with open_mcp(row, timeout=3) as api:
                info = api.verify(required_tools=RELAY_TOOLS if relay_only else ())
                online = True
                eligible = info["xrayState"] == "running"
                version = info.get("panelVersion") or version
                state = "Xray 运行中" if eligible else "Xray 未运行"
                if relay_only and eligible:
                    eligible = False
                    raw = api.request("tools/call", {"name":"get_xray_config","arguments":{"kind":"running"}}, 41)
                    live = tool_value(raw)
                    eligible = isinstance(live,dict) and any(item.get("protocol") in XRAY_TYPES
                                                           for item in live.get("inbounds",[]))
    elif kind == "s-ui" and relay_only and model.get("admin") and model.get("password"):
        from sui_nodes import SuiSession
        with suppress(*READ_ERRORS):
            with SuiSession(model, timeout=4) as session:
                eligible = session.request("status", query={"r": "sbd"}).get("sbd", {}).get("running") is True
                eligible = eligible and any(node.get("enable") and node.get("tag") for node in session.rows("inbounds"))
                online = True
                state = "有可用入站" if eligible else "暂无可用入站"
    hiddify_relay = relay_only and kind=="hiddify" and hiddify_relay_ready(model)
    if not online and (not relay_only or hiddify_relay):
        with suppress(*READ_ERRORS):
            url = urlsplit(row["url"])
            check = public_https(url.hostname, url.port or 443, url.path, require_leaf=False,
                                 expected_ip=model.get("expectedIp"), hiddify_session=kind == "hiddify",
                                 timeout=3)
            online = check.get("public") is True
            state = "HTTPS 可达" if online else ""
            if hiddify_relay:
                eligible = online
    return {**panel_summary(row,relay_only),"online":online,"eligible":eligible,"state":state,"version":version}


def read_status(path):
    with suppress(*READ_ERRORS):
        stored = read_private(path)
        if isinstance(stored,dict):
            return stored
    return {}


def cached_locations(status):
    locations = {}
    now = time()
    for row in status.values():
        if not isinstance(row,dict):
            continue
        ip, code, checked = row.get("ip"), row.get("countryCode"), row.get("countryCheckedAt")
        if (isinstance(ip,str) and isinstance(code,str) and COUNTRY_CODE.fullmatch(code)
                and type(checked) in (int,float) and 0 <= now - checked < COUNTRY_TTL
                and checked > locations.get(ip,{}).get("countryCheckedAt",0)):
            locations[ip] = {"countryCode":code,"countryCheckedAt":checked}
    return locations


def lookup_country(ip):
    with suppress(*READ_ERRORS):
        address = ip_address(ip)
        if not address.is_global or address.is_multicast or "%" in ip:
            return None
        with closing(HTTPSConnection("api.country.is",timeout=2.5)) as connection:
            connection.request("GET","/"+ip)
            with connection.getresponse() as response:
                body = response.read(513) if response.status==200 else b""
        if 0 < len(body) <= 512:
            data = json.loads(body)
            if isinstance(data,dict) and ip_address(data.get("ip")) == address:
                code = data.get("country")
                if isinstance(code,str) and COUNTRY_CODE.fullmatch(code) and code!="ZZ":
                    return code
    return None


def probe_panels(rows, relay, locations):
    with ThreadPoolExecutor(max_workers=8) as pool:
        checks = pool.map(lambda row: probe(row, relay), rows)
        if not relay:
            missing = list(dict.fromkeys(row["ip"] for row in rows if row.get("ip") and row["ip"] not in locations))
            if missing:
                with ThreadPoolExecutor(max_workers=8) as lookup_pool:
                    for ip,code in zip(missing,lookup_pool.map(lookup_country,missing)):
                        if code:
                            locations[ip] = {"countryCode":code,"countryCheckedAt":time()}
        return list(checks)


def country_flags(codes):
    flags = {}
    if codes:
        with suppress(OSError,BadZipFile):
            with ZipFile(FLAG_ARCHIVE) as archive:
                for code in codes:
                    with suppress(KeyError):
                        entry = archive.getinfo(code.lower()+".png")
                        if entry.file_size <= 8192:
                            content = archive.read(entry)
                            if content.startswith(b"\x89PNG\r\n\x1a\n"):
                                flags[code] = b64encode(content).decode("ascii")
    return flags


def store_status(path, checked, locations, *, merge=False):
    current = {row["id"]:{key:row.get(key) for key in ("online","state","version","ip")} |
               locations.get(row.get("ip"),{}) for row in checked}
    with suppress(*READ_ERRORS):
        with locked(private_dir(path.parent)):
            cache = read_status(path) if merge else {}
            cache.update(current)
            save_private(path,cache)


def previous_status(cache, rows):
    results = []
    for row in rows:
        summary = panel_summary(row)
        recorded = cache.get(row["id"])
        if isinstance(recorded,dict) and type(recorded.get("online")) is bool:
            summary.update(online=recorded["online"],state=recorded.get("state"),
                           version=recorded.get("version") or summary["version"])
        else:
            summary["online"] = None
        results.append(summary)
    return results


def details(row):
    model = row["model"]
    login = {}
    if row.get("alias"):
        with suppress(*READ_ERRORS):
            login = read_private(vault() / "panel-logins" / (endpoint_id(row["url"]) + ".bin"))
    admin = login.get("admin") or model.get("admin")
    password = login.get("password") or model.get("password")
    if not admin and row["kind"] == "hiddify":
        match = ADMIN_PATH.fullmatch(urlsplit(row["url"]).path)
        admin = match[2] if match else None
    fields = [
        ("记录 IP", row.get("ip"), False),
        ("管理员账号" if row["kind"] != "hiddify" else "管理员 UUID", admin, row["kind"] == "hiddify"),
        ("本机保存的管理员密码", password, True),
        ("TLS 证书路径（含公钥）", model.get("cert"), False),
        ("TLS 私钥路径（服务器）", model.get("key"), False),
    ]
    private_key = model.get("sshKeyPath")
    if private_key:
        public_key = Path(private_key + ".pub")
        fields.extend([("SSH 公钥路径（本机）", str(public_key) if public_key.is_file() else None, False),
                       ("SSH 私钥路径（本机）", private_key, False)])
    return {"id": row["id"], "url": row["url"], "hasPassword": bool(password),
            "deploy": row["folder"].name if row.get("folder") and row["kind"] == "hiddify" else None,
            "fields": [{"label": label, "value": value, "secret": secret}
                       for label, value, secret in fields if value]}


def remove_panels(panel_ids, rows):
    if not panel_ids or any(not isinstance(panel_id,str) or not ID.fullmatch(panel_id) for panel_id in panel_ids):
        raise ValueError("面板 ID 无效，请从面板管理卡选择")
    unique_ids = dict.fromkeys(panel_ids)
    current = {row["id"]:row for row in rows}
    folder = vault() / REMOVALS
    result = {"deleted":0,"alreadyRemoved":0,"failures":[]}
    for panel_id in unique_ids:
        marker = folder / (panel_id + ".bin")
        if marker.is_file():
            result["alreadyRemoved"] += 1
            continue
        target = current.get(panel_id)
        if target is None:
            reason = "本机找不到该面板，请刷新面板列表"
        else:
            try:
                save_private(private_dir(folder) / marker.name, {"id": panel_id})
            except (OSError,ValueError):
                reason = "暂时无法保存本机删除记录"
            else:
                result["deleted"] += 1
                continue
        if len(unique_ids)==1:
            raise ValueError(reason)
        result["failures"].append({"label":target["name"] if target else panel_id[:8],"reason":reason})
    return result


def card(work, mode, *panel_ids):
    rows = catalog(work)
    relay = mode == "relay"
    show_detail = mode in ("detail","refresh")
    card_dir = work / "panel-cards"
    status_path = card_dir / "last-status.bin"
    status_cache = read_status(status_path) if not relay else {}
    locations = cached_locations(status_cache)
    removal = None
    panel_id = panel_ids[0] if show_detail and panel_ids else None
    target = next((row for row in rows if row["id"]==panel_id),None) if show_detail else None
    if show_detail and target is None:
        raise ValueError("本机找不到该面板，请刷新面板列表")
    refreshed = None
    if mode=="remove":
        removal = remove_panels(panel_ids, rows)
    elif mode=="refresh":
        refreshed, = probe_panels([target],False,locations)
    if show_detail or removal is not None:
        checked = previous_status(status_cache,rows)
        if refreshed is not None:
            checked = [refreshed if row["id"]==panel_id else row for row in checked]
    else:
        candidates = [row for row in rows if row.get("alias") or row["kind"] in ("s-ui","hiddify")] if relay else rows
        checked = probe_panels(candidates,relay,locations)
    removed = removed_ids()
    rows = [row for row in rows if row["id"] not in removed]
    checked = [row for row in checked if row["id"] not in removed]
    if panel_id in removed:
        raise ValueError("本机找不到该面板，请刷新面板列表")
    if mode=="list":
        store_status(status_path,checked,locations)
    elif refreshed is not None:
        store_status(status_path,[refreshed],locations,merge=True)
    for row in checked:
        if row.get("ip") in locations:
            row["countryCode"] = locations[row["ip"]]["countryCode"]
    visible = [row for row in checked if row["eligible" if relay else "online"]]
    offline = [row for row in checked if row["online"] is False] if not relay else []
    pending = [row for row in checked if row["online"] is None]
    selected = None
    if show_detail:
        if panel_id not in {row["id"] for row in visible}:
            visible.append(next(row for row in checked if row["id"] == panel_id))
        selected = details(target)
    layout = "detail" if show_detail else "relay" if relay else "list"
    model = {"mode": layout, "panels": visible, "selected": selected, "activeId": panel_id,
             "flags": country_flags({row["countryCode"] for row in checked if row.get("countryCode")}),
             "selectedRefreshed": refreshed is not None,
             "removed": bool(removal and (removal["deleted"] or removal["alreadyRemoved"])), "removal": removal,
             "offline": [row for row in offline if row["id"]!=panel_id],
             "pending": [row for row in pending if row["id"]!=panel_id],
             "unavailable": sum(not row["eligible"] for row in checked) if relay else len(offline)}
    path = render(card_dir, "panel-inventory.html", model, f"panel-{layout}")
    deployment_ids = {row["id"]: row["folder"].name for row in rows if row.get("folder")}
    status = "panel_inventory"
    if removal is not None:
        status = "panel_removed" if model["removed"] else "panel_remove_failed"
    return {"status": status, "count": sum(row["online"] is True for row in visible),
            "unavailable": model["unavailable"], "pendingCount":len(pending), "visualPath": path,
            **({"removal":removal} if removal is not None else {}),
            "panels": [{key: row[key] for key in ("id", "label", "kind", "online")} |
                       ({"deploymentId":deployment_ids[row["id"]]} if row["id"] in deployment_ids else {})
                       for row in visible]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("list", "detail", "refresh", "open", "remove", "relay"))
    parser.add_argument("ids", nargs="*")
    args = parser.parse_args()
    work = Path.cwd() / "work"
    try:
        if args.mode == "open":
            row = find_panel(work,args.ids[0] if args.ids else "")
            if not webbrowser.open(row["url"],new=2):
                raise ValueError("浏览器未打开，请复制卡片中的 HTTPS 地址")
            result = {"status":"opened"}
        else:
            result = card(work, args.mode, *args.ids)
    except READ_ERRORS as error:
        message = str(error) if type(error) is ValueError and str(error) and ord(str(error)[0]) > 127 else "面板目录暂时无法读取"
        result = {"status": "error", "message": message}
    print(json.dumps(result, ensure_ascii=True))


if __name__ == "__main__":
    main()
