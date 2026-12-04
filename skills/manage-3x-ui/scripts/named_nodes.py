"""Private stdio worker for one registered panel and the local node helpers."""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import threading

from deploy_form import decrypt_form, new_form, private_dir, read_private, render as render_card, save_private, split_wire
from hy2_local import run_action
from mcp_onboard import named_entry
from mcp_panel import ConnectError, NativeMcp, endpoint_id
from mcp_registry import legacy_client
from node_receipt import render
from panel_deploy import locked


XRAY_ROUTE_HEADING = "提交 3X-UI 分流"


def native_paths():
    paths = {"xray": os.getenv("XRAY_BIN") or shutil.which("xray"),
             "client": os.getenv("HYSTERIA2_BIN") or shutil.which("hysteria2")}
    if os.name == "nt" and not all(paths.values()):
        detector = Path(__file__).with_name("load_nodes.ps1")
        probe = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(detector),
                                "-ClientPathsOnly"], capture_output=True, timeout=8,
                               creationflags=subprocess.CREATE_NO_WINDOW)
        if probe.returncode == 0:
            paths.update({k: v for k, v in json.loads(probe.stdout.decode("utf-8-sig")).items() if v})
    return paths


class Worker:
    def __init__(self):
        self.api = None
        self.lock = None
        self.paths = None
        self.job = None
        self.workspace = Path.cwd().resolve()

    def handle(self, msg):
        action, data = msg["action"], msg["data"]
        route_state = self.workspace / "work/3x-ui-routes"
        route_cards = self.workspace / "work/3x-ui-route-cards"
        if action == "xray_route_form":
            return new_form(route_state, route_cards, asset="sui-route-form.html", stem="xray-route",
                            status="awaiting_route", display={**data["data"], "panel": "3X-UI · " + data["name"],
                            "heading": XRAY_ROUTE_HEADING, "allowNewOutbound": False}, binding=data)
        if action == "xray_route_open":
            try:
                token, parts = split_wire(data.get("wire"), XRAY_ROUTE_HEADING)
                fields, binding = decrypt_form(route_state / token, token, parts)
            except ValueError as error:
                raise ConnectError("请将原表单的两行加密回执发回本聊天") from error
            if not binding or binding["thread"] != data.get("thread") or not isinstance(fields, dict):
                raise ConnectError("此分流表单不属于当前聊天")
            return {"token": token, "fields": fields, "binding": binding}
        if action == "xray_route_result":
            if not re.fullmatch("[0-9a-f]{32}", data["id"]):
                raise ConnectError("分流回执标识无效")
            return render_card(route_cards, "sui-route-result.html", data["model"], "xray-route-result-" + data["id"])
        if action == "open":
            if self.api is not None:
                raise ConnectError("该操作已经选定面板。")
            conf, (kind, record) = named_entry(data["name"])
            if kind == "protected":
                if endpoint_id(record["base"]) != conf["args"][-1]:
                    raise ConnectError("本机登记的面板身份已改变。")
                api = NativeMcp(record["base"], record["token"])
            else:
                api = legacy_client(conf)
            self.api = api
            api.keep_alive()
            api.initialize()
            host = api.url.hostname
            try:
                ipaddress.ip_address(host)
                ip_cert = True
            except ValueError:
                ip_cert = False
            return {"name": data["name"], "host": host, "port": api.url.port or 443, "ipCertificate": ip_cert}
        if action == "rpc":
            if self.api is None:
                raise ConnectError("尚未绑定面板。")
            return self.api.request("tools/call", data, msg["id"])
        if action == "reserve":
            if self.lock is not None or not re.fullmatch("[0-9a-f]{32}", data["menuId"]):
                raise ConnectError("卡片标识无效。")
            folder = self.workspace / "work/3x-ui-requests" / ("apply-" + data["menuId"])
            guard = locked(private_dir(folder))
            try:
                guard.__enter__()
            except ValueError:
                raise ConnectError("原选择卡正在执行，请查看这次创建的回执。") from None
            self.lock = guard
            self.job = folder
            cache = folder / "quick-receipt.bin"
            if cache.is_file():
                cached = read_private(cache)
                path = cached.get("receiptPath")
                if (path and Path(path).is_file()) or cached.get("fallbackId"):
                    return {"cached": cached}
            return {}
        if action == "remember_receipt":
            if self.job is None:
                raise ConnectError("缺少原卡片的执行记录。")
            try:
                save_private(self.job / "quick-receipt.bin", data)
            except OSError:
                return False
            return True
        if action == "local":
            data["workspace"] = str(self.workspace)
            if data["action"] == "deliver":
                if self.paths is None:
                    self.paths = native_paths()
                data.update(self.paths)
            result = run_action(data)
            if result.get("receiptFallback"):
                token = secrets.token_hex(16)
                links = {k: v.get("url") for k, v in result.get("subscriptions", {}).items()}
                links["node"] = result.get("uri")
                owner = hashlib.sha256(data["threadKey"].encode()).hexdigest()
                where = private_dir(self.workspace / "work/3x-ui-requests/fallback")
                save_private(where / (token + ".bin"), {"owner": owner, "links": links})
                result["fallbackId"] = token
            return result
        if action == "receipt_text":
            if not re.fullmatch("[0-9a-f]{32}", data["id"]):
                raise ConnectError("原回执标识无效。")
            where = self.workspace / "work/3x-ui-requests/fallback" / (data["id"] + ".bin")
            previous = read_private(where)
            if previous["owner"] != hashlib.sha256(data["threadKey"].encode()).hexdigest():
                raise ConnectError("此回执不属于当前聊天。")
            return {"links": previous["links"]}
        if action == "old_receipt":
            if not re.fullmatch("[0-9a-f]{32}", data["menuId"]):
                raise ConnectError("卡片标识无效。")
            base = self.workspace / "work/3x-ui-requests"
            saved = read_private(base / ("apply-" + data["menuId"]) / "delivery.bin")
            info, result = saved["info"], saved["result"]
            return {"name": info["name"], "id": info["id"], "port": info["port"], "wrote": False,
                    "verified": result.get("verified") is True, "httpStatus": result.get("httpStatus"),
                    "country": result.get("country"), "uri": result.get("uri"), "subscriptions": result.get("subscriptions", {}),
                    "receiptPath": str(render(info, result, base / "receipts"))}
        raise ConnectError("未知节点操作。")


def main():
    worker = Worker()
    output = threading.Lock()

    def respond(msg):
        try:
            reply = {"value": worker.handle(msg)}
        except Exception as exc:
            reply = {"error": str(exc) if isinstance(exc, ConnectError) else "本机节点操作失败（" + type(exc).__name__ + "）"}
        with output:
            sys.stdout.buffer.write(json.dumps(dict(reply, id=msg["id"])).encode() + b"\n")
            sys.stdout.buffer.flush()

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            for line in sys.stdin.buffer:
                pool.submit(respond, json.loads(line))
    finally:
        if worker.api is not None:
            worker.api.close()
        if worker.lock is not None:
            worker.lock.__exit__(None, None, None)


if __name__ == "__main__":
    main()
