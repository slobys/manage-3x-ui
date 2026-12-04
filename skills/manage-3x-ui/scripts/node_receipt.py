"""Format the three user-facing import links from a single verified account and inbound."""
import hashlib
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit

from card_file import script_json, write_fragment


REGIONS = {"HK": "香港", "US": "美国"}
SUBSCRIPTIONS = {"sub": "通用 Sub 订阅", "clash": "Clash / Mihomo 订阅"}
NODE_SCHEMES = {"vless", "vmess", "ss", "trojan", "hysteria2", "hy2", "tuic", "anytls"}


def link_value(value, schemes):
    if not isinstance(value, str) or not value or value != value.strip() or any(ord(c) < 32 for c in value):
        return None
    try:
        parsed = urlsplit(value)
        if parsed.scheme in schemes and parsed.netloc:
            return value
    except ValueError:
        pass
    return None


def subscription_item(key, source):
    if not isinstance(source, dict):
        raise ValueError("invalid subscription result")
    url = link_value(source.get("url"), {"https", "http"})
    if url and source.get("verified") is True:
        state = "已验证"
    elif source.get("diagnostic") == "面板未启用该订阅格式":
        state = "未启用"
    elif type(source.get("httpStatus")) is int and 400 <= source["httpStatus"] <= 599:
        state = f'HTTP {source["httpStatus"]}'
    else:
        state = "待验证" if url else "暂无链接"
    return {"key": key, "label": SUBSCRIPTIONS[key], "state": state, "value": url}


def render(info, result, folder):
    if not isinstance(info, dict) or not isinstance(result, dict):
        raise ValueError("invalid receipt")
    uri = link_value(result.get("uri"), NODE_SCHEMES)
    if result.get("uri") and uri is None:
        raise ValueError("use the original import format")
    status = info.get("clientStatus")
    usable = status in (None, "", "可用")
    state = "导入单个节点" if uri else ("暂无链接" if usable else status)
    links = [{"key": "node", "label": "节点链接", "state": state, "value": uri}]
    subscriptions = result.get("subscriptions") or {}
    if not isinstance(subscriptions, dict):
        raise ValueError("invalid subscriptions")
    if info.get("includeSubscriptions",True):
        links.extend(subscription_item(key, subscriptions.get(key) or {}) for key in SUBSCRIPTIONS)
    model = {"name": info["name"], "protocol": info["protocol"], "region": REGIONS.get(info["region"], info["region"]),
             "client": info["account"], "accountStatus": None if usable else status, "port": info.get("port"),
             "inbound": info.get("id"), "operation": "已创建" if info.get("created") else "已回读",
             "verified": result.get("verified") is True, "http": result.get("httpStatus"),
             "country": REGIONS.get(result.get("country"), result.get("country")), "links": links}
    if result.get("verificationLabel"):
        model["verificationLabel"] = result["verificationLabel"]
    payload = script_json(model)
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
    asset = Path(__file__).resolve().parents[1] / "assets" / "node-receipt.html"
    fragment = asset.read_text(encoding="utf-8").replace("__RECEIPT_ID__", "node-receipt-" + digest)
    return write_fragment(folder, fragment.replace("__RECEIPT_MODEL__", payload), "node-receipt")


if __name__ == "__main__":
    try:
        data = json.load(sys.stdin)
        folder = Path.cwd() / "work" / "3x-ui-requests" / "receipts"
        output = {"receiptPath": str(render(data["receipt"], data["result"], folder))}
    except (OSError, TypeError, ValueError, KeyError):
        output = {"receiptFallback": True}
    print(json.dumps(output, ensure_ascii=True))
