"""Render a public selection snapshot and match the chat reply to that snapshot."""
import hashlib
import json
from pathlib import Path
import re

from card_file import script_json, write_fragment
from choice_card import ChoiceError, NEW


SEPARATOR = " · "
ACTIONS = {"创建节点", "刷新客户端", "取消创建"}


def one_line(value):
    return " ".join(str(value).splitlines())


def split_reply(reply):
    if not isinstance(reply, str) or len(reply) > 8192:
        raise ChoiceError("选择卡回复格式无效")
    lines = reply.strip("\r\n").splitlines()
    action, sep, subject = (lines[0] if lines else "").partition(SEPARATOR)
    if action not in ACTIONS or not sep or not subject:
        raise ChoiceError("请选择原卡片中的操作")
    return action, subject, lines[1:]


def read_reply(reply, row, card):
    action, subject, lines = split_reply(reply)
    catalog = json.loads(card["catalog"])
    if subject != catalog["subject"]:
        raise ChoiceError("此回复属于另一张选择卡")
    if action == "取消创建" and not lines:
        return {"client": "cancel"}
    if action == "刷新客户端" and not lines:
        return {"client": "refresh"}
    if not lines or not lines[0].startswith("协议" + SEPARATOR):
        raise ChoiceError("请选择原卡片中的协议组合")
    label = lines[0].removeprefix("协议" + SEPARATOR)
    profile = next((p["key"] for p in catalog["profiles"] if p["label"] == label), None)
    if profile is None:
        raise ChoiceError("所选协议组合与原卡片不符")
    if action == "刷新客户端" and len(lines) == 1:
        return {"profile": profile, "client": "refresh"}
    if action != "创建节点" or len(lines) != 2 or not lines[1].startswith("客户端" + SEPARATOR):
        raise ChoiceError("请选择原卡片中的客户端")
    value = lines[1].removeprefix("客户端" + SEPARATOR)
    if value == NEW:
        return {"profile": profile, "client": 0}
    for c in json.loads(row["choices"]):
        if value == str(c["number"]) + SEPARATOR + one_line(c["email"]):
            return {"profile": profile, "client": c["number"]}
    raise ChoiceError("所选账号与原卡片的名称或编号不符")


def protocol_style(item, family):
    label = item["label"]
    combination = item.get("combination") or (label if label == family else f"{family} + {label}")
    return {"key": item["key"], "label": label, "title": item.get("title") or label, "combination": combination}


def render(menu, folder, *, preview=False):
    if not re.fullmatch(r"[0-9a-f]{32}", menu["menuId"]):
        raise ValueError("invalid menu")
    subject = menu["subject"]
    if one_line(subject) != subject or any(one_line(p["label"]) != p["label"] for p in menu["protocolOptions"]):
        raise ValueError("multiline label requires native form")
    clients = [{"number": int(c["number"]), "name": one_line(c["email"]), "count": int(c["count"]),
                "status": c["status"]} for c in menu["options"]]
    model = {"preview": preview, "subject": subject, "family": menu["family"],
             "region": {"US": "美国", "HK": "香港"}.get(menu["region"], menu["region"]),
             "profiles": [protocol_style(p, menu["family"]) for p in menu["protocolOptions"]], "clients": clients,
             "recommended": menu.get("recommendedProfile"),
             "profile": menu.get("profile"), "client": menu.get("selectedClient"), "notice": menu.get("notice", "")}
    payload = script_json(model)
    template = (Path(__file__).resolve().parents[1] / "assets" / "node-picker.html").read_text(encoding="utf-8")
    revision_id = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]
    root_id = f"node-picker-{menu['menuId']}-{revision_id}"
    markup = template.replace("__PICKER_ID__", root_id).replace("__PUBLIC_MODEL__", payload)
    stem = "node-picker" if preview else f"node-picker-{menu['menuId']}"
    return write_fragment(folder, markup, stem, preview=preview)
