"""Submit and report a domain or authenticated-user route on an existing S-UI panel."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from copy import deepcopy
from hashlib import sha256
from http.client import HTTPException
import json
from pathlib import Path
import re
import secrets
import sys
import time

from deploy_form import decrypt_form, new_form, private_dir, read_private, render, save_private, split_wire
from panel_deploy import locked
from sui_nodes import SuiSession, TOKEN, deployment, reality_domain
from sui_route_receipt import RECEIPT_VERSION, receipt as route_receipt


PREVIEW = "预览 S-UI 分流"
SUBMIT = "提交 S-UI 分流"
APPLY = "应用 S-UI 分流"
RECHECK = "复验 S-UI 分流"
ROUTE_AGE = 86400
CONTINUE_ACTIONS = {"sniff", "resolve", "route-options"}
DOMAIN_FIELDS = {"domain", "domain_suffix", "domain_regex", "domain_keyword", "rule_set"}
USER_FIELDS = {"auth_user", "inbound"}
DESTINATION_FIELDS = {"action", "outbound"}
URI_SCHEMES = set("vmess vless trojan hy hysteria hy2 hysteria2 anytls tuic ss shadowsocks "
                  "http https socks socks5 naive+https naive+quic http2".split())
PROTOCOLS = {"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "hysteria2": "Hysteria 2",
             "shadowsocks": "Shadowsocks", "tuic": "TUIC", "anytls": "AnyTLS"}
PANEL_ERRORS = (OSError, HTTPException, ValueError, TypeError, KeyError)


def digest(data):
    return sha256(json.dumps(data, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def read_config(session):
    config = session.request("config").get("config")
    if not isinstance(config, dict) or not isinstance(config.get("route", {}).get("rules", []), list):
        raise ValueError("无法读取 S-UI 的路由配置")
    return config


def enabled_inbounds(rows):
    return {row["id"]: row for row in rows if row.get("enable") and row.get("tag")}


def inventory(session):
    with ThreadPoolExecutor(max_workers=3) as pool:
        inbound_rows, client_rows, outbounds = pool.map(session.rows, ("inbounds","clients","outbounds"))
    inbounds = enabled_inbounds(inbound_rows)
    clients = {}
    for row in client_rows:
        active = sorted(set(row.get("inbounds") or []) & inbounds.keys())
        if row.get("enable") and row.get("name") and active:
            clients[row["id"]] = {**row, "inbounds": active}
    return inbounds, clients, outbounds


def user_label(row):
    return str(row.get("desc") or f'用户 {row["id"]}').strip()[:48]


def inbound_label(row):
    return f'{PROTOCOLS.get(row["type"], row["type"])} · {row["listen_port"]}'


def outbound_label(row):
    return "直连 · direct" if row["tag"] == "direct" else row["tag"]


def make_form(work, thread, deploy_id):
    receipt = deployment(work, deploy_id)
    with SuiSession(receipt) as session:
        inbounds, clients, outbounds = inventory(session)
    display = {
        "panel": "S-UI" + (" · " + receipt["name"] if receipt.get("name") and receipt["name"] != "S-UI" else ""),
        "inbounds": [{"id": i, "label": inbound_label(row)} for i, row in sorted(inbounds.items())],
        "clients": [{"id": i, "label": user_label(row), "inbounds": row["inbounds"]}
                    for i, row in sorted(clients.items())],
        "outbounds": [{"label": outbound_label(row)} for row in outbounds],
    }
    binding = {"heading": SUBMIT, "thread": thread, "deploy": deploy_id,
               "inbounds": {str(i): row["tag"] for i, row in inbounds.items()},
               "clients": {str(i): digest([row["name"], row["inbounds"]]) for i, row in clients.items()},
               "outbounds": [digest(row) for row in outbounds]}
    return new_form(work / "s-ui-route-forms", work / "s-ui-route-cards", asset="sui-route-form.html",
                    stem="sui-route", status="awaiting_route", display=display, binding=binding)


def same_outbound(left, right):
    return ({key: value for key, value in left.items() if key not in {"id", "tag"}} ==
            {key: value for key, value in right.items() if key not in {"id", "tag"}})


def destination(session, target, outbounds, binding):
    if not isinstance(target, dict):
        raise ValueError("请选择出站")
    if set(target) == {"index"} and type(target["index"]) is int:
        index = target["index"]
        if 0 <= index < len(binding["outbounds"]):
            found = next((row for row in outbounds if digest(row) == binding["outbounds"][index]), None)
            if found:
                return found["tag"], None
        raise ValueError("所选出站已变化，请重新打开分流表单")
    if set(target) != {"name", "link"} or not all(isinstance(value, str) for value in target.values()):
        raise ValueError("请选择已有出站，或填写单条出站节点链接")
    link, name = target["link"].strip(), target["name"].strip()
    match = re.fullmatch(r"([A-Za-z0-9+]+)://\S{1,8192}", link)
    if not match or match[1].lower() not in URI_SCHEMES or len(link.encode()) > 8192:
        raise ValueError("请粘贴单个受支持的出站节点链接")
    if len(name) > 32 or any(ord(char) < 32 for char in name) or "://" in name:
        raise ValueError("出站名称需为最多 32 个字符的短名称")
    try:
        draft = session.request("linkConvert", values={"link": link})
    except PANEL_ERRORS:
        raise ValueError("S-UI 未能解析该节点链接，请检查链接格式") from None
    if not draft.get("type") or not draft.get("server") or not draft.get("server_port"):
        raise ValueError("转换结果缺少协议、服务器或端口")
    template = {k: v for k, v in draft.items() if k not in {"id", "tag"}}
    duplicate = next((row for row in outbounds if same_outbound(row, template)), None)
    if duplicate:
        return duplicate["tag"], None
    base = name or str(draft.get("tag") or "上游出站").strip()[:48]
    if not base or "://" in base or any(ord(char) < 32 for char in base) or not name and base in link.split("@")[0]:
        base = "上游出站"
    taken = {str(row.get("tag")).casefold() for row in outbounds}
    tag = next(tag for tag in [base, *(f"{base}-{i}" for i in range(2, len(taken) + 2))]
               if tag.casefold() not in taken)
    return tag, {**template, "tag": tag}


def make_rule(fields, inbounds, clients, binding):
    mode = fields.get("mode")
    user_id = fields.get("user")
    ids = fields.get("inbounds")
    domains = fields.get("domains")
    if (mode not in {"domain", "user"} or user_id is not None and type(user_id) is not int
            or not isinstance(ids, list) or any(type(i) is not int for i in ids)
            or not isinstance(domains, list) or len(domains) > 30 or any(not isinstance(d, str) for d in domains)
            or (mode == "user" and (domains or user_id is None))):
        raise ValueError("分流表单内容无效，请重新填写")
    user = clients.get(user_id)
    if user_id is not None and (not user or digest([user["name"], user["inbounds"]]) != binding["clients"].get(str(user_id))):
        raise ValueError("用户或关联节点已变化，请重新打开分流表单")
    possible = set(user["inbounds"]) if user else set(inbounds)
    if any(i not in possible or binding["inbounds"].get(str(i)) != inbounds[i]["tag"] for i in ids):
        raise ValueError("所选入站已变化，请重新打开分流表单")
    affected = sorted(set(ids) if ids else possible)
    if not affected:
        raise ValueError("没有符合条件的入站")
    condition = []
    rule = {"action": "route"}
    if mode == "domain":
        match = fields.get("match")
        if match not in {"exact", "suffix"} or not domains:
            raise ValueError("请填写目标域名并选择匹配方式")
        domains = sorted({reality_domain(d) for d in domains})
        rule["domain"] = domains
        if match == "suffix":
            rule["domain_suffix"] = ["." + domain for domain in domains]
        condition.append("、".join(domains) + (" 及其子域名" if match == "suffix" else "（精确匹配）"))
    if user:
        condition.append(user_label(user))
        rule["auth_user"] = [user["name"]]
    if ids:
        rule["inbound"] = sorted(inbounds[i]["tag"] for i in affected)
    return rule, " · ".join(condition), "、".join(inbound_label(inbounds[i]) for i in affected)


def selectors(rule):
    return {key: sorted(value) if isinstance(value, list) and all(isinstance(x, str) for x in value) else value
            for key, value in rule.items() if key not in DESTINATION_FIELDS}


def place_rule(config, rule):
    updated = deepcopy(config)
    rules = updated.setdefault("route", {}).setdefault("rules", [])
    if any(not isinstance(item, dict) for item in rules):
        raise ValueError("已有路由配置格式异常")
    same = next((i for i, item in enumerate(rules) if item.get("action", "route") == "route" and
                 selectors(item) == selectors(rule)), None)
    if same is not None:
        action = "保持" if rules[same].get("outbound") == rule["outbound"] else "更新"
        if action == "更新":
            rules[same]["outbound"] = rule["outbound"]
        return updated, f"{action}第 {same + 1} 条同条件规则"
    by_domain = bool(DOMAIN_FIELDS & rule.keys())
    index = next((i for i, item in enumerate(rules) if
                  item.get("action", "route") not in CONTINUE_ACTIONS and
                  (not selectors(item) or by_domain and "auth_user" in item and selectors(item).keys() <= USER_FIELDS)),
                 len(rules))
    rules.insert(index, rule)
    order = f"新增为第 {index + 1} 条"
    if any(item.get("action", "route") in {"route", "reject"} for item in rules[:index]):
        order += "，前置规则仍按原顺序匹配"
    return updated, order


def inventory_digest(inbounds, clients, outbounds):
    return digest([[(i, row["tag"], row["type"]) for i, row in sorted(inbounds.items())],
                   [(i, row["name"], row["inbounds"]) for i, row in sorted(clients.items())],
                   sorted(digest(row) for row in outbounds)])


def open_submission(work, thread, wire, heading):
    token, parts = split_wire(wire, heading)
    fields, binding = decrypt_form(work / "s-ui-route-forms" / token, token, parts)
    if not binding or binding.get("thread") != thread or not isinstance(fields, dict):
        raise ValueError("请在原聊天提交这张表单")
    if binding.get("heading", PREVIEW) != heading:
        raise ValueError("操作与表单版本不匹配，请使用原表单按钮")
    return token, fields, binding


def prepare_plan(session, thread, fields, binding):
    current = read_config(session)
    inbounds, clients, outbounds = inventory(session)
    rule, condition, affected = make_rule(fields, inbounds, clients, binding)
    tag, new = destination(session, fields.get("destination"), outbounds, binding)
    rule["outbound"] = tag
    after, order = place_rule(current, rule)
    return {"thread": thread, "deploy": binding["deploy"], "issued": time.time(), "before": current, "after": after,
            "inventory": inventory_digest(inbounds, clients, outbounds), "tag": tag, "new": new, "rule": rule,
            "details": {"condition": condition, "inbounds": affected, "order": order, "panel": session.receipt.get("name")}}


def preview(work, thread, wire):
    _, fields, binding = open_submission(work, thread, wire, PREVIEW)
    deploy_id = binding["deploy"]
    with locked(work / "3x-ui-deploy" / deploy_id), SuiSession(deployment(work, deploy_id)) as session:
        plan = prepare_plan(session, thread, fields, binding)
    plan_id = secrets.token_hex(16)
    folder = private_dir(work / "s-ui-route-plans" / plan_id)
    save_private(folder / "plan.bin", plan)
    model = {"id": plan_id, **plan["details"], "outbound": plan["tag"] + (" · 新增" if plan["new"] else ""),
             "unchanged": plan["after"] == plan["before"] and not plan["new"]}
    path = render(work / "s-ui-route-cards", "sui-route-confirm.html", model, "sui-route-preview-" + plan_id)
    return {"status": "awaiting_route_apply", "visualPath": path}


def wait_restart(session, start, observed):
    deadline = time.monotonic() + 14
    while time.monotonic() < deadline:
        status = session.request("status", query={"r": "sbd"}).get("sbd", {})
        uptime = (status.get("stats") or {}).get("Uptime")
        if status.get("running") is True and type(uptime) is int and uptime <= time.monotonic() - start + 2:
            if uptime < observed or time.monotonic() >= start + 3:
                return
        time.sleep(.25)
    raise ValueError("未能确认 S-UI 新核心已启动")


def write_config(session, config, old_uptime):
    start = time.monotonic()
    try:
        session.save("config", config, action="edit")
    except PANEL_ERRORS:
        if read_config(session) != config:
            raise
    wait_restart(session, start, old_uptime)
    if read_config(session) != config:
        raise ValueError("面板回读的路由配置与预览不一致")


def core_uptime(session):
    status = session.request("status", query={"r": "sbd"}).get("sbd", {})
    if status.get("running") is not True:
        raise ValueError("S-UI 核心当前未运行")
    return (status.get("stats") or {}).get("Uptime") or 0


def test_outbound(session, tag):
    result = session.request("checkOutbound", query={"tag": tag})
    if result.get("OK") is not True:
        raise ValueError("出站从 VPS 发起的连通性测试未通过")
    return {"verified": True, "delayMs": result.get("Delay")}


def apply_plan(session, plan):
    before, after, tag, new = (plan[k] for k in ("before", "after", "tag", "new"))
    current = read_config(session)
    inbounds, clients, outbounds = inventory(session)
    matches = [row for row in outbounds if row.get("tag") == tag]
    own = new and len(matches) == 1 and same_outbound(matches[0], new)
    base_outbounds = [row for row in outbounds if not (own and row is matches[0])]
    if (current not in (before, after) or (new and matches and not own)
            or inventory_digest(inbounds, clients, base_outbounds) != plan["inventory"]):
        raise ValueError("面板配置已变化，请重新打开分流表单")
    old_uptime = core_uptime(session)
    wrote_route = current == after and current != before
    try:
        if new and not own:
            session.save("outbounds", new)
            matches = [row for row in session.rows("outbounds") if row.get("tag") == tag]
            if len(matches) != 1 or not same_outbound(matches[0], new):
                raise ValueError("出站保存回读不一致")
        proof = test_outbound(session, tag)
        if current != after:
            if read_config(session) != before:
                raise ValueError("应用前路由已变化，请重新打开分流表单")
            wrote_route = True
            write_config(session, after, old_uptime)
            proof = test_outbound(session, tag)
        return {"status": "route_applied", "outbound": tag, "outboundTest": proof, "configVerified": True,
                "fullPathVerified": False}
    except PANEL_ERRORS as failure:
        try:
            live = read_config(session)
            if wrote_route and live == after and after != before:
                write_config(session, before, 0)
                live = before
            if new and live == before:
                for row in session.rows("outbounds"):
                    if row.get("tag") == tag and same_outbound(row, new):
                        session.save("outbounds", row["id"], action="del")
                        break
        except PANEL_ERRORS:
            raise ValueError("分流应用未通过，且无法确认自动恢复，请先核对面板当前配置") from None
        raise failure


def finish_receipt(work, plan_id, path, plan, *, session=None, fresh=False):
    result = plan["result"]
    if (not fresh and result.get("receiptVersion") == RECEIPT_VERSION and result.get("visualPath")
            and Path(result["visualPath"]).is_file()):
        return result
    try:
        active = nullcontext(session) if session else SuiSession(deployment(work, plan["deploy"]))
        with active as panel:
            if read_config(panel) != plan["after"]:
                raise ValueError("当前路由已变化，请检查面板最新规则")
            if fresh:
                result = {**result, "outboundTest": test_outbound(panel,plan["tag"])}
                plan["result"] = result
            result["visualPath"] = route_receipt(work, plan_id, plan, panel, inventory(panel))
        result["receiptVersion"] = RECEIPT_VERSION
        save_private(path, plan)
        return {**result,"reverified":True} if fresh else result
    except PANEL_ERRORS:
        message = "暂时无法复验当前分流，请核对面板状态" if fresh else "规则已保存，暂时无法生成结果卡"
        return {**result, "receiptError": message}


def apply_saved(work, thread, plan_id, *, result_only=False, fresh=False):
    folder = work / "s-ui-route-plans" / plan_id
    path = folder / "plan.bin"
    if not path.is_file():
        raise ValueError("请使用本聊天生成的规则回执")
    with locked(folder):
        plan = read_private(path)
        if plan["thread"] != thread:
            raise ValueError("请回到原聊天处理这张回执")
        if "result" not in plan:
            if result_only:
                raise ValueError("这条规则尚未应用")
            if time.time() - plan["issued"] > ROUTE_AGE:
                raise ValueError("预览已过期，请重新提交表单")
            deploy_id = plan["deploy"]
            with SuiSession(deployment(work, deploy_id)) as session:
                with locked(work / "3x-ui-deploy" / deploy_id):
                    plan["result"] = apply_plan(session, plan)
                    save_private(path, plan)
                return finish_receipt(work, plan_id, path, plan, session=session)
        return finish_receipt(work, plan_id, path, plan, fresh=fresh)


def submit(work, thread, wire):
    token, fields, binding = open_submission(work, thread, wire, SUBMIT)
    plan_id = digest([token, fields])[:32]
    folder = private_dir(work / "s-ui-route-plans" / plan_id)
    path = folder / "plan.bin"
    with locked(folder):
        plan = read_private(path) if path.is_file() else None
        if not plan or "result" not in plan:
            deploy_id = binding["deploy"]
            with SuiSession(deployment(work, deploy_id)) as session:
                with locked(work / "3x-ui-deploy" / deploy_id):
                    if plan is None:
                        plan = prepare_plan(session, thread, fields, binding)
                        save_private(path, plan)
                    plan["result"] = apply_plan(session, plan)
                    save_private(path, plan)
                return finish_receipt(work, plan_id, path, plan, session=session)
        return finish_receipt(work, plan_id, path, plan)


def reply(work, thread, wire):
    wire = wire.strip()
    if wire.startswith(SUBMIT + " · "):
        return submit(work, thread, wire)
    recheck = re.fullmatch(re.escape(RECHECK) + r" · (" + TOKEN + r")", wire)
    if recheck:
        return apply_saved(work, thread, recheck[1], result_only=True, fresh=True)
    match = re.fullmatch(re.escape(APPLY) + r" · (" + TOKEN + r")", wire)
    return apply_saved(work, thread, match[1]) if match else preview(work, thread, wire)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("form", "reply", "result"))
    parser.add_argument("thread")
    parser.add_argument("deploy_id", nargs="?")
    args = parser.parse_args()
    work = Path.cwd() / "work"
    try:
        if args.mode != "reply":
            if not re.fullmatch(TOKEN, args.deploy_id or ""):
                raise ValueError("请提供对应的 S-UI 部署 ID 或规则 ID")
            if args.mode == "form":
                result = make_form(work, args.thread, args.deploy_id)
            else:
                result = apply_saved(work, args.thread, args.deploy_id, result_only=True)
        else:
            result = reply(work, args.thread, sys.stdin.buffer.read(18001).decode("utf-8-sig"))
    except PANEL_ERRORS as error:
        message = str(error)
        result = {"status": "error", "message": message if type(error) is ValueError and message and ord(message[0]) > 127
                  else "S-UI 分流操作未完成，请检查面板并重试"}
    print(json.dumps(result, ensure_ascii=True))


if __name__ == "__main__":
    main()
