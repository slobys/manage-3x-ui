"""Bind a native SOCKS5 outbound to the selected Hiddify user."""
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address
import json
import os
import re
import shutil
from time import monotonic, sleep

from hiddify_client import CLIENT_ERRORS, HiddifySession, UUID, read_sub, user_base
from hiddify_nodes import candidate, finish_apply, outbound
from node_links import decode64
from panel_inventory import hiddify_relay_ready
from sui_probe import relay


def open_relay(row):
    panel = row["model"]
    if not hiddify_relay_ready(panel):
        raise ValueError("请使用通过 HTTPS、管理员登录及首次设置验收的 Hiddify v14.2.0 部署")
    session = HiddifySession(panel["url"],panel.get("expectedIp") or panel.get("serverIp"),timeout=6)
    try:
        session.login(panel["password"])
    except CLIENT_ERRORS:
        session.close()
        raise
    return session


def users(metadata):
    if metadata.get("read_only"):
        raise ValueError("此 Hiddify 节点的用户由主面板管理，请选择主面板")
    return {
        row["id"]: {"uuid":row["uuid"],"label":row.get("name") or f"用户 {row['id']}",
                    "preferred":row.get("preferred_outbound")}
        for row in metadata["users"]
        if type(row.get("id")) is int and row.get("enable") is True and row.get("status") in (None,"active")
        and re.fullmatch(UUID,row.get("uuid","")) and "preferred_outbound" in row
    }


def outbounds(state):
    if state.get("managed_by_parent") or "socks" not in state.get("addable_modes",[]):
        raise ValueError("此 Hiddify 面板无法新增 SOCKS5 出站，请检查是否由主面板管理")
    rows = state["outbounds"]
    defaults = [row["id"] for row in rows if row.get("enabled") and row.get("is_default")]
    if len(defaults)!=1 or type(defaults[0]) is not int:
        raise ValueError("无法核对 Hiddify 的现有默认出站")
    return rows, defaults[0]


def test_proxy(session, draft):
    config = json.dumps({"outbounds":[draft]})
    response = session.api("config-tester/",method="POST",payload={
        "content":config,"app":"hiddify","workers":1,"repeats":1,"timeout":8,
        "test_url":"https://www.gstatic.com/generate_204"})
    job = response.get("job")
    if not isinstance(job,str) or not re.fullmatch(r"[0-9a-f]{32}",job):
        raise ValueError("Hiddify 未返回住宅出站测试任务")
    endpoint = f"config-tester/{job}/"
    deadline = monotonic()+22
    cursor = 0
    while monotonic()<deadline:
        page = session.api(endpoint+f"?after={cursor}")
        for event in page.get("events",[]):
            if event.get("event")=="result" and event.get("index")==0 and event.get("tag")==draft["tag"]:
                if event.get("ok") and event.get("status")==204:
                    return {"verified":True,"httpStatus":204,"delayMs":event.get("delay_ms")}
                raise ValueError("Hiddify VPS 未能通过住宅 SOCKS5 访问测试地址")
        if page.get("done") or page.get("lost"):
            break
        cursor = page["next"]
        sleep(1)
    raise ValueError("Hiddify 住宅出站测试尚未通过，请核对代理或重发本次提交")


def read_user(session, endpoint, node, choices):
    user = session.api(endpoint)["user"]
    if (user.get("uuid")!=node["uuid"] or user.get("enable") is not True or user.get("status") not in (None,"active")
            or "preferred_outbound" not in user or user["preferred_outbound"] not in choices):
        raise ValueError("所选 Hiddify 用户的出口或启用状态已变，请重新打开中转卡")
    return user["preferred_outbound"]


def own_outbound(rows, plan, proxy):
    matches = [row for row in rows if row.get("name")==plan["name"]]
    if not matches:
        return None
    if len(matches)!=1 or not plan.get("creating"):
        raise ValueError("Hiddify 出站名称已使用，请重新打开中转卡")
    row = matches[0]
    if (type(row.get("id")) is not int or row.get("mode")!="socks" or not row.get("enabled")
            or row.get("is_default") or row.get("has_rules") or row.get("active")
            or row.get("host")!=proxy["host"] or row.get("port")!=proxy["port"]
            or row.get("username")!=proxy["username"] or row.get("has_password")!=bool(proxy["password"])):
        raise ValueError("Hiddify 出站回读与本次配置不一致，请核对面板中的出站")
    return row["id"]


def sample_user(session, metadata, node, folder):
    result = {"node":"Hiddify 用户订阅","user":node["label"],"verified":False}
    core = shutil.which(os.environ.get("SING_BOX_BIN") or "sing-box")
    curl = shutil.which("curl.exe") or shutil.which("curl")
    if not core or not curl:
        return result
    try:
        _, body = read_sub(session,user_base(session,metadata,node["uuid"])+"sub64/")
        links = decode64(b"".join(body.split()).decode("ascii")).splitlines()
    except CLIENT_ERRORS:
        return result
    seen = set()
    for family,label in (("vless","VLESS"),("trojan","Trojan"),("hysteria2","Hysteria 2")):
        for link in links:
            line = link.split("#",1)[0]
            if line in seen:
                continue
            try:
                settings = outbound(candidate(link,family,session.host,node["uuid"]),family)
            except (ValueError,UnicodeError):
                continue
            seen.add(line)
            try:
                proof = relay(core,curl,settings,folder,include_address=True)
            except (OSError,ValueError):
                proof = {}
            if proof.get("verified"):
                proof["node"] = label
                if proof.get("address"):
                    try:
                        address = ip_address(proof["address"])
                        if address.is_global:
                            result["egress"] = str(address)
                    except ValueError:
                        pass
                return {**result,**{key:proof[key] for key in ("node","verified","httpStatus","country") if key in proof}}
            if len(seen)>=2:
                return result
    return result


def apply_relay(session, metadata, node, record, draft, save, folder):
    proxy = record["proxy"]
    endpoint = f"users/{node['uuid']}/"
    rows, default = outbounds(session.api("outbounds/"))
    plan = record.get("plan")
    if plan is None:
        read_user(session,endpoint,node,(node["preferred"],))
        plan = {"tag":draft["tag"],"name":draft["tag"],"default":default}
        record["plan"] = plan
        save()
    if plan["default"]!=default:
        raise ValueError("Hiddify 的默认出站已变化，请重新打开中转卡")
    if "outboundTest" not in plan:
        plan["outboundTest"] = test_proxy(session,draft)
        save()
    oid = own_outbound(rows,plan,proxy)
    if oid is None:
        if plan.get("outboundId"):
            raise ValueError("本次 Hiddify 出站已被删除，请重新打开中转卡")
        read_user(session,endpoint,node,(node["preferred"],))
        plan["creating"] = True
        save()
        changed = session.api("outbounds/",method="POST",payload={
            "name":plan["name"],"mode":"socks","enabled":True,"domestic":False,
            "sites":[],"geosites":[],"rule_sets":[],**{
                key:proxy[key] for key in ("host","port","username","password")}})
        rows, default = outbounds(changed)
        oid = own_outbound(rows,plan,proxy)
        if plan["default"]!=default or oid is None or oid!=changed.get("created_id"):
            raise ValueError("Hiddify 新出站未通过回读，请核对默认出站后重发本次提交")
    if oid!=plan.get("outboundId",oid):
        raise ValueError("本次 Hiddify 出站已变化，请重新打开中转卡")
    plan["outboundId"] = oid
    last = read_user(session,endpoint,node,(node["preferred"],oid) if plan.get("binding") else (node["preferred"],))
    if last!=oid:
        plan.update(binding=True,applyPending=True)
        save()
        changed = session.api(endpoint,method="PATCH",payload={"preferred_outbound":oid})["user"]
        if changed.get("uuid")!=node["uuid"] or changed.get("preferred_outbound")!=oid:
            raise ValueError("Hiddify 未确认所选用户的出站，请重发本次提交复核")
    finish_apply(session,plan,save)
    save()
    with ThreadPoolExecutor(max_workers=2) as pool:
        user = pool.submit(read_user,session,endpoint,node,(oid,))
        final = pool.submit(session.api,"outbounds/")
        readback, default = outbounds(final.result())
        if user.result()!=oid or plan["default"]!=default or own_outbound(readback,plan,proxy)!=oid:
            raise ValueError("Hiddify 应用后的用户出站与本次提交不一致")
    target = sample_user(session,metadata,node,folder)
    return {"status":"relay_applied","outboundTest":plan["outboundTest"],"clientVerification":{"target":target}}
