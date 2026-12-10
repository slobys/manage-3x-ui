"""Route the selected inbound's TCP fallback through an authenticated residential proxy."""
import argparse
from contextlib import closing, suppress
from hashlib import sha256
from ipaddress import ip_address
from itertools import count
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit

from deploy_form import decrypt_form, new_form, private_dir, read_private, render, save_private, split_wire
from hiddify_client import HiddifyResponse
from mcp_panel import tool_value
from panel_deploy import locked
from panel_inventory import READ_ERRORS, XRAY_TYPES, find_panel, open_mcp
from sui_nodes import SuiSession
from sui_route_receipt import receipt as sui_receipt
from sui_routes import apply_plan, enabled_inbounds, inbound_label, inventory, inventory_digest, read_config, same_outbound


HEADING = "创建住宅 IP 中转"
ERRORS = (*READ_ERRORS, AttributeError)


def proxy_fields(fields):
    required = {"inbound", "protocol", "address", "port", "username", "password"}
    if not isinstance(fields, dict) or set(fields) != required or type(fields.get("inbound")) is not int:
        raise ValueError("请提交原中转表单")
    if any(not isinstance(fields[key],str) or len(fields[key])>1024 for key in required - {"inbound"}):
        raise ValueError("住宅代理的填写内容过长或无效")
    protocol = fields["protocol"]
    host, port = fields["address"].strip(), fields["port"].strip()
    user, password = fields["username"], fields["password"]
    try:
        if "://" in host:
            url = urlsplit(host)
            if port or user or password or url.path not in ("","/") or url.query or url.fragment:
                raise ValueError()
            host, port, protocol = url.hostname or "", str(url.port or ""), url.scheme
            user, password = (unquote(value or "", errors="strict") for value in (url.username,url.password))
        elif not port:
            packed = re.fullmatch(r"(\[[^\]]+\]|[^:]+):(\d+)(?::([^:]+):(.+))?",host, re.ASCII)
            if packed:
                host, port, packed_user, packed_password = packed.groups()
                if packed_user is not None:
                    if user or password:
                        raise ValueError()
                    user, password = packed_user, packed_password
        protocol = {"socks":"socks5"}.get(protocol,protocol)
        if protocol not in ("socks5","http") or not re.fullmatch(r"[0-9]{1,5}",port) or not 1<=int(port)<=65535:
            raise ValueError()
        if bool(user)!=bool(password) or any(ord(c)<32 or ord(c)==127 for c in user+password):
            raise ValueError()
        if not host or "%" in host:
            raise ValueError()
        host = host.removeprefix("[").removesuffix("]")
        try:
            host = str(ip_address(host))
        except ValueError:
            host = host.rstrip(".").encode("idna").decode().lower()
            if len(host)>253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label)
                                       for label in host.split(".")):
                raise ValueError() from None
    except (ValueError,UnicodeError):
        raise ValueError("请填写有效的 SOCKS5 或 HTTP 地址、端口和成对的账号密码") from None
    return {"protocol":protocol,"host":host,"port":int(port),"username":user,"password":password}


def outbound(proxy, kind, tag):
    host,port,user,password = (proxy[key] for key in ("host","port","username","password"))
    socks = proxy["protocol"]=="socks5"
    if kind=="3x-ui":
        server={"address":host,"port":port}
        if user:
            server["users"]=[{"user":user,"pass":password}]
        return {"tag":tag,"protocol":"socks" if socks else "http","settings":{"servers":[server]}}
    result={"tag":tag,"type":"socks" if socks else "http","server":host,"server_port":port}
    if socks:
        result["version"]="5"
    if user:
        result.update(username=user,password=password)
    return result


def choose_tag(draft, outbounds, reserved=()):
    matches = [row for row in outbounds if row.get("tag") and same_outbound(row,draft)]
    if matches:
        return matches[0]["tag"], None
    taken = {row["tag"] for row in outbounds if row.get("tag")} | set(reserved)
    if draft["tag"] in taken:
        raise ValueError("住宅出站名称已经被占用，请重新打开中转表单")
    return draft["tag"], draft


def insert_rule(rules, inbound_key, tag, rule, blocked_outbounds=()):
    """Keep narrower exceptions ahead of the new scoped TCP fallback."""
    dest_key = "outboundTag" if inbound_key=="inboundTag" else "outbound"
    meta = {"outboundTag","balancerTag","type","ruleTag"} if inbound_key=="inboundTag" else {"action","outbound"}
    if not isinstance(rules,list) or any(not isinstance(row,dict) for row in rules):
        raise ValueError("面板的现有路由格式无效")
    boundary = len(rules)
    for index, row in enumerate(rules):
        selectors = set(row) - meta
        if selectors - {inbound_key, "network"} or row.get("action") in {"sniff","resolve","route-options"}:
            continue
        scope = row.get(inbound_key)
        network = row.get("network", ["tcp","udp"])
        network = network.split(",") if isinstance(network,str) else network
        if (scope and tag not in scope) or "tcp" not in network:
            continue
        if scope==[tag] and set(network)=={"tcp"}:
            if row.get(dest_key)==rule[dest_key] and row.get("action","route")=="route" and not row.get("balancerTag"):
                if boundary < index:
                    raise ValueError("该节点已有中转规则，但被前置的兜底规则覆盖")
                return rules, index
            raise ValueError("该节点已有同范围的 TCP 出站规则，请先在面板核对该规则")
        if row.get("action")=="reject" or row.get(dest_key) in blocked_outbounds:
            raise ValueError("该节点命中已有的兜底阻断规则，请先在面板核对")
        boundary = min(boundary,index)
    return [*rules[:boundary],rule,*rules[boundary:]], boundary


def call_mcp(api):
    api.initialize()
    sequence = count(100)

    def call(tool, **arguments):
        return tool_value(api.request("tools/call", {"name":tool,"arguments":arguments}, next(sequence)))
    return call


def xray_nodes(call):
    status = call("get_server_status")
    if not isinstance(status,dict) or status.get("xray",{}).get("state")!="running" or not status.get("panelGuid"):
        raise ValueError("3X-UI 核心未运行，或无法核对面板身份")
    live = call("get_xray_config",kind="running")
    listed = call("list_inbounds",view="slim")
    if isinstance(listed,dict):
        listed = listed.get("items", [listed])
    tags = {row.get("tag") for row in live["inbounds"]}
    rows = {row["id"]: row for row in listed if row.get("enable") and row.get("tag") in tags
            and row.get("protocol") in XRAY_TYPES and row.get("nodeId") in (None,0)}
    display = {key: {"tag":row["tag"],"label":XRAY_TYPES[row["protocol"]]+" · "+str(row["port"])}
               for key,row in rows.items()}
    return status["panelGuid"], live, display


def sui_nodes(inbounds):
    return {key: {"tag":row["tag"], "label":inbound_label(row)} for key,row in inbounds.items()}


def make_form(work, thread, panel_id):
    row = find_panel(work,panel_id)
    if row["kind"]=="3x-ui":
        with open_mcp(row) as api:
            guid, _, nodes = xray_nodes(call_mcp(api))
    elif row["kind"]=="s-ui":
        with SuiSession(row["model"]) as session:
            guid = row["folder"].name
            nodes = sui_nodes(enabled_inbounds(session.rows("inbounds")))
    elif row["kind"]=="hiddify":
        from hiddify_relay import open_relay, users
        guid = row["folder"].name
        with closing(open_relay(row)) as session:
            metadata = session.api("users/")
        nodes = users(metadata)
    else:
        raise ValueError("请选择支持住宅 IP 中转的面板")
    if not nodes:
        raise ValueError("这台 Hiddify 面板没有可选的启用用户" if row["kind"]=="hiddify" else "该服务器没有可选的运行中入站")
    labels = {}
    if row["kind"]=="hiddify":
        labels = {item["id"]:item.get("name") or str(item["id"]) for item in metadata.get("outbounds",[])}
    choices = [{"id":i,"label":node["label"]+(f" · 当前出站 {labels[node['preferred']]}"
                if node.get("preferred") in labels else "")} for i,node in sorted(nodes.items())]
    return new_form(work/"residential-relay",work/"panel-cards",asset="residential-relay-form.html",
                    stem="residential-relay",status="awaiting_relay",
                    display={"server":row["name"],"nodes":choices,"userScoped":row["kind"]=="hiddify"},
                    binding={"thread":thread,"panel":panel_id,"guid":guid,"nodes":{str(i):node for i,node in nodes.items()}})


def bound_node(nodes, record):
    node = nodes.get(record["inbound"])
    original = record["nodes"].get(str(record["inbound"]))
    if not node or node != original:
        raise ValueError("所选节点已变化，请重新打开中转表单")
    return node


def template(call):
    current = call("get_xray_config",kind="template")
    config = current["xraySetting"]
    config = json.loads(config) if isinstance(config,str) else config
    if not isinstance(config.get("outbounds"),list) or not isinstance(current.get("outboundTestUrl"),str):
        raise ValueError("无法读取 3X-UI 的可编辑模板")
    return {"xray_setting":config,"outbound_test_url":current["outboundTestUrl"]}


def route_test(call, sample):
    result = call("call_api",method="POST",path="/xray/routeTest",form=sample)
    if type(result.get("matched")) is not bool:
        raise ValueError("3X-UI 未返回可核验的选路样本")
    return {"matched":result["matched"],"outboundTag":result.get("outboundTag") or ""}


def probe_xray(call, draft):
    results = call("test_outbounds",outbounds=[draft],mode="real")
    result = results[0] if isinstance(results,list) and len(results)==1 else {}
    status = result.get("httpStatus")
    if result.get("success") is not True or type(status) is not int or not 200<=status<400:
        raise ValueError("VPS 经住宅代理访问测试地址未通过，请检查地址、认证和剩余流量")
    proof = {"verified":True,"delayMs":result.get("delay"),"httpStatus":status}
    egress = result.get("egress") or {}
    for key in ("ipv4","ipv6"):
        with suppress(ValueError):
            proof[key] = str(ip_address(egress.get(key)))
    return proof


def prepare_xray(call, live, node, draft):
    before = template(call)
    config = before["xray_setting"]
    routing = config.get("routing",{})
    if routing.get("script"):
        raise ValueError("此面板使用自定义选路脚本，请先核对脚本的中转规则")
    tag, new = choose_tag(draft,config["outbounds"],[row.get("tag") for row in live["outbounds"]])
    rule = {"type":"field","inboundTag":[node["tag"]],"network":"tcp","outboundTag":tag}
    blocked = {row.get("tag") for row in live["outbounds"] if row.get("protocol")=="blackhole"}
    rules,index = insert_rule(routing.get("rules",[]),"inboundTag",node["tag"],rule,blocked)
    changed = {**config,"routing":{**routing,"rules":rules},
               "outbounds":[*config["outbounds"], *([new] if new else [])]}
    sample = {"domain":"www.cloudflare.com","port":"443","network":"tcp","inboundTag":node["tag"]}
    controls = [{**sample,"network":"udp"}]
    other = next((row["tag"] for row in live["inbounds"] if row.get("tag") not in (None, node["tag"])),None)
    if other:
        controls.append({**sample,"inboundTag":other})
    return {"before":before,"after":{**before,"xray_setting":changed},"index":index,"rule":rule,"tag":tag,
            "proof":probe_xray(call,{**draft,"tag":tag}),"sample":sample,
            "controls":[(item,route_test(call,item)) for item in controls]}


def apply_xray(call, plan):
    before, after = plan["before"],plan["after"]
    current = template(call)
    if current not in (before,after):
        raise ValueError("3X-UI 模板已变化，请重新打开中转表单")
    try:
        if current != after:
            try:
                call("update_xray_template",**after)
            except ERRORS:
                if template(call) != after:
                    raise ValueError("3X-UI 写入未确认，请从原卡重试") from None
        status = call("get_server_status")
        live = call("get_xray_config",kind="running")
        samples = [route_test(call,{**plan["sample"],"domain":host})
                   for host in ("www.cloudflare.com","example.org")]
        if (template(call)!=after or status.get("xray",{}).get("state")!="running" or
                not any(row.get("tag")==plan["tag"] for row in live["outbounds"]) or
                plan["rule"] not in live.get("routing",{}).get("rules",[]) or
                not any(sample["matched"] and sample["outboundTag"]==plan["tag"] for sample in samples) or
                any(route_test(call,sample)!=old for sample,old in plan["controls"])):
            raise ValueError("住宅中转的配置读取或选路样本未通过")
    except ERRORS:
        try:
            latest = template(call)
            if latest == after and before != after:
                call("update_xray_template",**before)
                latest = template(call)
            if latest!=before:
                raise ValueError()
        except ERRORS:
            raise ValueError("中转验收未通过，且无法确认恢复，请核对面板当前模板") from None
        raise
    return {"status":"relay_applied","configVerified":True,"outboundTest":plan["proof"],"outbound":plan["tag"],
            "fullPathVerified":False}


def prepare_sui(session, current_inventory, node, draft):
    inbounds, clients, outbounds = current_inventory
    before = read_config(session)
    tag, new = choose_tag(draft,outbounds)
    rule = {"action":"route","inbound":[node["tag"]],"network":"tcp","outbound":tag}
    route = before.get("route",{})
    rules,index = insert_rule(route.get("rules",[]),"inbound",node["tag"],rule,
                              {row.get("tag") for row in outbounds if row.get("type")=="block"})
    after = {**before,"route":{**route,"rules":rules}}
    return {"before":before,"after":after,"tag":tag,"new":new,"rule":rule,"index":index,"relay":True,
            "inventory":inventory_digest(inbounds,clients,outbounds),
            "details":{"condition":"所选节点的 TCP 流量","order":f"第 {index+1} 条"}}


def receipt_model(row, node, plan, result):
    proof = result["outboundTest"]
    panel = {"3x-ui":"3X-UI","s-ui":"S-UI","hiddify":"Hiddify Manager"}[row["kind"]]
    user_scoped = row["kind"]=="hiddify"
    target = result.get("clientVerification",{}).get("target") or {
        "node":node["label"],"verified":False,"routeCheck":panel=="3X-UI"}
    return {"panel":panel,"relay":True,"name":row["name"],"configVerified":True,
            "relayScope":"user" if user_scoped else "inbound",
            "condition":"所选用户的订阅流量" if user_scoped else "所选节点的 TCP 流量",
            "inbounds":node["label"],"outbound":plan["tag"],
            "order":"用户 → 首选出站" if user_scoped else f"第 {plan['index']+1} 条",
            "delayMs":proof.get("delayMs"),
            "outboundHttp":proof.get("httpStatus"),
            "egress":target.get("egress","") if user_scoped else " / ".join(proof[key] for key in ("ipv4","ipv6") if key in proof),
            "target":target,
            "control":result.get("clientVerification",{}).get("control")}


def render_receipt(work, token, model):
    return render(work/"panel-cards","sui-route-result.html",model,"residential-relay-result-"+token)


def submit(work, thread, wire):
    token,parts = split_wire(wire,HEADING)
    folder = work/"residential-relay"/token
    if not folder.is_dir():
        raise ValueError("找不到原住宅中转表单")
    fingerprint = sha256(wire.strip().replace("\r\n","\n").encode()).hexdigest()
    path = folder/"operation.bin"
    with locked(folder):
        if path.is_file():
            record = read_private(path)
            if record["thread"]!=thread or record["fingerprint"]!=fingerprint:
                raise ValueError("请在原聊天提交同一张住宅中转表单")
            if "result" in record:
                (folder/"key.bin").unlink(missing_ok=True)
                result = record["result"]
                if not Path(result["visualPath"]).is_file():
                    result["visualPath"] = render_receipt(work,token,record["receipt"])
                return result
        else:
            fields,binding = decrypt_form(folder,token,parts)
            if not isinstance(binding,dict) or binding.get("thread")!=thread:
                raise ValueError("请在原聊天提交住宅中转表单")
            proxy = proxy_fields(fields)
            record = {**binding,"inbound":fields["inbound"],"fingerprint":fingerprint,"proxy":proxy}
            save_private(path,record)
        row = find_panel(work,record["panel"])
        kind = row["kind"]
        lock_root = row["folder"] if kind in ("s-ui","hiddify") else private_dir(work.parent.parent/"relay-locks"/row["id"])
        proxy = record.get("proxy")
        with locked(lock_root):
            if kind=="3x-ui":
                with open_mcp(row) as api:
                    call = call_mcp(api)
                    guid, live, nodes = xray_nodes(call)
                    if guid!=record["guid"]:
                        raise ValueError("3X-UI 面板身份已变化，请重新选择服务器")
                    node = bound_node(nodes,record)
                    if "plan" not in record:
                        draft = outbound(proxy,kind,"residential-"+token[:8])
                        record["plan"] = prepare_xray(call,live,node,draft)
                        save_private(path,record)
                    plan = record["plan"]
                    result = apply_xray(call,plan)
            elif kind=="s-ui":
                if row["folder"].name!=record["guid"]:
                    raise ValueError("S-UI 面板部署记录已变化，请重新选择服务器")
                with SuiSession(row["model"]) as session:
                    current = inventory(session)
                    node = bound_node(sui_nodes(current[0]),record)
                    if "plan" not in record:
                        draft = outbound(proxy,kind,"residential-"+token[:8])
                        record["plan"] = prepare_sui(session,current,node,draft)
                        save_private(path,record)
                    plan = record["plan"]
                    result = apply_plan(session,plan)
                    result["status"] = "relay_applied"
                    plan["result"] = result
                    try:
                        result["visualPath"] = sui_receipt(work,token,plan,session,inventory(session))
                    except ERRORS:
                        pass
            elif kind=="hiddify":
                from hiddify_relay import apply_relay, open_relay, users
                if row["folder"].name!=record["guid"]:
                    raise ValueError("Hiddify 面板部署记录已变化，请重新选择服务器")
                if proxy["protocol"]!="socks5":
                    raise ValueError("Hiddify 中转使用 SOCKS5，请提交 SOCKS5 住宅代理")
                if len(proxy["username"])>255 or len(proxy["password"])>255 or proxy["username"]!=proxy["username"].strip():
                    raise ValueError("Hiddify 的代理账号和密码最多 255 字符，账号首尾不能有空格")
                with closing(open_relay(row)) as session:
                    metadata = session.api("users/")
                    live = users(metadata).get(record["inbound"])
                    node = record["nodes"].get(str(record["inbound"]))
                    if not live or not node or live["uuid"]!=node["uuid"]:
                        raise ValueError("所选 Hiddify 用户已变化，请重新打开中转卡")
                    draft = outbound(proxy,kind,"residential-"+token[:16])
                    result = apply_relay(session,metadata,node,record,draft,lambda:save_private(path,record),folder)
                plan = record["plan"]
            else:
                raise ValueError("请重新选择支持中转的服务器")
        model = receipt_model(row,node,plan,result)
        if not result.get("visualPath"):
            result["visualPath"] = render_receipt(work,token,model)
        record.update(result=result,receipt=model)
        record.pop("proxy",None)
        record.pop("plan",None)
        save_private(path,record)
        (folder/"key.bin").unlink(missing_ok=True)
        return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode",choices=("form","reply"))
    parser.add_argument("thread")
    parser.add_argument("panel_id",nargs="?")
    args = parser.parse_args()
    work = Path.cwd()/"work"
    try:
        result = make_form(work,args.thread,args.panel_id) if args.mode=="form" else submit(
            work,args.thread,sys.stdin.buffer.read(18001).decode("utf-8-sig"))
    except HiddifyResponse as error:
        result = {"status":"error","message":f"Hiddify 管理接口返回 HTTP {error.status}，请核对面板状态后重发本次提交"}
    except ERRORS as error:
        message = str(error) if type(error) is ValueError and str(error) and ord(str(error)[0])>127 else "住宅中转暂未完成，请核对面板和代理状态"
        result = {"status":"error","message":message}
    print(json.dumps(result,ensure_ascii=True))


if __name__=="__main__":
    main()
