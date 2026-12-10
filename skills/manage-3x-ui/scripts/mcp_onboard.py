"""Skill entry points for existing panels and deployment receipts."""
import hashlib
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from time import monotonic

from deploy_form import decrypt_form,new_form,private_dir,read_private,render,save_private,split_wire
from client_host import host_name,is_claude
from mcp_panel import ConnectError,EndpointHidden,NativeMcp,TemporaryConnectError,endpoint_id,panel_base
from mcp_registry import attach,CodexConfig,entries,legacy_client,legacy_proof,normalized_legacy,owned,proof,vault,NeedLogin


def valid_id(value):
    if not isinstance(value,str) or not re.fullmatch("[0-9a-f]{32}",value):
        raise ConnectError("原卡标识无效。")
    return value


def existing_form(state,visual=None,base="",deployment=None,notice="",alias=""):
    folder=private_dir(state/"mcp-forms")
    binding={"deployment":deployment,"base":base} if deployment else None
    return new_form(folder,visual or folder,asset="mcp-card.html",stem="mcp-form",status="awaiting_mcp",
                    display={"mode":"form","base":base,"bound":bool(base and deployment),"notice":notice,"alias":alias},binding=binding)


def result_card(folder,token,result):
    model={"mode":"ready","host":host_name(),**result}
    return {"status":"mcp_ready","alias":result["alias"],"tools":result.get("codexTools",result.get("toolCount")),
            "xrayState":result["xrayState"],"xrayVersion":result["xrayVersion"],"panelVersion":result["panelVersion"],
            **({"loginSaved":result["loginSaved"]} if "loginSaved" in result else {}),
            "receiptPath":render(folder,"mcp-card.html",model,"mcp-ready-"+token)}


def form_fields(fields):
    keys={"base","alias","user","password","otp"}
    if (not isinstance(fields,dict) or set(fields)-{"remember"}!=keys or type(fields.get("remember",False)) is not bool
            or any(not isinstance(fields[key],str) or len(fields[key])>2048 or any(ord(c)<32 for c in fields[key]) for key in keys)):
        raise ConnectError("MCP 表单字段无效，请重新填写。")
    if not fields["user"].strip() or not fields["password"] or not re.fullmatch(r"(?:[0-9]{6})?",fields["otp"]):
        raise ConnectError("请核对管理员账号、密码和可选的六位验证码。")
    return dict(fields,base=panel_base(fields["base"]),user=fields["user"].strip(),alias=fields["alias"].strip().lower())


def submit_existing(state,wire):
    from panel_deploy import locked
    token,parts=split_wire(wire,"接入 3X-UI MCP")
    folder=state/"mcp-forms"/token
    if not folder.is_dir():
        raise ConnectError("找不到当前工作区的 MCP 卡片。")
    fingerprint=hashlib.sha256(wire.strip().replace("\r\n","\n").encode()).hexdigest()
    with locked(folder):
        done=folder/"mcp-result.bin"
        if done.is_file():
            cached=read_private(done)
            if cached["hash"]!=fingerprint:
                raise ConnectError("这张卡已用于另一份提交，请打开新卡。")
            result=cached["result"]
            binding=cached.get("binding")
        else:
            fields,binding=decrypt_form(folder,token,parts)
            f=form_fields(fields)
            if binding and binding.get("base") and f["base"]!=binding["base"]:
                raise ConnectError("本次地址与原部署卡不一致。")
            try:
                result=attach(f["base"],f["user"],f["password"],f["otp"],f["alias"],
                              **({"remember":True} if f.get("remember") else {}))
            except ConnectError as exc:
                return existing_form(state,base=f["base"],deployment=(binding or {}).get("deployment"),notice=str(exc),alias=f["alias"])
            save_private(done,{"hash":fingerprint,"result":result,"binding":binding})
        (folder/"key.bin").unlink(missing_ok=True)
        if binding and binding.get("deployment"):
            target=state/valid_id(binding["deployment"])
            with locked(target):
                panel=read_private(target/"result.bin")
                panel["mcp"]=result
                panel.pop("mcpNotice",None)
                panel.pop("autoMcpPending",None)
                save_private(target/"result.bin",panel)
        return result_card(folder,token,result)


def attach_deployment(state,token,*,automatic=False):
    # Caller holds the deployment-specific lock. Its install result is already durable.
    folder=state/valid_id(token)
    panel=read_private(folder/"result.bin")
    if panel.get("panel","3x-ui")!="3x-ui":
        raise ConnectError("当前 MCP 接入仅支持 3X-UI；S-UI 和 Hiddify Manager 只支持部署。")
    panel.pop("autoMcpPending",None)
    base=panel.get("url") or ""
    if panel.get("kind") not in ("created","existing"):
        raise ConnectError("请先完成面板部署。")
    started=monotonic()
    timings=panel.setdefault("timingsMs",{})
    try:
        if not base or not panel.get("public"):
            raise NeedLogin("请填写当前可访问的 HTTPS 面板登录地址。")
        creds=(panel.get("admin",""),panel.get("password","")) if panel["kind"]=="created" else ("","")
        prepared=automatic and panel["kind"]=="created" and panel.get("mcpPrepared") is True
        label=panel.get("name","")
        try:
            result=attach(base,*creds,label=label,**({"native_enabled":True} if prepared else {}))
        except (TemporaryConnectError,EndpointHidden) as error:
            if not automatic or (isinstance(error,EndpointHidden) and not prepared):
                raise
            timings["mcpFirstAttempt"]=round((monotonic()-started)*1000)
            result=attach(base,*creds,label=label,**({"native_enabled":True}
                          if prepared and isinstance(error,TemporaryConnectError) else {}))
    except (ConnectError,OSError,ValueError) as exc:
        timings["mcpEnrollment"]=round((monotonic()-started)*1000)
        detail=str(exc) if isinstance(exc,ConnectError) else "本机 MCP 接入未完成，已保留面板部署结果。"
        panel["mcpNotice"]=detail
        panel.pop("mcp",None)
        save_private(folder/"result.bin",panel)
        if automatic:
            return None
        return existing_form(state,base=base if panel.get("public") else "",deployment=token,notice=detail)
    timings["mcpEnrollment"]=round((monotonic()-started)*1000)
    panel["mcp"]=result
    panel.pop("mcpNotice",None)
    save_private(folder/"result.bin",panel)
    return result_card(folder,token,result) if not automatic else None


def connections(cfg=None):
    if cfg is None:
        cfg=entries()
    rows={name:("native",None) for name,item in cfg.items() if normalized_legacy(item)}
    for path in vault().glob("*.bin"):
        if not re.fullmatch(r"[a-f0-9]{64}",path.stem):
            continue
        record=read_private(path)
        name=record["alias"]
        if owned(cfg.get(name,{}),path.stem):
            rows[name]=("protected",record)
    return rows


def credential_path(conf):
    args=conf.get("args") or []
    identity=args[-1] if isinstance(args,list) and args else ""
    if isinstance(identity,str) and re.fullmatch("[a-f0-9]{64}",identity) and owned(conf,identity):
        path=vault()/(identity+".bin")
        if path.is_file():
            return path
    return None


def connection_names():
    return sorted(name for name,conf in entries().items()
                  if conf.get("enabled") is not False and (normalized_legacy(conf) or credential_path(conf)))


def named_entry(name):
    conf=entries().get(name,{})
    if conf and conf.get("enabled") is not False:
        if normalized_legacy(conf):
            return conf,("native",None)
        path=credential_path(conf)
        if path:
            record=read_private(path)
            if record.get("alias")==name and endpoint_id(record["base"])==path.stem:
                return conf,("protected",record)
    raise ConnectError("找不到该名称的已启用 3X-UI 连接。")


def call_named(name,tool,arguments):
    """Use a newly registered Codex server in the current conversation. Keep raw results in the caller."""
    selected=named_entry(name)
    if not isinstance(tool,str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,80}",tool) or not isinstance(arguments,dict):
        raise ConnectError("MCP 工具名或参数格式无效。")
    if is_claude():
        conf,(kind,record)=selected
        api=NativeMcp(record["base"],record["token"]) if kind=="protected" else legacy_client(conf)
        try:
            api.initialize()
            return api.request("tools/call",{"name":tool,"arguments":arguments},2)
        finally:
            api.close()
    with CodexConfig() as app:
        context=app.call("thread/start",{"ephemeral":True,"cwd":str(Path.cwd())},50)
        thread_id=context["thread"]["id"]
        if tool not in app.tool_map(name,thread_id):
            raise ConnectError("目标连接没有提供所选工具。")
        return app.call("mcpServer/tool/call",{"server":name,"threadId":thread_id,"tool":tool,"arguments":arguments},120)


def check_named(state,name):
    conf,(kind,record)=named_entry(name)
    if is_claude():
        verified=proof(record) if kind=="protected" else legacy_proof(conf)
        result=dict(verified,alias=name,managed=kind=="protected",host=host_name())
        return result_card(private_dir(state/"mcp-checks"),hashlib.sha256(name.encode()).hexdigest()[:12],result)
    with ThreadPoolExecutor(max_workers=1) as pool:
        remote=pool.submit(proof,record) if kind=="protected" else pool.submit(legacy_proof,conf)
        with CodexConfig() as app:
            count=app.inventory(name,reload=False)
        verified=remote.result()
    result=dict(verified,alias=name,managed=kind=="protected",codexTools=count,
                tokenId=record.get("tokenId") if record else None,scope="admin" if record else None)
    return result_card(private_dir(state/"mcp-checks"),hashlib.sha256(name.encode()).hexdigest()[:12],result)
