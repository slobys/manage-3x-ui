"use strict";

const catalog = require("./node_profiles.cjs");
const binding = require("./client_binding.cjs");
const regions = { US: ["us", "美国"], HK: ["hk", "香港"] };
const list = value => Array.isArray(value) ? value : value ? [value] : [];
const obj = value => typeof value === "string" ? JSON.parse(value) : value;
const sameGuid = (a, b) => typeof a === "string" && a.length > 0 && a.toLowerCase() === String(b || "").toLowerCase();
const clients = row => list(obj(row.settings)?.clients);
const portNumber = value => Number.isInteger(value) && value > 0 && value <= 65535;
function check(ok, message) { if (!ok) throw new Error(message); }

function named(value, region) {
  return regions[region].some(word => new RegExp("(^|[^a-z0-9])" + word + "($|[^a-z0-9])", "i").test(String(value || "")));
}

function scope(nodes, all, status, region, connection) {
  if (connection) {
    check(status.panelGuid && status.xray?.state==="running" && connection.host, "指定面板的本机 Xray 或公网入口未就绪");
    const rows=all.filter(r=>!r.nodeId);
    check(rows.every(r=>!r.originNodeGuid || sameGuid(r.originNodeGuid,status.panelGuid)), "指定面板的本机入站归属不一致");
    return {id:0,guid:status.panelGuid,host:connection.host,webPort:connection.port,rows,connection};
  }
  const matches = nodes.filter(n => named(n.name, region) || named(n.remark, region));
  const local = all.filter(r => !r.nodeId && sameGuid(r.originNodeGuid, status.panelGuid));
  const localMatches = region === "HK" && local.some(r => catalog.direct(r) && /^\d{6}(?:\d{4}(?:\d{2})?)?-(?:HY2|VL|VM|SS|TJ)-HK$/.test(r.remark));
  check(matches.length + Number(localMatches) === 1, "目标地区未唯一匹配当前面板中的服务器");
  if (!matches.length) {
    check(status.xray?.state === "running", "目标本机 Xray 未处于运行状态");
    return { id: 0, guid: status.panelGuid, host: status.publicIP?.ipv4, rows: local };
  }
  const n = matches[0];
  check(n.enable && n.status === "online" && n.guid && n.id > 0, "目标远程节点离线或归属信息不完整");
  return { id: n.id, guid: n.guid, host: n.address, webPort: n.port, scheme: n.scheme, rows: all.filter(r => r.nodeId === n.id && sameGuid(r.originNodeGuid, n.guid)) };
}

function choosePort(rows, extra, preferred=[]) {
  const ranges = [];
  for (const r of rows) {
    check(portNumber(r.port), "目标实例含无法解析的监听端口");
    ranges.push([r.port, r.port]);
    const stream = obj(r.streamSettings);
    for (const hop of [stream?.finalmask?.quicParams?.udpHop?.ports, stream?.hysteriaSettings?.udpHop?.ports]) {
      if (!hop) continue;
      for (const group of String(hop).split(",")) {
        const m = /^(\d+)(?:\s*[-:]\s*(\d+))?$/.exec(group.trim());
        check(m && portNumber(+m[1]) && portNumber(+(m[2] || m[1])) && +(m[2] || m[1]) >= +m[1], "目标实例含无法解析的 UDP 跳端口范围");
        ranges.push([+m[1], +(m[2] || m[1])]);
      }
    }
  }
  for (const p of extra.map(Number).filter(portNumber)) ranges.push([p, p]);
  for (const p of preferred) if (ranges.every(([a,b])=>p<a || p>b)) return p;
  for (let p = 54443; p <= 65443; p += 1000) {
    if (ranges.every(([a,b]) => p < a || p > b)) return p;
  }
  for (let p = 49152; p <= 65535; p++) {
    if (ranges.every(([a,b]) => p < a || p > b)) return p;
  }
  throw new Error("目标实例的高位端口没有可用位置");
}

function pickName(date, region, rows, localNames, code) {
  const alternatives = [6,10,12].map(n => date.slice(0,n) + "-" + code + "-" + region);
  const name = alternatives.find(a => !localNames.includes(a) && !rows.some(r => r.remark === a));
  check(name, "同秒已有同名节点，请核对本次请求");
  return name;
}

function certificateNames(rows,file,key) {
  if (!file || !key) return [];
  return [...new Set(rows.filter(catalog.direct).map(r=>obj(r.streamSettings)?.tlsSettings)
    .filter(t=>t?.serverName && t.certificates?.some(c=>c.certificateFile===file && c.keyFile===key))
    .map(t=>t.serverName.toLowerCase()))];
}

function publication(settings,all,status) {
  const local=all.filter(r=>!r.nodeId && sameGuid(r.originNodeGuid,status.panelGuid));
  const tls=Boolean(settings.subCertFile && settings.subKeyFile);
  const names=certificateNames(local,settings.subCertFile,settings.subKeyFile);
  const fallback=settings.webDomain || (names.length===1?names[0]:"") || status.publicIP?.ipv4;
  const keys=["subEnable","subClashEnable","subURI","subClashURI","subPath","subClashPath","subPort","subDomain"];
  return {...Object.fromEntries(keys.map(k=>[k,settings[k]])),tls,fallbackHost:fallback};
}

async function materialFor(p,target,central,api,create) {
  const material={};
  if (p.security==="tls") {
    let cert=central;
    if (target.id) {
      const spec=await api("get_openapi_spec",{prefix:"/nodes/webCert"});
      check(spec?.paths?.["/nodes/webCert/{id}"]?.get && target.scheme==="https","远程 TLS 证书接口或 HTTPS 管理入口不匹配");
      cert=await api("call_api",{method:"GET",path:"/nodes/webCert/"+target.id});
    }
    check(cert?.webCertFile && cert.webKeyFile,"目标面板未提供 TLS 证书或密钥文件路径");
    material.sni=target.connection ? target.host : catalog.tlsName(target.rows,cert);
    material.cert={webCertFile:cert.webCertFile,webKeyFile:cert.webKeyFile};
  }
  if (p.security==="reality") {
    if (target.connection && !catalog.findRealityTarget(target.rows)) {
      const host="www.microsoft.com", dest=host+":443";
      const probe=await api("call_api",{method:"POST",path:"/realityWatch/test",body:{target:dest}});
      check(probe?.feasible===true,"指定面板尚无可用的 REALITY 目标");
      material.reality={target:dest,serverNames:[host]};
    } else material.reality=catalog.realityTarget(target.rows);
    if (create) {
      const pair=await api("generate_credentials",{kind:"x25519"});
      check(pair?.privateKey && pair.publicKey,"未获得 REALITY 独立密钥对");
      Object.assign(material.reality,{privateKey:pair.privateKey,publicKey:pair.publicKey});
    }
  }
  return material;
}

async function availablePort(target,p,extra,api) {
  const preferred=target.connection ? [443,2053,2083,2087] : [];
  let port=choosePort(target.rows,extra,preferred);
  if(target.id || p.protocol==="hysteria") return port;
  const spec=await api("get_openapi_spec",{prefix:"/xray/testOutbound"});
  check(spec?.paths?.["/xray/testOutbound"]?.post,"本机端口预检接口不可用");
  for(let attempt=0;attempt<4;attempt++) {
    const outbound={tag:"port-check",protocol:"vless",settings:{vnext:[{address:"127.0.0.1",port,
      users:[{id:"00000000-0000-4000-8000-000000000001",encryption:"none"}]}]}};
    const result=await api("call_api",{method:"POST",path:"/xray/testOutbound",form:{outbound:JSON.stringify(outbound),mode:"tcp"}});
    if(result.refused) return port;
    check(result.connected,"无法从目标机确认候选 TCP 端口状态");
    extra.push(port);
    port=choosePort(target.rows,extra,preferred);
  }
  throw new Error("连续候选 TCP 端口已被占用，请核对目标机监听");
}

function validRegion(region,connection) {
  return connection ? typeof region==="string" && /^[A-Z]{2}$/.test(region) : Object.hasOwn(regions,region);
}

function createRequest(request,connection) {
  const {region,profile,family,network,security,slot,timeZone} = request;
  check(Object.keys(request).every(k=>["mode","region","profile","family","network","security","slot","timeZone"].includes(k)), "自定义创建参数需按节点说明处理");
  check(region===undefined || validRegion(region,connection), "未知地区");
  check(slot===undefined || typeof slot==="string" && /^[a-z0-9_-]{1,28}$/i.test(slot), "批量创建序号无效");
  return Object.fromEntries(Object.entries({region,profile,family,network,security,slot,timeZone}).filter(([,v])=>v!==undefined));
}

async function customTarget(nodeId, api) {
  check(Number.isSafeInteger(nodeId) && nodeId>=0, "自定义入站需要已定位的目标实例 ID");
  const [status,nodes]=await Promise.all([api("get_server_status",{}),nodeId?api("list_nodes",{}):[]]);
  const target=nodeId ? list(nodes).find(n=>n.id===nodeId && n.enable && n.status==="online")?.guid : status.panelGuid;
  check(status.panelGuid && target,"目标面板或实例身份不可用");
  return {panel:status.panelGuid,target};
}

async function run(request,api,local,replaces,connection) {
  if (request.mode==="list_clients") {
    const rows=await binding.accounts(api);
    return {options:rows.map(({email,count,enabled,status},i)=>({number:i+1,email,count,enabled,status})),newOption:0};
  }
  if (request.mode==="custom_clients") {
    const {region,profile,family,network,security,nodeId,slot}=request;
    check([region,profile||family].every(s=>typeof s==="string" && s.trim() && s.length<=80) &&
      (!slot || /^[a-z0-9_-]{1,28}$/i.test(slot)), "自定义创建需提供地区与组合的简短显示名");
    const dialog=family || Object.hasOwn(catalog.profiles,profile) ? catalog.protocolMenu({profile,family,network,security}) :
      {family:profile,profiles:[{key:profile,label:profile}]};
    const [where,rows]=await Promise.all([customTarget(nodeId,api),binding.accounts(api)]);
    const req=Object.fromEntries(Object.entries({custom:true,region,profile,family,network,security,nodeId,slot}).filter(([,v])=>v!==undefined));
    return local("offer",{...where,rows,replaces,dialog,request:req});
  }
  if (request.mode==="create") {
    const req=createRequest(request,connection);
    const missing=[];
    if (!req.region) missing.push({title:"在哪台服务器创建节点？",options:["尚未选择","香港","美国","取消创建"]});
    if (!req.profile && !req.family) missing.push({title:"要创建哪一类节点？",
      options:["尚未选择","VLESS","Shadowsocks","VMess","Hysteria 2","Trojan","取消创建"]});
    if (missing.length) return {status:"awaiting_target",form:{questions:missing}};
    if (connection) {
      const [rows,status,settings]=await Promise.all([binding.accounts(api),api("get_server_status",{}),api("get_settings",{})]);
      const target=scope([],[],status,req.region,connection);
      const dialog=catalog.protocolMenu(req);
      const hasCert=Boolean(settings.webCertFile && settings.webKeyFile);
      dialog.profiles=dialog.profiles.filter(p=>hasCert || catalog.profiles[p.key].security!=="tls");
      check(dialog.profiles.length,"所选组合需要在该面板上配置 TLS 证书");
      const ws=dialog.profiles.find(p=>p.key==="vless-ws-tls");
      if(ws) {
        ws.title="使用现有"+(connection.ipCertificate?"IP":"域名")+"证书";
        dialog.profiles=[ws,...dialog.profiles.filter(p=>p!==ws)];
      }
      dialog.recommendedProfile=dialog.profiles[0].key;
      return local("offer",{request:{...req,connection:connection.name},rows,panel:status.panelGuid,target:target.guid,replaces,dialog});
    }
    const [rows,nodes,inventory,status]=await Promise.all([binding.accounts(api),api("list_nodes",{}),
      api("list_inbounds",{view:"slim"}),api("get_server_status",{})]);
    const target=scope(list(nodes),list(inventory),status,req.region);
    const dialog=catalog.protocolMenu(req,target.rows);
    return local("offer",{request:req,rows,panel:status.panelGuid,target:target.guid,replaces,dialog});
  }
  if (request.mode==="confirm") {
    check(Object.keys(request).every(k=>["mode","menuId","choice","profileChoice","responses","cardReply"].includes(k)), "确认时使用原卡片与用户的选择");
    if (request.cardReply!==undefined) check(typeof request.cardReply==="string" &&
      request.responses===undefined && request.choice===undefined && request.profileChoice===undefined,
      "请使用选择卡实际发送的完整回复");
    if (request.responses!==undefined) check(request.menuId && request.choice===undefined && request.profileChoice===undefined,
      "点选回执需要原卡片标识和实际提交的答案");
    const picked=await local("pick",{menuId:request.menuId,choice:request.choice,profileChoice:request.profileChoice,
      responses:request.responses,cardReply:request.cardReply});
    const {connection:boundName,...savedRequest}=picked.request||{};
    if (picked.status==="picked" || picked.status==="refresh_requested")
      check(boundName===connection?.name,"请通过原卡绑定的面板连接继续");
    if (picked.status==="refresh_requested") {
      const {custom,...prior}=savedRequest;
      return run({...prior,mode:custom?"custom_clients":"create"},api,local,picked.menuId,connection);
    }
    if (picked.status!=="picked") return picked;
    if (picked.request.custom) {
      const [where,detail]=await Promise.all([customTarget(picked.request.nodeId,api),
        picked.number ? api("get_client",{email:picked.email}) : null]);
      const a=picked.number?binding.subject(detail,picked.email):null;
      if (a && Object.hasOwn(catalog.profiles,picked.request.profile)) {
        try { binding.compatible(catalog.profiles[picked.request.profile],a); }
        catch(error) {
          if (!(request.responses || request.cardReply) || error.code!=="CLIENT_INCOMPATIBLE") throw error;
          return local("reselect_client",{menuId:picked.menuId,notice:error.message});
        }
      }
      await local("lock_choice",{...where,menuId:picked.menuId,number:picked.number,profile:picked.request.profile,
        account:a?{id:a.id,email:a.email,subId:a.subId,createdAt:a.createdAt}:null});
      await local("finish_choice",{menuId:picked.menuId});
      return {status:"client_selected",menuId:picked.menuId,clientMode:a?"existing":"new",client:picked.email,
        clientId:a?.id,request:picked.request};
    }
    let result;
    try { result=await runCore({...createRequest(savedRequest,connection),mode:"create"},api,local,picked,connection); }
    catch(error) {
      if (!(request.responses || request.cardReply) || error.code!=="CLIENT_INCOMPATIBLE") throw error;
      return local("reselect_client",{menuId:picked.menuId,notice:error.message});
    }
    await local("finish_choice",{menuId:picked.menuId});
    return result;
  }
  return runCore(request,api,local,undefined,connection);
}

async function runCore(request,api,local,picked,connection) {
  const {region,mode,inboundId}=request;
  const p=catalog.profiles[request.profile || "hy2"];
  const create=mode==="create", reveal=create || mode==="deliver";
  check(!create || picked?.status==="picked", "创建前需要选择客户端");
  const reuse=create && picked.number>0;
  check(p && validRegion(region,connection) && ["create","verify","benchmark","deliver"].includes(mode),"未知地区、快速操作或协议组合");
  check(Object.keys(request).every(k=>["region","mode","profile","inboundId","timeZone","slot","email"].includes(k)),"自定义创建参数需按节点说明处理");
  check(create ? inboundId===undefined && !request.email : Number.isInteger(inboundId) && inboundId>0,"复验或重发需指定入站 ID");
  check(request.slot===undefined || (create && /^[a-z0-9_-]{1,28}$/i.test(request.slot)),"批量创建序号无效");
  const started=Date.now(),timing={};
  const [nodes,inventory,status,central,identity,original]=await Promise.all([
    connection?[]:api("list_nodes",{}),api("list_inbounds",{view:"slim"}),api("get_server_status",{}),api("get_settings",{}),
    create || mode==="benchmark" ? local("prepare",{region,create,profile:p.key,code:p.code,slot:request.slot?"/"+request.slot:"",
      timeZone:request.timeZone || "Asia/Shanghai",operation:picked?.menuId}) : {},
    reuse ? api("get_client",{email:picked.email}) : null]);
  const all=list(inventory), target=scope(list(nodes),all,status,region,connection);
  const tagged=create && (reuse || Boolean(connection));
  const operationTag=tagged ? "client-node-"+picked.menuId : "";
  const hasTag=r=>r.tag===operationTag || (target.id && r.tag==="n"+target.id+"-"+operationTag);
  let reserved=Boolean(identity?.claimed);
  // A new disabled remote inbound has a nodeId immediately. Its origin GUID arrives after remote sync.
  const owned=r=>(r.nodeId||0)===target.id && (sameGuid(r.originNodeGuid,target.guid) ||
    (connection && !r.nodeId && !r.originNodeGuid) ||
    (reuse && reserved && target.id>0 && !r.originNodeGuid && hasTag(r)));
  check(target.host && (connection || target.rows.length) && all.every(r=>(r.nodeId||0)!==target.id||owned(r)),"目标实例的入站归属或公网入口不完整");
  const subs=publication(central,all,status);
  if(connection && !central.subDomain && !central.webDomain) subs.fallbackHost=connection.host;
  let row,email,expected,wrote=false,reconciled=false,accountState;
  if(create) {
    email=reuse ? picked.email : identity.email;
    let account;
    if (reuse) {
      account=binding.subject(original,email);
      binding.compatible(p,account);
      await binding.ensureInterfaces(p,api);
    }
    await local("lock_choice",{menuId:picked.menuId,number:picked.number,profile:p.key,panel:status.panelGuid,target:target.guid,
      account:reuse ? {id:account.id,email,createdAt:account.createdAt,subId:account.subId} : null});
    const prior=all.filter(r=>tagged ? hasTag(r) : clients(r).some(c=>c.email===email));
    check(prior.length<=1 && (!prior.length||owned(prior[0])),"本次客户端身份与已有入站归属冲突");
    row=prior[0];
    check(row || !identity.claimed,"上次创建请求已提交，当前清单尚未查到；请按本次客户端标识回读");
  } else {
    row=target.rows.find(r=>r.id===inboundId);
    check(row && catalog.matches(row,p),"指定入站与目标地区或协议组合不匹配");
    const choices=clients(row).filter(c=>c.enable!==false && (!request.email || c.email===request.email));
    check(choices.length===1,"请指定要交付的唯一客户端");
    email=choices[0].email;
  }
  timing.inventoryMs=Date.now()-started;
  if (!row || mode==="benchmark") {
    const begin=Date.now();
    const [material,port]=await Promise.all([materialFor(p,target,central,api,create),
      availablePort(target,p,[target.webPort,central.webPort,central.subPort,...all.filter(r=>!owned(r)).map(r=>r.port)],api)]);
    const name=pickName(identity.date,region,all,identity.localNames||[],p.code);
    await local("preflight",{host:target.host,webPort:target.webPort||central.webPort,sni:material.sni,
      pair:create && p.security==="reality"?material.reality:undefined,claim:create?identity.key:null});
    timing.preflightMs=Date.now()-begin;
    if(create) {
      reserved=true;
      const saving=Date.now();
      expected={...(target.id?{nodeId:target.id}:{}),port,remark:name,enable:true,listen:"",expiryTime:0,total:0,trafficReset:"never",
        shareAddrStrategy:"node",sniffing:{enabled:false},...catalog.build(p.key,identity,material)};
      if (tagged) expected.tag=operationTag;
      if (reuse) {
        expected.enable=false;
        expected.settings.clients=[];
      }
      let reason="面板未返回入站 ID";
      try {
        const saved=await api("save_inbound",{inbound:expected});
        if (Number.isInteger(saved?.id) && saved.id>0) row={id:saved.id,port,remark:name};
      } catch(error) {reason=error.message;}
      if(!row) {
        reconciled=true;
        const fresh=list(await api("list_inbounds",{view:"slim"}));
        const hits=fresh.filter(r=>owned(r)&&r.port===port&&r.remark===name&&(tagged ? hasTag(r) : clients(r).some(c=>c.email===email)));
        check(hits.length===1,reason+"；回读未确认。按客户端 "+email+" 核对，勿重复提交");
        row=hits[0];
      }
      wrote=true;
      timing.saveAndReconcileMs=Date.now()-saving;
    }
  }
  const reading=Date.now(),receipt="入站 ID "+row.id;
  const sameOwner=r=>owned(r)||(!target.id&&!r.nodeId&&!r.originNodeGuid);
  async function readShell() {
    const r=await api("get_inbound",{inbound_id:row.id});
    check(r?.id===row.id && sameOwner(r) && hasTag(r) && catalog.matches({...r,enable:true},p) &&
      r.port===row.port && r.remark===row.remark, "新入站的标识、归属或配置不符");
    if (expected) {
      const {clients:ignored,...rest}=expected.settings;
      check(catalog.contains(obj(r.settings),rest) && catalog.contains(obj(r.streamSettings),expected.streamSettings),
        "新入站参数与本次计划不符");
    }
    return r;
  }
  let current,links,clientStatus;
  function receiptInfo(inbound) {
    return {name:inbound.remark,id:inbound.id,port:inbound.port,region,account:email,clientStatus,created:create,
      protocol:catalog.protocolMenu({profile:p.key}).profiles[0].combination};
  }
  try {
    if (reuse) {
      const bound=await binding.finishBinding({id:row.id,p,before:original,api,readRow:readShell,getClients:clients,
        jobId:picked.jobId,rememberJob:jobId=>local("binding_job",{menuId:picked.menuId,jobId})});
      accountState=bound.detail;
      current=bound.row;
      clientStatus=binding.accountStatus(accountState.client,accountState.usedTraffic || 0);
      if (clientStatus!=="可用") {
        const delivery=await local("inactive_delivery",{subscriptions:subs,subId:accountState.client.subId,receipt:receiptInfo(current)});
        return {id:row.id,name:current.remark,profile:p.key,port:current.port,wrote,reconciled,readback:true,
          clientMode:"existing",client:email,attachedInbounds:accountState.inboundIds.length,clientStatus,...delivery};
      }
      links=await api("get_client_links",{email});
    } else {
      [current,links]=await Promise.all([api("get_inbound",{inbound_id:row.id}),api("get_client_links",{email})]);
    }
  }
  catch(error) {throw new Error(receipt+"，回读失败。"+error.message);}
  const entry=clients(current||{}).find(c=>c.email===email&&c.enable);
  check(current?.id===row.id && (owned(current)||(!target.id&&!current.nodeId&&!current.originNodeGuid)) && catalog.matches(current,p) &&
    current.port===row.port && current.remark===row.remark && entry,receipt+"，回读的归属、配置或客户端身份不一致");
  if(wrote && !reuse) {
    check(clients(current).length===1 && catalog.contains(entry,expected.settings.clients[0]) && current.total===0 && current.expiryTime===0,
      receipt+"，客户端身份或额度与计划不一致");
    check(catalog.contains(obj(current.settings),expected.settings) && catalog.contains(obj(current.streamSettings),expected.streamSettings),
      receipt+"，回读的入站参数与创建计划不一致");
  }
  const expect=catalog.expectation(current,entry,p);
  const hosts=[target.host];
  if(connection) hosts.push(status.publicIP?.ipv4,status.publicIP?.ipv6);
  if(!target.id) hosts.push(...certificateNames(target.rows,central.webCertFile,central.webKeyFile),central.webDomain);
  if(p.security==="tls" && expect.sni) hosts.push(expect.sni);
  timing.readbackMs=Date.now()-reading;
  let proof;
  try { proof=await local("deliver",{links:list(links),name:current.remark,region,hosts:hosts.filter(Boolean),expected:expect,
    subscriptions:subs,subId:entry.subId,publish:create,reveal,...(reveal?{receipt:receiptInfo(current)}:{})}); }
  catch(error) {throw new Error(receipt+" 已回读。"+error.message);}
  const result={id:current.id,name:current.remark,profile:p.key,port:current.port,wrote,reconciled,readback:true,...proof,
    timing:{...timing,totalMs:Date.now()-started}};
  if (create) Object.assign(result,{clientMode:reuse?"existing":"new",client:email,clientStatus:clientStatus||"可用",
    attachedInbounds:reuse?accountState.inboundIds.length:1,totalGB:entry.totalGB,expiryTime:entry.expiryTime});
  if(!reveal) delete result.uri;
  return result;
}

// Panel payloads and raw core logs never enter progress output. Only known diagnostic classes or status codes escape.
function problem(raw) {
  const s = String(typeof raw === "string" ? raw : JSON.stringify(raw) || "");
  const http = s.match(/(?:HTTP(?:\/[\d.]+)?(?:\s+status)?|status(?:\s+code)?)\D{0,8}([45]\d\d)\b/i);
  const words = [/timed?\s*out|timeout|deadline|超时/i,/unauthori[sz]ed|forbidden|权限/i,/already exists|duplicate|冲突|已存在/i,/refused|拒绝连接/i,/certificat|x509/i,/missing.+?tool|not a function/i];
  const label = ["请求超时","授权失败","名称、身份或端口冲突","连接被拒绝","证书校验失败","工具不可用"][words.findIndex(r => r.test(s))];
  return [http && "HTTP " + http[1],label].filter(Boolean).join("，") || "接口未返回预期的成功响应";
}

function panelApi(call,unpack) {
  return async function api(name, args) {
    let raw;
    try {
      raw = await call(name,args);
      if(name==="call_api" && args.path==="/xray/testOutbound" && args.form?.mode==="tcp") {
        check(!raw?.isError,"MCP error");
        let v=raw.structuredContent && Object.keys(raw.structuredContent).length ? raw.structuredContent : raw.content?.[0]?.text;
        for(let i=0;i<8;i++) {
          if(typeof v==="string"){ v=JSON.parse(v); continue; }
          if(v?.success===true && Object.hasOwn(v,"obj")){v=v.obj;continue;}
          break;
        }
        const port=JSON.parse(args.form.outbound).settings.vnext[0].port;
        const endpoint=v?.endpoints?.find(e=>e.address==="127.0.0.1:"+port);
        check(v?.tag==="port-check" && v?.mode==="tcp" && endpoint,"unexpected port probe");
        return {refused:endpoint.success===false && /connection refused|actively refused|econnrefused/i.test(endpoint.error),
          connected:endpoint.success===true};
      }
      const data = unpack(raw);
      check(typeof data !== "string" || (name === "get_client_links" && /^(hysteria2|hy2|vmess|vless|ss|trojan):\/\//i.test(data)), "unexpected response");
      return data;
    } catch (e) { throw new Error(name + "：" + problem(raw || e.message)); }
  };
}

async function execute(boot, tools, unpack, request) {
  const api=panelApi((name,args)=>tools["mcp__3x_ui__"+name](args),unpack);
  async function local(action, payload) {
    const input = {...payload, action, workspace:boot.workspace, client:boot.client,xray:boot.xray,styledCards:true};
    const js = "{ const cp = await import('node:child_process'); const data = " + JSON.stringify(input) +
      "; const meta = nodeRepl.requestMeta['x-codex-turn-metadata']; data.turnKey = meta?.turn_id || null; data.threadKey = meta?.thread_id || nodeRepl.requestMeta.threadId;" +
      "if(data.pair){const c=await import('node:crypto');const der=Buffer.concat([Buffer.from('302e020100300506032b656e04220420','hex'),Buffer.from(data.pair.privateKey,'base64url')]);" +
      "const pub=c.createPublicKey(c.createPrivateKey({key:der,format:'der',type:'pkcs8'})).export({format:'der',type:'spki'}).subarray(-32).toString('base64url');" +
      "if(pub!==data.pair.publicKey)throw Error('X25519 pair mismatch');delete data.pair;}" +
      "const p=cp.spawnSync('python',['-B','-X','utf8'," + JSON.stringify(boot.helper) +
      "],{input:JSON.stringify(data),encoding:'utf8',windowsHide:true,timeout:44000});" +
      "nodeRepl.write(p.status===0?p.stdout.trim():JSON.stringify({error:'本机 Python 运行失败',exit:p.status})); }";
    let body;
    try {
      const invocation={code:js,title:{
        offer:"整理协议和客户端卡片",pick:"读取已提交的选择",reselect_client:"更新客户端选项",lock_choice:"核对客户端身份",binding_job:"记录面板绑定进度",finish_choice:"记录绑定结果",
        prepare:"准备节点参数",preflight:"校验创建参数",inactive_delivery:"整理原订阅",deliver:"验证节点和出口"}[action],timeout_ms:47000};
      let raw=await tools.mcp__node_repl__js(invocation);
      if (raw?.content?.some(b=>b.type==="text" && /^Kernel state was reset.*This code was not executed\./i.test(b.text))) {
        raw=await tools.mcp__node_repl__js(invocation);
      }
      body = unpack(raw);
    } catch (e) { throw new Error("本机 " + action + "：" + problem(e.message)); }
    check(body && typeof body === "object" && !Array.isArray(body), "本机工具返回格式异常");
    check(!body.error, "本机 " + action + "：" + (body.error || "") + (Number.isInteger(body.exit) ? " (" + body.exit + ")" : ""));
    return body;
  }
  return run(request, api, local);
}

module.exports = {execute, run, choosePort, panelApi};
