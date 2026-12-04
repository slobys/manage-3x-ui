"use strict";
const {createHash}=require("node:crypto");
const {domainToASCII}=require("node:url");
const {isDeepStrictEqual}=require("node:util");
const {accounts}=require("./client_binding.cjs");
const {snapshot}=require("./panel.cjs");
const {routes}=require("./node_routes.cjs");

const names={vless:"VLESS",vmess:"VMess",trojan:"Trojan",shadowsocks:"Shadowsocks",hysteria:"Hysteria 2"};
const requireValue=(ok,message)=>{if(!ok) throw new Error(message);};

async function inventory(api) {
  const [live, listed, assigned]=await Promise.all([
    api("get_xray_config",{kind:"running"}),api("list_inbounds",{view:"slim"}),accounts(api,{withBindings:true})
  ]);
  const rows=Array.isArray(listed)?listed:Array.isArray(listed?.items)?listed.items:listed?.id?[listed]:[];
  requireValue(Array.isArray(live?.inbounds) && Array.isArray(live?.outbounds), "面板未返回可用的运行中入站和出口");
  const active=new Set(live.inbounds.map(row=>row.tag));
  const inbounds=rows.filter(row=>row.enable && Object.hasOwn(names,row.protocol) && active.has(row.tag))
    .map(row=>({id:row.id,tag:row.tag,label:names[row.protocol]+" · "+row.port})).sort((a,b)=>a.id-b.id);
  const ids=new Set(inbounds.map(row=>row.id));
  const clients=assigned.filter(row=>row.status==="可用").map(row=>({
    id:row.accountId,label:row.email,inbounds:row.inboundIds.filter(id=>ids.has(id)).sort((a,b)=>a-b)
  })).filter(row=>Number.isSafeInteger(row.id)&&row.id>0&&row.inbounds.length);
  const outbounds=live.outbounds.filter(row=>typeof row.tag==="string" && row.tag && row.protocol!=="blackhole")
    .map(row=>({tag:row.tag,label:row.protocol==="freedom" && row.tag==="direct"?"直连 · direct":row.tag}));
  requireValue(inbounds.length && outbounds.length && new Set(outbounds.map(row=>row.tag)).size===outbounds.length,
    "面板缺少运行中的节点或唯一的出口");
  return {inbounds,clients,outbounds};
}

async function offer(api, io, name, thread) {
  requireValue(thread,"请在当前聊天发出 3X-UI 分流表单");
  const data=await inventory(api);
  const state=await api("get_server_status",{});
  requireValue(state.panelGuid,"无法核对 3X-UI 面板的身份");
  return io.call("xray_route_form",{thread,name,data,panel:state.panelGuid});
}

function request(fields, data) {
  const {mode,domains,match,user,inbounds:chosen,destination}=fields;
  const list=Array.isArray(chosen)&&chosen.every(id=>Number.isSafeInteger(id)&&id>0);
  requireValue(["domain","user"].includes(mode)&&list&&(user===null||Number.isSafeInteger(user))&&
    Number.isSafeInteger(destination?.index)&&Object.keys(destination).length===1,
    "请从原表单选择节点、用户和已有出口");
  const owner=data.clients.find(row=>row.id===user);
  requireValue(user===null?mode==="domain":owner,"请从当前表单选择用户");
  const available=data.inbounds.filter(row=>!owner||owner.inbounds.includes(row.id));
  const picked=available.filter(row=>!chosen.length||chosen.includes(row.id));
  requireValue(picked.length && chosen.every(id=>picked.some(row=>row.id===id)),"所选节点已变化，请重新打开表单");
  const outbound=data.outbounds[destination.index];
  requireValue(outbound,"所选出口已变化，请重新打开表单");
  const rule={type:"field",outboundTag:outbound.tag};
  if (chosen.length) rule.inboundTag=picked.map(row=>row.tag);
  if (owner) rule.user=[owner.label];
  let condition=owner?.label||"", sampleDomain="www.cloudflare.com";
  if(mode==="domain") {
    requireValue(Array.isArray(domains)&&domains.length>0&&domains.length<=30&&
      domains.every(domain=>typeof domain==="string")&&["exact","suffix"].includes(match),"请填写网站域名");
    const clean=[...new Set(domains.map(domain=>domainToASCII(domain)))].sort();
    requireValue(clean.every(host=>host.length<=253&&host.includes(".")&&/[a-z]/.test(host.split(".").at(-1))&&
      host.split(".").every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))),"域名格式不正确");
    rule.domain=clean.map(domain=>(match==="suffix"?"domain:":"full:")+domain);
    condition=clean.join("、")+(match==="suffix"?"（含子域名）":"")+(owner?" · "+owner.label:"");
    sampleDomain=clean[0];
  }
  const sample={domain:sampleDomain,port:"443",network:"tcp",inboundTag:picked[0].tag};
  if(owner) sample.email=owner.label;
  const samples=[{form:sample,expectedOutbound:outbound.tag}];
  const outside=mode==="domain"?{...sample,domain:"route-control.invalid"}:
    data.clients.filter(row=>row.id!==owner.id).flatMap(row=>data.inbounds
      .filter(inbound=>row.inbounds.includes(inbound.id)).map(inbound=>({...sample,email:row.label,inboundTag:inbound.tag})))[0];
  if(outside && (outside.domain!==sampleDomain || outside.email!==sample.email)) samples.push({form:outside,control:true});
  return {rule,samples,condition,picked,owner};
}

async function submit(api, io, original) {
  const {fields,binding}=original;
  const id=createHash("sha256").update(JSON.stringify([original.token,fields])).digest("hex").slice(0,32);
  const held=await io.call("reserve",{menuId:id});
  if(held.cached) return held.cached;
  const [data,state,baseline]=await Promise.all([inventory(api),api("get_server_status",{}),
    api("get_xray_config",{kind:"template"})]);
  requireValue(state.panelGuid===binding.panel && isDeepStrictEqual(data,binding.data),
    "面板、用户、节点或出口已变化，请重新打开分流表单");
  const {rule,samples,condition,picked,owner}=request(fields,data);
  const expectedTemplate=snapshot(baseline);
  const rules=expectedTemplate.xraySetting.routing?.rules || [];
  const allowed=new Set(["type","ruleTag","outboundTag","balancerTag","user","inboundTag"]);
  const boundary=rules.findIndex(row=>row.network==="tcp,udp" && Object.keys(row).every(key=>allowed.has(key)||key==="network") ||
    fields.mode==="domain" && row.user && Object.keys(row).every(key=>allowed.has(key)));
  const result=await routes({mode:"route_apply",before:boundary<0?rules.length+1:boundary+1,
    rules:[rule],samples,expectedTemplate},api);
  if(!result.persisted || !result.runtimeMatched) return result;
  const model={panel:"3X-UI",configVerified:true,byDomain:fields.mode==="domain",condition,
    inbounds:picked.map(row=>row.label).join("、"),outbound:rule.outboundTag,
    order:"第 "+(result.inserted?.[0] || result.kept?.[0])+" 条",target:{node:picked[0].label,user:owner?.label,
      verified:false,routeCheck:result.samples?.[0]?.passed}};
  const receiptPath=await io.call("xray_route_result",{id,model});
  const receipt={...result,receiptPath,visualPath:receiptPath};
  await io.call("remember_receipt",receipt);
  return receipt;
}

module.exports={offer,submit,request};
