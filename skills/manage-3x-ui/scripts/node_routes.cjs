"use strict";
const {isDeepStrictEqual}=require("node:util");
const {planInsert,snapshot}=require("./panel.cjs");

const tags=list=>(list||[]).map(v=>v?.tag).filter(v=>typeof v==="string" && v);
const check=(ok,message)=>{if(!ok) throw new Error(message);};
const call=(api,path,form)=>api("call_api",{method:"POST",path,form});

function cleanRules(rules) {
  const keys=["ruleTag","inboundTag","user","domain","ip","port","protocol","network","outboundTag","balancerTag"];
  return rules.map((rule,index)=>({position:index+1,...Object.fromEntries(keys.filter(k=>k in rule).map(k=>[k,rule[k]]))}));
}

async function sample(api,spec) {
  const allowed=["domain","ip","port","network","inboundTag","email","protocol","sourceIP","sourcePort"];
  check(spec.form && Object.keys(spec.form).every(k=>allowed.includes(k) && typeof spec.form[k]==="string"),
    "请使用该实例的 routeTest 字符串参数");
  const v=await call(api,"/xray/routeTest",spec.form);
  check(typeof v?.matched==="boolean","核心未返回选路结果");
  return {matched:v.matched,outboundTag:v.outboundTag || ""};
}

async function validateGeo(api,rules) {
  const work=[];
  for(const [kind,prefix] of [["domain","geosite:"],["ip","geoip:"]]) {
    const tokens=[...new Set(rules.flatMap(r=>Array.isArray(r[kind])?r[kind]:[]).filter(v=>typeof v==="string" && v.startsWith(prefix)))];
    if(tokens.length) work.push(call(api,"/xray/geodata/validate",{kind,tokens:tokens.join(",")}).then(issues=>{
      check(Array.isArray(issues) && !issues.length,"目标实例未通过 "+kind+" 地理数据校验");
    }));
  }
  await Promise.all(work);
}

async function routes(request,api) {
  const template=()=>api("get_xray_config",{kind:"template"});
  const running=()=>api("get_xray_config",{kind:"running"});
  const [first,runtime]=await Promise.all([template(),running()]);
  check(Array.isArray(runtime?.outbounds) && Array.isArray(runtime?.inbounds),"目标实例未返回运行中配置");
  if(request.expectedTemplate && !isDeepStrictEqual(snapshot(first),request.expectedTemplate))
    return {status:"stale",reason:"读取后模板已变化，请重新打开分流表单",wrote:false};
  const cfg=snapshot(first).xraySetting, existing=cfg.routing?.rules || [];
  const outboundTags=tags(runtime.outbounds), inboundTags=tags(runtime.inbounds);
  if(request.mode==="routes") return {outboundTags,inboundTags,balancerTags:tags(cfg.routing?.balancers),rules:cleanRules(existing)};
  const samples=request.samples || [];
  check(Array.isArray(samples),"选路样本格式无效");
  const change={before:request.before??existing.length+1,rules:request.rules,
    runtimeOutboundTags:outboundTags,runtimeInboundTags:inboundTags};
  const initial=planInsert(first,first,change);
  if(!["ready","unchanged"].includes(initial.status)) return initial;
  const [baseline]=await Promise.all([Promise.all(samples.map(s=>sample(api,s))),validateGeo(api,change.rules)]);
  const {payload:ignored,...summary}=initial;
  if(request.mode==="route_preview") return {...summary,baseline,wrote:false};
  let intended,wrote=false,writeError;
  if(initial.status==="ready") {
    const fresh=await template(), plan=planInsert(first,fresh,change);
    if(plan.status!=="ready") return {status:plan.status,reason:plan.reason,wrote:false};
    intended=plan.payload;
    try {await api("update_xray_template",intended);wrote=true;} catch(e) {writeError=e;}
  }
  const [after,live,status,observed]=await Promise.all([template(),running(),api("get_server_status",{}),Promise.all(samples.map(s=>sample(api,s)))]);
  const afterConfig=snapshot(after);
  const persisted=intended?isDeepStrictEqual(afterConfig.xraySetting,intended.xray_setting) &&
    afterConfig.outboundTestUrl===intended.outbound_test_url:isDeepStrictEqual(afterConfig.xraySetting,cfg);
  const sameRule=(a,b)=>isDeepStrictEqual(a,b);
  const activeRules=live?.routing?.rules || [];
  const runtimeMatched=change.rules.every(r=>activeRules.some(active=>sameRule(active,r)));
  const checks=observed.map((v,i)=>({...v,passed:samples[i].control===true?isDeepStrictEqual(v,baseline[i]):
    (typeof samples[i].expectedOutbound==="string"?v.matched && v.outboundTag===samples[i].expectedOutbound:null)}));
  return {...summary,status:persisted?(initial.status==="ready"?"applied":"unchanged"):"unconfirmed",wrote,
    reconciled:Boolean(writeError && persisted),...(writeError && !persisted?{diagnostic:writeError.message}:{}),
    persisted,runtimeMatched,xrayState:status.xray?.state,samples:checks};
}

module.exports={routes};
