"use strict";

const {spawn} = require("node:child_process");
const crypto = require("node:crypto");
const path = require("node:path");
const {createInterface} = require("node:readline");
const {panelApi,run} = require("./fast_hy2.cjs");
const {unpack} = require("./panel.cjs");
const {routes} = require("./node_routes.cjs");
const routeCards = require("./xray_route_cards.cjs");
const runtime = require("./runtime.cjs");

// One stdio worker owns the credential and the MCP session for this invocation.
function worker(cwd) {
  const child=spawn(runtime.python(),
    ["-B","-X","utf8",path.join(__dirname,"named_nodes.py")],{cwd,stdio:["pipe","pipe","ignore"],windowsHide:true});
  const pending=new Map();
  let seq=0,closed=false;
  const fail=()=>{
    closed=true;
    for(const {reject} of pending.values()) reject(new Error("本机 3X-UI 工具进程已断开"));
    pending.clear();
  };
  child.on("error",fail);child.on("close",fail);child.stdin.on("error",fail);
  createInterface({input:child.stdout}).on("line",line=>{
    let msg;
    try {msg=JSON.parse(line);} catch {fail();child.kill();return;}
    const call=pending.get(msg.id);
    if(!call) return;
    pending.delete(msg.id);
    if(msg.error) call.reject(new Error(msg.error)); else call.resolve(msg.value);
  });
  function call(action,data) {
    return new Promise((resolve,reject)=>{
      if(closed) return reject(new Error("本机 3X-UI 工具进程未运行"));
      const id=++seq;
      pending.set(id,{resolve,reject});
      child.stdin.write(JSON.stringify({id,action,data})+"\n");
    });
  }
  return {call,close:()=>child.stdin.end()};
}

function checkPair(pair) {
  const der=Buffer.concat([Buffer.from("302e020100300506032b656e04220420","hex"),Buffer.from(pair.privateKey,"base64url")]);
  const key=crypto.createPublicKey(crypto.createPrivateKey({key:der,format:"der",type:"pkcs8"}));
  if(key.export({format:"der",type:"spki"}).subarray(-32).toString("base64url")!==pair.publicKey)
    throw new Error("面板生成的 REALITY 密钥对不匹配");
}

function publicResult(result,plain=false) {
  const {uri,subscriptions,...out}=result;
  if(subscriptions) {
    out.subscriptions=Object.fromEntries(Object.entries(subscriptions).map(([k,{url,...state}])=>[k,state]));
    // Only the private copy card contains the live URLs.
    if(uri && !out.receiptPath) out.receiptFallback=true;
    if(plain) out.links={node:uri || null,sub:subscriptions.sub?.url || null,clash:subscriptions.clash?.url || null};
  }
  return out;
}

async function execute(input,context,transport=worker) {
  const {connection:requested,format,...req}=input;
  if(format!==undefined && !["card","text"].includes(format)) throw new Error("请选择卡片或纯文本回执");
  if(!["create","confirm","list_clients","verify","benchmark","deliver","receipt_text","status","routes","route_preview","route_apply",
    "route_form","route_submit"].includes(req.mode))
    throw new Error("未知的面板快速操作");
  const io=transport(context.workspace || process.cwd()), started=Date.now();
  const local=async(action,payload)=>{
    const data={...payload,action,styledCards:true,threadKey:context.threadKey,turnKey:context.turnKey};
    if(data.pair) {checkPair(data.pair);delete data.pair;}
    const result=await io.call("local",data);
    if(result.error) throw new Error(result.error);
    return result;
  };
  try {
    let name=requested;
    if(req.mode==="receipt_text") return await io.call("receipt_text",{id:req.id,threadKey:context.threadKey});
    let routeSubmission;
    if(req.mode==="route_submit") {
      routeSubmission=await io.call("xray_route_open",{wire:req.cardReply,thread:context.threadKey});
      if(name && name!==routeSubmission.binding.name) throw new Error("请通过原表单绑定的面板继续");
      name=routeSubmission.binding.name;
    }
    if(req.mode==="confirm") {
      const route=await local("route",{cardReply:req.cardReply,menuId:req.menuId});
      if(name && name!==(route.connection || "3x-ui")) throw new Error("请通过原选择卡绑定的面板连接继续");
      name=route.connection;
      const held=await io.call("reserve",{menuId:route.menuId});
      if(route.oldReceipt || held?.cached) {
        const picked=await local("pick",req);
        if(picked.status!=="picked") return publicResult(picked);
        const original=held?.cached || await io.call("old_receipt",{menuId:route.menuId});
        return {...publicResult(original,format==="text"),wrote:false,replayed:true,elapsedMs:Date.now()-started};
      }
    }
    const useDirectory=!name;
    name??="3x-ui";
    if(typeof name!=="string" || !/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(name))
      throw new Error("请选择已登记的 3X-UI MCP 连接名");
    const connection={name};
    let opening;
    const api=panelApi(async(tool,args)=>{
      opening??=io.call("open",{name}).then(meta=>Object.assign(connection,meta));
      await opening;
      return io.call("rpc",{name:tool,arguments:args});
    },unpack);
    if(req.mode==="status") {
      const {xray}=await api("get_server_status",{});
      return {connection:name,xrayState:xray.state,xrayVersion:xray.version,elapsedMs:Date.now()-started};
    }
    if(["routes","route_preview","route_apply"].includes(req.mode)) {
      const result=await routes(req,api);
      return {...result,elapsedMs:Date.now()-started};
    }
    if(req.mode==="route_form") return routeCards.offer(api,io,name,context.threadKey);
    if(req.mode==="route_submit") return routeCards.submit(api,io,routeSubmission);
    const result=await run(req,api,local,undefined,useDirectory?undefined:connection);
    if(req.mode==="confirm" && (result.receiptPath || result.fallbackId))
      await io.call("remember_receipt",result);
    return {...publicResult(result,format==="text"),elapsedMs:Date.now()-started};
  } finally {io.close();}
}

function inChat(host, request) {
  const meta=host.requestMeta["x-codex-turn-metadata"] || {};
  return execute(request,{workspace:host.cwd,threadKey:meta.thread_id || host.requestMeta.threadId,turnKey:meta.turn_id});
}

module.exports={execute,inChat};
if(require.main===module) {
  (async()=>{
    let input="";
    process.stdin.setEncoding("utf8");
    for await(const chunk of process.stdin) input+=chunk;
    const {request,...context}=JSON.parse(input.replace(/^\uFEFF/,""));
    console.log(JSON.stringify(await execute(request,context)));
  })().catch(e=>{console.log(JSON.stringify({error:e.message}));process.exitCode=1;});
}
