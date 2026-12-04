"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const {run} = require("../scripts/fast_hy2.cjs");
const {build,profiles} = require("../scripts/node_profiles.cjs");
const {accounts,compatible} = require("../scripts/client_binding.cjs");
const runtime = require("../scripts/runtime.cjs");
const {spawnSync} = require("node:child_process");
const {mkdtempSync,existsSync,rmSync,rmdirSync} = require("node:fs");
const {tmpdir} = require("node:os");
const path = require("node:path");

const cert={webCertFile:"/chain",webKeyFile:"/key"};
const template={sni:"node.example",cert,reality:{target:"cover.example:443",serverNames:["cover.example"],privateKey:"fixture",publicKey:"public"}};
const random={email:"generated",id:"new-uuid",auth:"new-password",subId:"new-sub",date:"261202120000",pathKey:"abcd",
  key:"operation",shortId:"1234567890abcdef",serverPassword:"server-key",obfsPassword:"obfs"};
const mid="a".repeat(32);

function cardBridge(t,currentTurn=()=>"same-turn") {
  const workspace=mkdtempSync(path.join(tmpdir(),"3x-card-test-"));
  t.after(()=>{
    const work=path.join(workspace,"work"), menus=path.join(work,"3x-ui-requests");
    rmSync(path.join(menus,"client-menus.sqlite3"),{force:true});
    for (const dir of [menus,work,workspace]) if (existsSync(dir)) rmdirSync(dir);
  });
  return (action,args)=>{
    const proc=spawnSync(runtime.python(),["-B","-X","utf8",path.join(__dirname,"../scripts/hy2_local.py")],{
      input:JSON.stringify({workspace,threadKey:"test-chat",turnKey:currentTurn(),...args,action}),
      encoding:"utf8",windowsHide:true});
    assert.equal(proc.status,0,proc.error?.message || proc.stderr);
    const result=JSON.parse(proc.stdout);
    if (result.error) throw Error(result.error);
    return result;
  };
}

function submitted(menu,answers,call) {
  return menu.form.questions.map((q,i)=>({questionItemId:JSON.stringify(["request_user_input_async",call,i]),
    question:q.title,answer:answers[i]}));
}

function fixture(profile,options={}) {
  const client={id:17,email:"shared",createdAt:1234,subId:"original-sub",uuid:"old-uuid",password:options.password??"",
    auth:"",flow:"",enable:options.enabled??true,totalGB:10000,expiryTime:0,limitIp:2,group:"family"};
  const ids=[3],writes=[], calls=[];
  const rows=[["hy2",3],["vless-reality",4]].map(([key,id])=>({id,port:3000+id,nodeId:3,originNodeGuid:"remote",
    remark:"old"+id,enable:true,listen:"",shareAddrStrategy:"node",...build(key,{...random,email:id===3?"shared":"other"},template)}));
  const oldRows=JSON.stringify(rows);
  let picked,claimed=false,locked=false;
  const remote={id:3,name:"US",guid:"remote",enable:true,status:"online",address:"node.example",scheme:"https",port:1234};
  const state={writes,calls,client,ids,rows,oldRows};
  async function api(name,args) {
    calls.push(name);
    if (name==="list_nodes") return [remote];
    if (name==="list_inbounds") return structuredClone(rows);
    if (name==="list_clients") return {page:1,pageSize:100,total:1,items:[{...client,inboundIds:ids}]};
    if (name==="get_server_status") return {panelGuid:"central",xray:{state:"running"}};
    if (name==="get_settings") return {subEnable:true};
    if (name==="get_openapi_spec") return {paths:{"/clients/bulkAttach":{post:{}},
      "/clients/update/{email}":{post:{}},"/nodes/webCert/{id}":{get:{}}}};
    if (name==="generate_credentials") return {privateKey:"other-private",publicKey:"other-public"};
    if (name==="get_client") return {client:structuredClone(client),inboundIds:[...ids],usedTraffic:0};
    if (name==="get_inbound") return structuredClone(rows.find(r=>r.id===args.inbound_id));
    if (name==="get_client_links") return ["private URLs for local validation"];
    if (name==="call_api" && args.method==="GET" && args.path.startsWith("/clients/bulkAttach/")) {
      assert.equal(args.path,"/clients/bulkAttach/"+state.job);
      state.polls=(state.polls||0)+1;
      if (state.interrupt) throw Error("后台查询超时");
      if (state.polls===1) return {running:true};
      state.commit();
      return {running:false,result:{attached:1}};
    }
    if (name==="call_api" && args.method==="GET") return cert;
    if (name==="save_inbound") {
      assert.equal(args.inbound.enable,false);
      assert.deepEqual(args.inbound.settings.clients,[]);
      assert.ok(locked);
      const shell={...structuredClone(args.inbound),id:5,originNodeGuid:"remote"};
      if (options.delayedOrigin) delete shell.originNodeGuid;
      if (options.prefixed) shell.tag="n3-"+shell.tag;
      rows.push(shell);
      writes.push(name);
      if (options.lostSave) throw Error("save_inbound：请求超时");
      return shell;
    }
    const shell=rows.at(-1);
    if (name==="call_api" && args.path==="/clients/bulkAttach") {
      writes.push("attach");
      assert.deepEqual(args.body,{inboundIds:[5],selection:{mode:"explicit",clientIds:[17]}});
      if (state.failAttach) throw Error("授权失败");
      assert.equal(shell.enable,false);
      const entry={email:client.email,enable:client.enable,totalGB:client.totalGB,expiryTime:0,subId:client.subId};
      if (["vless","vmess"].includes(shell.protocol)) entry.id=client.uuid;
      if (["shadowsocks","trojan"].includes(shell.protocol)) entry.password=client.password ||= "initial-password";
      if (shell.protocol==="hysteria") entry.auth=client.auth ||= "first-auth";
      state.commit=()=>{ids.push(5);shell.settings.clients.push(entry);};
      if (options.asyncJob) return {jobId:"abcd1234-0000-4000-8000-0123456789ab"};
      state.commit();
      if (options.lostAttach) throw Error("attach：请求超时");
      return {attached:1};
    }
    if (name==="call_api" && args.path==="/clients/update/shared") {
      writes.push("flow");
      assert.deepEqual(args.query,{inboundIds:"5"});
      assert.deepEqual(args.body,{flow:"xtls-rprx-vision"});
      assert.equal(shell.enable,false);
      shell.settings.clients[0].flow=args.body.flow;
      return {};
    }
    if (name==="set_inbound_enabled") {
      assert.deepEqual(args,{inbound_id:5,enabled:true});
      assert.equal(shell.settings.clients.length,1);
      writes.push("enable"); shell.enable=true;
      return {};
    }
    throw Error("unexpected: "+name);
  }
  async function local(action,data) {
    if (options.card && ["offer","pick","lock_choice","finish_choice","reselect_client"].includes(action)) {
      const result=options.card(action,data);
      if (action==="offer") state.menuId=result.menuId;
      if (action==="lock_choice") locked=result.locked;
      return result;
    }
    if (action==="offer") {
      picked=data;
      const {email,count,status,enabled}=data.rows[0];
      return {status:"awaiting_client",menuId:mid,options:[{number:1,email,count,status,enabled}],newOption:0};
    }
    if (action==="pick") {
      assert.ok(picked);
      return {status:"picked",number:1,email:"shared",menuId:mid,request:picked.request,jobId:state.job};
    }
    if (action==="prepare") {assert.equal(data.operation,state.menuId || mid);return {...random,claimed};}
    if (action==="lock_choice") {
      assert.equal(data.account.id,client.id); assert.equal(data.target,picked.target); locked=true;return {locked:true};
    }
    if (action==="preflight") {assert.equal(claimed,false);claimed=true;return {};}
    if (action==="finish_choice") return {complete:true};
    if (action==="binding_job") {state.job=data.jobId;return {saved:true};}
    if (action==="inactive_delivery") {
      assert.equal(data.subId,"original-sub");assert.equal(data.receipt.account,client.email);
      assert.equal(data.receipt.clientStatus,"已停用");
      return {verified:false,subscriptions:{}};
    }
    assert.equal(action,"deliver");
    assert.equal(data.subId,"original-sub");
    assert.equal(data.publish,true);
    return {verified:true,uri:"selected-direct",subscriptions:{sub:{url:"original-sub-url"},clash:{url:"original-clash-url"}}};
  }
  state.offer=(selection={profile})=>run({mode:"create",region:"US",...selection},api,local);
  state.submit=responses=>run({mode:"confirm",menuId:state.menuId,responses},api,local);
  state.submitCard=cardReply=>run({mode:"confirm",cardReply},api,local);
  state.confirm=()=>run({mode:"confirm",menuId:mid,choice:"1"},api,local);
  return state;
}

for (const [key,p] of Object.entries(profiles)) {
  test(key+" adds only the selected account and replays without duplicating the node",async()=>{
    const password=p.method?.startsWith("2022-") ? Buffer.alloc(p.method.includes("128")?16:32,1).toString("base64") : "old-password";
    const f=fixture(key,{password,lostSave:true,lostAttach:true,prefixed:true});
    const menu=await f.offer();
    assert.equal(menu.status,"awaiting_client");
    assert.equal(JSON.stringify(menu).includes("original-sub"),false);
    assert.deepEqual(f.writes,[]);
    assert.equal(f.calls.includes("generate_credentials"),false);
    const result=await f.confirm();
    assert.equal(result.clientMode,"existing"); assert.equal(result.client,"shared");
    assert.equal(result.subscriptions.clash.url,"original-clash-url");
    assert.equal(result.id,5); assert.equal(result.attachedInbounds,2);
    assert.equal(result.reconciled,true);
    const vision=p.protocol==="vless" && p.network==="tcp";
    const wanted=["save_inbound","attach",...(vision?["flow"]:[]),"enable"];
    assert.deepEqual(f.writes,wanted);
    const replay=await f.confirm();
    assert.equal(replay.wrote,false);
    assert.deepEqual(f.writes,wanted);
    assert.deepEqual(f.ids,[3,5]);
    assert.equal(f.client.password,password);
    assert.equal(JSON.stringify(f.rows.slice(0,2)),f.oldRows);
  });
}
test("incompatible SS 2022 fails before a shell or client is written; failed binding resumes the original shell",async()=>{
  const clash=fixture("ss-2022-aes256",{password:"ordinary-trojan-password"});
  await clash.offer();
  await assert.rejects(clash.confirm(),/原清单.*0/);
  assert.deepEqual(clash.writes,[]);
  assert.doesNotThrow(()=>compatible(profiles["ss-2022-aes128"],{password:""}));
  const f=fixture("trojan-tls"); await f.offer(); f.failAttach=true;
  await assert.rejects(f.confirm(),/入站 ID 5.*追加所选客户端失败/);
  assert.equal(f.rows[2].enable,false);
  f.failAttach=false;
  assert.equal((await f.confirm()).readback,true);
  assert.deepEqual(f.writes,["save_inbound","attach","attach","enable"]);
});
test("deliberately selecting a disabled account preserves its state and reports its binding",async()=>{
  const f=fixture("trojan-tls",{enabled:false}); await f.offer();const res=await f.confirm();
  assert.equal(f.client.enable,false); assert.equal(res.clientStatus,"已停用");assert.equal(res.verified,false);
  assert.deepEqual(f.ids,[3,5]);
});
test("a disabled remote shell can resume before its origin GUID is synced, only under the reserved tag and nodeId",async()=>{
  const f=fixture("vless-ws-tls",{delayedOrigin:true,lostSave:true,prefixed:true});
  await f.offer();
  f.failAttach=true;
  await assert.rejects(f.confirm(),/入站 ID 5.*追加所选客户端失败/);
  const shell=f.rows.at(-1);
  for (const change of [{originNodeGuid:"other-node"},{tag:"other-request"},{nodeId:2}]) {
    const snapshot={...shell};
    Object.assign(shell,change);
    await assert.rejects(f.confirm(),/归属|冲突|提交/);
    if (!Object.hasOwn(snapshot,"originNodeGuid")) delete shell.originNodeGuid;
    Object.assign(shell,snapshot);
  }
  f.failAttach=false;
  const delivered=await f.confirm();
  assert.equal(delivered.id,5);
  assert.equal(delivered.profile,"vless-ws-tls");
  assert.equal(delivered.client,"shared");
  assert.deepEqual(f.writes,["save_inbound","attach","attach","enable"]);
});
test("one native form creates the clicked nondefault profile on the clicked account, with no duplicate on replay",async t=>{
  const f=fixture(null,{card:cardBridge(t)});
  const menu=await f.offer({family:"vless",security:"reality"});
  assert.equal(menu.form.questions.length,2);
  assert.deepEqual(f.writes,[]);
  const incomplete=submitted(menu,["gRPC + REALITY","尚未选择"],"call_first");
  const missing=await f.submit(incomplete);
  assert.equal(missing.form.questions.length,1);
  assert.deepEqual(f.writes,[]);
  const final=submitted(missing,["shared（1 个节点）"],"call_second");
  const result=await f.submit(final);
  assert.equal(result.profile,"vless-grpc-reality");
  assert.equal(result.client,"shared");
  assert.equal(f.rows.at(-1).streamSettings.network,"grpc");
  assert.deepEqual(f.writes,["save_inbound","attach","enable"]);
  assert.equal((await f.submit(final)).id,result.id);
  assert.deepEqual(f.writes,["save_inbound","attach","enable"]);
  const other=fixture(null,{card:cardBridge(t)});
  const both=await other.offer({family:"trojan"});
  const created=await other.submit(submitted(both,["WS + TLS","shared（1 个节点）"],"call_both"));
  assert.equal(created.profile,"trojan-ws-tls");
  assert.equal(created.client,"shared");
});
test("two-column card confirms one user turn on the original account and replays without another write",async t=>{
  let current="offer-turn";
  const f=fixture(null,{card:cardBridge(t,()=>current)});
  const menu=await f.offer({family:"vless"});
  const text=["创建节点 · "+menu.subject,"协议 · WS + TLS","客户端 · 1 · shared"].join("\n");
  assert.equal((await f.submitCard(text)).status,"awaiting_choices");
  assert.deepEqual(f.writes,[]);
  current="user-clicked-create";
  const result=await f.submitCard(text);
  assert.equal(result.profile,"vless-ws-tls");
  assert.equal(result.client,"shared");
  assert.equal(result.subscriptions.clash.url,"original-clash-url");
  assert.equal((await f.submitCard(text)).id,result.id);
  assert.deepEqual(f.writes,["save_inbound","attach","enable"]);
});
test("the recommended native preset never picks an account; submitting it creates the advertised bundle once",async t=>{
  const f=fixture(null,{card:cardBridge(t)});
  const menu=await f.offer({family:"vless"});
  assert.equal(menu.selectedClient,null);
  const preferred=menu.form.questions[0].options[0];
  assert.equal(preferred,"日常直连（推荐） · VLESS + TCP + REALITY + Vision");
  assert.equal(menu.form.questions[1].options[0],"尚未选择");
  const partial=await f.submit(submitted(menu,[preferred,"尚未选择"],"call_default"));
  assert.equal(partial.status,"awaiting_client");
  assert.deepEqual(f.writes,[]);
  const receipt=submitted(partial,["shared（1 个节点）"],"call_client");
  const result=await f.submit(receipt);
  assert.equal(result.profile,menu.recommendedProfile);
  assert.equal(result.client,"shared");
  assert.equal((await f.submit(receipt)).id,result.id);
  assert.deepEqual(f.writes,["save_inbound","attach","flow","enable"]);
});
test("an incompatible clicked account gets another clickable client question before any panel write",async t=>{
  const f=fixture(null,{password:"old-trojan-secret",card:cardBridge(t)});
  const menu=await f.offer({family:"ss-2022"});
  const correction=await f.submit(submitted(menu,["SS 2022 · AES-256-GCM","shared（1 个节点）"],"call_bad_key"));
  assert.equal(correction.profile,"ss-2022-aes256");
  assert.match(correction.notice,/不兼容/);
  assert.equal(correction.form.questions.length,1);
  assert.ok(correction.form.questions[0].options.includes("新建独立客户端"));
  assert.deepEqual(f.writes,[]);
  assert.equal((await f.submit(submitted(correction,["取消创建"],"call_stop"))).status,"cancelled");
  assert.deepEqual(f.writes,[]);
});
test("delayed panel jobs are polled; a retry after interrupted polling resumes the recorded job",async()=>{
  for (const interrupted of [false,true]) {
    const f=fixture("vless-reality",{asyncJob:true});
    await f.offer();
    if (interrupted) {
      f.interrupt=true;
      await assert.rejects(f.confirm(),/后台查询超时/);
      assert.equal(f.rows.at(-1).enable,false);
      f.interrupt=false;
    }
    const res=await f.confirm();
    assert.equal(res.id,5);assert.equal(f.job,null);
    assert.deepEqual(f.writes,["save_inbound","attach","flow","enable"]);
  }
});
test("all pages and unattached accounts appear in sorted order, with duplicate pages rejected",async()=>{
  const rec=email=>({email,enable:true,createdAt:9,subId:"private"});
  const data=[[rec("z"),{...rec("b"),inboundIds:[2],enable:false}],[rec("a")]];
  const api=async(_,arg)=>({page:arg.page,pageSize:2,total:3,items:data[arg.page-1]});
  const rows=await accounts(api);assert.deepEqual(rows.map(x=>x.email),["a","b","z"]);
  assert.deepEqual(rows.map(x=>x.count),[0,1,0]);
  assert.equal(rows[1].status,"已停用");
  const menu=await run({mode:"list_clients"},api,()=>assert.fail("list needs no local writes"));
  assert.equal(JSON.stringify(menu).includes("private"),false);
  data[1]=[rec("b")];await assert.rejects(accounts(api),/刷新/);
});
test("custom inbounds use the same two-turn account selection before the caller applies its custom fields",async()=>{
  const client={email:"shared",enable:true,id:7,subId:"private-sub",createdAt:3};
  const seen=[];
  let offered;
  async function api(method) {
    seen.push(method);
    if (method==="list_clients") return {page:1,pageSize:10,total:1,items:[client]};
    if (method==="get_client") return {client,inboundIds:[]};
    if (method==="get_server_status") return {panelGuid:"central"};
    throw Error(method);
  }
  async function local(action,args) {
    if (action==="offer") {offered=args;return {status:"awaiting_client",menuId:mid};}
    if (action==="pick") return {status:"picked",menuId:mid,number:1,email:"shared",request:offered.request};
    if (action==="lock_choice") {
      assert.equal(args.account.id,7);assert.equal(args.target,offered.target);return {locked:true};
    }
    assert.equal(action,"finish_choice");return {complete:true};
  }
  const menu=await run({mode:"custom_clients",region:"HK",profile:"vless-ws-tls",nodeId:0},api,local);
  assert.equal(menu.status,"awaiting_client");
  const choice=await run({mode:"confirm",menuId:menu.menuId,choice:"1"},api,local);
  assert.equal(choice.status,"client_selected");
  assert.equal(choice.client,"shared");
  assert.equal(choice.clientId,7);
  assert.equal(JSON.stringify(choice).includes("private-sub"),false);
  assert.ok(seen.every(method=>["list_clients","get_client","get_server_status"].includes(method)));
});
test("missing region or family gets a clickable prompt before any panel call",async()=>{
  const unused=()=>assert.fail("preliminary choices must not contact the panel or reserve a menu");
  const none=await run({mode:"create"},unused,unused);
  assert.equal(none.status,"awaiting_target");
  assert.equal(none.form.questions.length,2);
  const region=await run({mode:"create",family:"trojan"},unused,unused);
  assert.equal(region.form.questions.length,1);
  assert.ok(region.form.questions[0].options.includes("香港"));
});
