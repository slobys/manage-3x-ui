"use strict";
const {test}=require("node:test");
const assert=require("node:assert/strict");
const {execute}=require("../scripts/named_nodes.cjs");
const {routes}=require("../scripts/node_routes.cjs");

const name="trial-hk", id="a".repeat(32), guid="dummy-panel", host="panel.example.test";
const ctx={threadKey:"test-chat",turnKey:"test-turn"};
function fixture(reuse, attachedUuid = "old-uuid") {
  const rows=[], calls=[], menus=[];
  const account={id:9,email:"mobile",uuid:"old-uuid",enable:true,subId:"old-sub",totalGB:10,expiryTime:0};
  const inboundIds=[17];
  const settings={webPort:8443,subPort:2096,webCertFile:"cert.pem",webKeyFile:"key.pem",subEnable:true,subClashEnable:true};
  let claimed=false, stored, cached, currentGuid=guid;
  async function rpc(tool,args) {
    calls.push(tool);
    switch(tool) {
      case "get_server_status":return {panelGuid:currentGuid,xray:{state:"running",version:"26.11"},publicIP:{ipv4:"192.0.2.1"}};
      case "get_settings":return settings;
      case "list_clients":return {items:[{...account,inboundIds}],page:1,total:1,pageSize:100};
      case "list_inbounds":return structuredClone(rows);
      case "get_client":return {client:structuredClone(account),inboundIds:[...inboundIds]};
      case "get_openapi_spec":return {paths:{[args.prefix]:{post:{}}}};
      case "call_api":{
        if(args.path==="/xray/testOutbound"){
          const out=JSON.parse(args.form.outbound),port=out.settings.vnext[0].port;
          return {content:[{type:"text",text:JSON.stringify({mode:"tcp",tag:"port-check",
            endpoints:[{address:"127.0.0.1:"+port,success:false,error:"connection refused"}]})}]};
        }
        assert.equal(args.path,"/clients/bulkAttach");
        assert.deepEqual(args.body.selection.clientIds,[9]);
        assert.equal(rows[0].enable,false);
        rows[0].settings.clients=[{...account,id:attachedUuid,flow:""}];
        inboundIds.push(rows[0].id);
        return {};
      }
      case "save_inbound":{
        const row=structuredClone(args.inbound);row.id=18;rows.push(row);return {id:18};
      }
      case "get_inbound":return structuredClone(rows.find(x=>x.id===args.inbound_id));
      case "set_inbound_enabled":rows[0].enable=args.enabled;return true;
      case "get_client_links":return ["vless://fixture-only"];
      default:throw Error("Unexpected RPC "+tool);
    }
  }
  async function call(action,d) {
    if(action==="open") {calls.push(d.name);return {name,host,port:8443,ipCertificate:false};}
    if(action==="rpc") return rpc(d.name,d.arguments);
    if(action==="reserve") return {cached};
    if(action==="remember_receipt") {cached=d;return true;}
    assert.equal(action,"local");
    switch(d.action) {
      case "offer":menus.push(d);stored=d.request;return {status:"awaiting_choices",menuId:id,recommendedProfile:d.dialog.recommendedProfile};
      case "route":return {menuId:id,connection:stored.connection,state:"open"};
      case "pick":return {status:"picked",menuId:id,panel:guid,target:guid,number:reuse?1:0,email:reuse?account.email:null,
          request:{region:stored.region,connection:stored.connection,profile:"vless-ws-tls"}};
      case "prepare":return {date:"261202101010",key:id,claimed,email:"node-user",id:"new-uuid",auth:"fixture",subId:"new-sub",pathKey:"sample"};
      case "lock_choice":
        assert.equal(d.panel,guid,"panel changed");if(reuse) assert.equal(d.account.id,9);return {locked:true};
      case "preflight":
        assert.equal(d.sni,host);assert.equal(d.webPort,8443);assert.equal(claimed,false);claimed=true;return {strictTls:true};
      case "deliver":
        assert.equal(d.expected.network,"ws");assert.equal(d.expected.security,"tls");
        assert.equal(d.expected.auth,reuse?account.uuid:"new-uuid");assert.equal(d.subId,reuse?"old-sub":"new-sub");
        assert.equal(d.receipt.name,rows[0].remark);
        return {uri:"vless://fixture",receiptPath:"fixture.html",verified:true,
          subscriptions:{sub:{url:"https://private.invalid/id",verified:true},clash:{url:"https://private.invalid/id",verified:true}}};
      case "finish_choice":return {complete:true};
      default:throw Error("unexpected local "+d.action);
    }
  }
  return {rows,calls,menus,changePanel:()=>{currentGuid="another-panel";},inboundIds,
    go:req=>execute(req,ctx,()=>({call,close(){}}))};
}

for(const reuse of [true,false]) test("named empty panel, strict TLS, real selection routes to "+(reuse?"original":"new")+" account",async()=>{
  const f=fixture(reuse);
  const menu=await f.go({mode:"create",region:"HK",connection:name,family:"vless"});
  assert.equal(menu.recommendedProfile,"vless-ws-tls");
  assert.deepEqual(f.calls.slice().sort(),[name,"get_server_status","get_settings","list_clients"].sort());
  assert.equal(f.rows.length,0);
  const req={mode:"confirm",menuId:id,choice:reuse?"1":"0"};
  const first=await f.go(req);
  assert.equal(first.receiptPath,"fixture.html");assert.equal(first.wrote,true);assert.equal(first.subscriptions.clash.verified,true);
  assert.equal(first.clientMode,reuse?"existing":"new");assert.ok(!JSON.stringify(first).includes("private.invalid"));
  assert.equal("uri" in first,false);assert.equal(f.rows[0].streamSettings.wsSettings.host,host);
  const count=f.calls.length;
  const replay=await f.go(req);assert.equal(replay.id,first.id);assert.equal(replay.wrote,false);
  assert.equal(replay.replayed,true);assert.equal(f.calls.length,count);
  assert.equal(f.calls.filter(x=>x==="save_inbound").length,1);assert.equal(f.calls.includes("list_nodes"),false);
  assert.deepEqual(f.inboundIds,reuse?[17,18]:[17]);
});
test("an attached account with the right subscription but the wrong UUID stays disabled", async () => {
  const f = fixture(true, "another-client-uuid");
  await f.go({mode:"create", region:"HK", connection:name, family:"vless"});
  await assert.rejects(f.go({mode:"confirm", menuId:id, choice:"1"}), /入站认证/);
  assert.equal(f.rows[0].enable, false);
  assert.ok(!f.calls.includes("set_inbound_enabled"));
});
test("changed name or panel identity cannot write a submitted new card",async()=>{
  const f=fixture(false);
  await f.go({mode:"create",region:"HK",connection:name,profile:"vless-ws-tls"});
  await assert.rejects(f.go({mode:"confirm",menuId:id,choice:"0",connection:"other"}),/原选择卡/);
  f.changePanel();await assert.rejects(f.go({mode:"confirm",menuId:id,choice:"0"}),/panel changed/);
  assert.equal(f.rows.length,0);
});
test("route preview, apply, replay, ambiguous write and stale template",async()=>{
  const rule={type:"field",domain:["domain:example.test"],outboundTag:"direct"};
  for(const what of ["apply","lost","stale"]){
    const cfg={outbounds:[{protocol:"freedom",tag:"direct"}],inbounds:[{tag:"ui-in"}],routing:{rules:[]},other:"retained"};
    let reads=0,writes=0,drift=false;
    async function api(tool,args){
      if(tool==="get_xray_config"){
        if(args.kind==="running") return structuredClone(cfg);
        if(drift && ++reads===2) cfg.other="concurrent";
        return {xraySetting:structuredClone(cfg),outboundTestUrl:"https://example.invalid/probe"};
      }
      if(tool==="get_server_status")return {xray:{state:"running"}};
      if(tool==="call_api")return {matched:cfg.routing.rules.length>0,outboundTag:"direct"};
      assert.equal(tool,"update_xray_template");writes++;Object.assign(cfg,args.xray_setting);
      if(what==="lost") throw Error("acknowledgement lost");
      return true;
    }
    const req={rules:[rule],samples:[{form:{domain:"example.test"},expectedOutbound:"direct"}]};
    const preview=await routes({...req,mode:"route_preview"},api);
    assert.equal(preview.status,"ready");assert.equal("payload" in preview,false);assert.equal(writes,0);
    drift=what==="stale";
    const res=await routes({...req,mode:"route_apply"},api);
    if(drift){assert.equal(res.status,"stale");assert.equal(writes,0);continue;}
    assert.ok(res.persisted && res.runtimeMatched && res.samples[0].passed);assert.equal(res.reconciled,what==="lost");
    const again=await routes({...req,mode:"route_apply"},api);assert.equal(again.status,"unchanged");assert.equal(writes,1);
  }
});
