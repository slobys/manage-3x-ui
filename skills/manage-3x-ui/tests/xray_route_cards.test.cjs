"use strict";
const assert=require("node:assert/strict");
const test=require("node:test");
const {offer,submit}=require("../scripts/xray_route_cards.cjs");

function fixture() {
  const inbounds=[{id:1,tag:"in-one",port:2054,protocol:"vless",enable:true},
    {id:2,tag:"in-two",port:2057,protocol:"trojan",enable:true}];
  const clients=[{id:11,email:"alice",enable:true,inboundIds:[1]},{id:12,email:"bob",enable:true,inboundIds:[2]}];
  const cfg={outbounds:[{tag:"direct",protocol:"freedom"},{tag:"alternate",protocol:"freedom"}],
    inbounds,routing:{rules:[]}};
  const model={};
  let binding, saved, writes=0;
  async function api(name,args) {
    if(name==="get_xray_config") return args.kind==="running"?structuredClone(cfg):
      {xraySetting:structuredClone(cfg),outboundTestUrl:"https://test.invalid"};
    if(name==="list_inbounds") return structuredClone(inbounds);
    if(name==="list_clients") return {items:structuredClone(clients),total:2,page:1,pageSize:100};
    if(name==="get_server_status") return {panelGuid:"fixture",xray:{state:"running"}};
    if(name==="update_xray_template") { writes++;cfg.routing=args.xray_setting.routing; return true; }
    if(name==="call_api") {
      assert.equal(args.path,"/xray/routeTest");
      const match=cfg.routing.rules.find(row=>(!row.user||row.user.includes(args.form.email))
        && (!row.domain||row.domain.includes("full:"+args.form.domain)));
      return {matched:Boolean(match),outboundTag:match?.outboundTag || "direct"};
    }
    throw Error("unexpected tool "+name);
  }
  const io={async call(action,payload) {
    if(action==="xray_route_form") { binding=payload;return {visualPath:"fixture-form"}; }
    if(action==="reserve") return saved?{cached:saved}:{};
    if(action==="remember_receipt") {saved=payload;return true;}
    assert.equal(action,"xray_route_result");
    Object.assign(model,payload.model);
    return "fixture-receipt";
  }};
  return {api,io,model,cfg,clients,writes:()=>writes,binding:()=>binding};
}

for(const mode of ["domain","user"]) test("3X-UI shared form applies by "+mode+" and replays once", async()=>{
  const f=fixture();
  await offer(f.api,f.io,"fixture","thread-a");
  const original={token:"fixture",binding:f.binding(),fields:{mode,domains:mode==="domain"?["example.test"]:[],
    match:"exact",user:mode==="domain"?null:11,inbounds:mode==="domain"?[]:[1],destination:{index:1}}};
  assert.equal(f.writes(),0);
  const first=await submit(f.api,f.io,original);
  const again=await submit(f.api,f.io,original);
  assert.deepEqual(first,again);
  assert.equal(f.writes(),1);
  assert.equal(first.persisted,true);
  assert.equal(f.model.panel,"3X-UI");
  assert.equal(f.model.target.routeCheck,true);
  assert.equal(f.model.target.verified,false);
  assert.deepEqual(f.cfg.routing.rules,[{type:"field",outboundTag:"alternate",
    ...(mode==="domain"?{domain:["full:example.test"]}:{inboundTag:["in-one"],user:["alice"]})}]);
});

test("3X-UI shared form detects a changed user binding before writing", async()=>{
  const f=fixture();
  await offer(f.api,f.io,"fixture","thread-a");
  f.clients[0].inboundIds=[2];
  await assert.rejects(()=>submit(f.api,f.io,{token:"fixture",binding:f.binding(),fields:{}}),/已变化/);
  assert.equal(f.writes(),0);
});
