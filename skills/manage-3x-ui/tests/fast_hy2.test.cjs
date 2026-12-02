"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const {choosePort} = require("../scripts/fast_hy2.cjs");
const run = require("./independent_node_fixture.cjs");

function fixture() {
  const region = "US", server = {id:1, name:region, enable:true, status:"online", address:"node.example",
    scheme:"https", port:4443, guid:"Remote"};
  const cert = {webCertFile:"/certs/full.pem",webKeyFile:"/certs/key.pem"};
  const first = {id:22, nodeId:1, originNodeGuid:"remote", port:55443, remark:"261202-HY2-US",
    enable:true, protocol:"hysteria", shareAddrStrategy:"node", listen:"", settings:{version:2,clients:[{
      email:"existing",auth:"existing-test-secret",enable:true}]}, streamSettings:{network:"hysteria",
      security:"tls",hysteriaSettings:{version:2},tlsSettings:{serverName:server.address,alpn:["h3"],
        certificates:[{certificateFile:cert.webCertFile,keyFile:cert.webKeyFile}]}}};
  const rows = [first], calls = [], localCalls = [], identity = {key:"op",email:"hy2-us-operation",id:"fake-id",auth:"new-test-secret",
    subId:"test-sub", date:"261202172345"};
  const state = {nodes:[server],cert,rows,identity,calls,localCalls,claimed:false,saved:0,uncertain:false,drop:false,change:false};
  async function api(name, args) {
    calls.push(name);
    switch (name) {
      case "list_nodes": return state.nodes;
      case "list_inbounds": return structuredClone(rows);
      case "get_server_status": return {panelGuid:"local",publicIP:{ipv4:"hk.example"},xray:{state:"running"}};
      case "get_openapi_spec": return {paths:{"/nodes/webCert/{id}":{get:{}}}};
      case "call_api": assert.deepEqual(args,{method:"GET",path:"/nodes/webCert/1"}); return cert;
      case "get_settings": return {...cert,webPort:4443,subPort:2096};
      case "save_inbound": {
        assert.deepEqual(Object.keys(args), ["inbound"]);
        state.saved++;
        const r = structuredClone(args.inbound);
        r.id = 23;
        r.originNodeGuid = r.nodeId ? server.guid : "local";
        if (!state.drop) rows.push(r);
        if (state.uncertain) throw new Error("save_inbound：请求超时");
        return r;
      }
      case "get_inbound": {
        const r = structuredClone(rows.find(x=>x.id===args.inbound_id));
        if (!r.nodeId) delete r.originNodeGuid;
        if (state.change) r.settings.clients[0].auth = "different-test-identity";
        return r;
      }
      case "get_client_links": return ["synthetic link intercepted by local fixture"];
      default: throw new Error("unexpected tool");
    }
  }
  async function local(action, args) {
    localCalls.push(action);
    if (action==="prepare") return {...identity,claimed:state.claimed};
    if (action==="preflight") {
      if (args.claim) {
        assert.equal(state.claimed,false);
        state.claimed=true;
      }
      return {strictTls:true};
    }
    assert.equal(action,"deliver");
    state.delivered = args;
    return {verified:true,httpStatus:204,country:args.region,...(args.publish?{uri:"synthetic-delivery"}:{})};
  }
  return Object.assign(state,{run:req=>run({mode:"create",region,profile:"hy2",...req},api,local)});
}

test("ordinary create saves once on the selected remote, with fresh credentials and a short unique name", async()=>{
  const s=fixture(), res=await s.run({});
  assert.equal(s.saved,1);
  assert.equal(res.name,"2612021723-HY2-US");
  const r=s.rows.at(-1);
  assert.equal(r.nodeId,1); assert.equal(r.port,54443);
  assert.equal(r.settings.clients[0].auth,s.identity.auth);
  assert.equal(res.uri,"synthetic-delivery");
  assert.deepEqual(s.localCalls,["prepare","preflight","deliver"]);
  const recovered=await s.run({});
  assert.equal(recovered.id,res.id); assert.equal(recovered.wrote,false); assert.equal(s.saved,1);
});

test("benchmark exercises creation preflight and delivery, with zero writes, reservations and secret output",async()=>{
  const s=fixture(),res=await s.run({mode:"benchmark",inboundId:22});
  assert.deepEqual(s.localCalls,["prepare","preflight","deliver"]);
  assert.equal(s.saved,0); assert.equal(s.claimed,false); assert.equal(s.delivered.publish,false);
  assert.equal(res.readback,true); assert.equal(res.verified,true); assert.equal("uri" in res,false);
});

test("read-only verify skips creation preparation and existing delivery files reserve their names",async()=>{
  const s=fixture();
  await s.run({mode:"verify",inboundId:22});
  assert.deepEqual(s.localCalls,["deliver"]);
  s.identity.localNames=["2612021723-HY2-US"];
  const result=await s.run({});
  assert.equal(result.name,"261202172345-HY2-US");
  const other=fixture();
  await assert.rejects(other.run({port:443}),/自定义创建参数/);
  assert.equal(other.saved,0);
});

test("a lost save acknowledgement is reconciled by scoped identity, never by reposting",async()=>{
  const s=fixture(); s.uncertain=true;
  const res=await s.run({});
  assert.equal(res.reconciled,true); assert.equal(res.id,23); assert.equal(s.saved,1);
});

test("an unresolved save stays reserved across re-entry",async()=>{
  const s=fixture(); s.uncertain=true; s.drop=true;
  await assert.rejects(s.run({}),/超时.*回读未确认/);
  await assert.rejects(s.run({}),/上次创建请求已提交/);
  assert.equal(s.saved,1); assert.equal(s.localCalls.includes("deliver"),false);
});

test("remote ambiguity, certificate mismatch and scope mismatches do not save",async()=>{
  const a=fixture(); a.nodes.push({...a.nodes[0],id:3});
  await assert.rejects(a.run({}),/未唯一匹配/);
  const b=fixture(); b.cert.webKeyFile="/certs/changed.pem";
  await assert.rejects(b.run({}),/模板/);
  const c=fixture(); c.rows[0].originNodeGuid="foreign";
  await assert.rejects(c.run({}),/目标实例/);
  assert.equal(a.saved+b.saved+c.saved,0);
});

test("verified new data must still match the planned identity; report the saved ID on failure",async()=>{
  const s=fixture(); s.change=true;
  await assert.rejects(s.run({}),/入站 ID 23.*身份/);
  assert.equal(s.saved,1); assert.equal(s.localCalls.includes("deliver"),false);
});

test("local ownership uses slim GUID and handles a missing GUID in the detail response",async()=>{
  const s=fixture(), row=structuredClone(s.rows[0]);
  delete row.nodeId; row.originNodeGuid="LOCAL";row.port=54443;row.id=21;row.remark="261202-HY2-HK";
  s.rows.push(row);
  const res=await s.run({region:"HK"});
  assert.equal(res.name,"2612021723-HY2-HK"); assert.equal(res.port,56443);
  assert.equal(Object.hasOwn(s.rows.at(-1),"nodeId"),false);
  assert.equal(s.calls.includes("get_settings"),true); assert.equal(s.calls.includes("call_api"),false);
});

test("ports exclude fixed listens, service ports, all hopping intervals and ambiguous range syntax",()=>{
  const st={finalmask:{quicParams:{udpHop:{ports:"54000-56500,60000"}}},hysteriaSettings:{udpHop:{ports:"57000:57500"}}};
  assert.equal(choosePort([{port:58443,streamSettings:JSON.stringify(st)}],[59443]),60443);
  st.hysteriaSettings.udpHop.ports="auto";
  assert.throws(()=>choosePort([{port:443,streamSettings:st}],[]),/无法解析/);
});
