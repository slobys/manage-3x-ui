"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {profiles,protocolMenu,build,expectation}=require("../scripts/node_profiles.cjs");
const run=require("./independent_node_fixture.cjs");

const cert={webCertFile:"/tls/full.pem",webKeyFile:"/tls/key.pem"};
const material={sni:"node.example",cert,reality:{target:"target.example:443",serverNames:["target.example"],privateKey:"secret-A",publicKey:"public-A"}};
const base={id:"00000000-0000-4000-8000-000000000010",email:"fixture",subId:"fixture-sub",auth:"user-test",serverPassword:"server-test",
  shortId:"0123456789abcdef",obfsPassword:"test-obfs",pathKey:"0123456789",date:"261202123456",key:"op"};

test("family cards cover every executable profile and preserve explicit restrictions",()=>{
  const keys=[];
  for (const [family,count] of Object.entries({VLESS:7,VMess:5,Shadowsocks:5,Trojan:3,"Hysteria 2":2})) {
    const menu=protocolMenu({family});
    assert.equal(menu.profiles.length,count);
    assert.equal(new Set(menu.profiles.map(p=>p.label)).size,count);
    keys.push(...menu.profiles.map(p=>p.key));
  }
  assert.deepEqual(keys.sort(),Object.keys(profiles).sort());
  assert.deepEqual(protocolMenu({family:"vless",security:"reality"}).profiles.map(p=>p.label),
    ["TCP + REALITY + Vision","XHTTP + REALITY","gRPC + REALITY"]);
  assert.equal(protocolMenu({family:"SS 2022"}).profiles.length,2);
  assert.deepEqual(protocolMenu({family:"trojan",network:"ws"}).profiles.map(p=>p.key),["trojan-ws-tls"]);
  assert.deepEqual(protocolMenu({profile:"vless-ws-tls"}).profiles.map(p=>p.key),["vless-ws-tls"]);
  assert.throws(()=>protocolMenu({family:"trojan",security:"reality"}),/没有符合/);
});
test("presets select a complete bundle for each family and respect the target and every explicit constraint",()=>{
  const expected={vless:"vless-reality",vmess:"vmess-ws-tls",trojan:"trojan-tls",ss:"ss-chacha20","ss-2022":"ss-2022-aes128",hy2:"hy2"};
  for(const [family,key] of Object.entries(expected)) {
    const menu=protocolMenu({family});
    assert.equal(menu.recommendedProfile,key);
    assert.equal(menu.profiles[0].key,key);
    assert.ok(menu.profiles.every(p=>p.title && p.combination.includes(" + ")));
    assert.equal(new Set(menu.profiles.map(p=>p.combination)).size,menu.profiles.length);
  }
  const direct={enable:true,listen:"",shareAddrStrategy:"node"};
  const onlyTls=[{...direct,...build("vless-ws-tls",base,material)}];
  const both=[...onlyTls,{...direct,...build("vless-reality",base,material)}];
  assert.equal(protocolMenu({family:"vless"},both).recommendedProfile,"vless-reality");
  assert.equal(protocolMenu({family:"vless"},onlyTls).recommendedProfile,"vless-ws-tls");
  assert.equal(protocolMenu({family:"vless",network:"tcp"},onlyTls).recommendedProfile,"vless-tcp-tls");
  assert.equal(protocolMenu({family:"vless",security:"reality"},onlyTls).recommendedProfile,"vless-reality");
  assert.deepEqual(protocolMenu({profile:"vless-grpc-tls"},both).profiles.map(p=>p.combination),["VLESS + gRPC + TLS"]);
  assert.equal(protocolMenu({family:"ss-2022"}).profiles[0].combination,"Shadowsocks 2022 + BLAKE3-AES-128-GCM");
});
function panel() {
  const remote={id:3,guid:"remote",name:"US",enable:true,status:"online",address:"node.example",scheme:"https",port:10000};
  const row=(key,id)=>({id,nodeId:3,originNodeGuid:"remote",enable:true,listen:"",port:12000+id,remark:"existing-"+id,
    shareAddrStrategy:"node",...build(key,{...base,email:"base-"+id},material)});
  const rows=[row("hy2",1),row("vless-reality",2)],state={rows,saves:0,tagged:[]};
  async function api(method,args) {
    switch(method){
      case "list_nodes":return [remote];
      case "list_inbounds":return structuredClone(rows);
      case "get_server_status":return {panelGuid:"central",publicIP:{ipv4:"192.0.2.2"},xray:{state:"running"}};
      case "get_settings":return {subEnable:true,subClashEnable:true,subURI:"https://subscriptions.example/sub/",subClashURI:"https://subscriptions.example/clash/"};
      case "get_openapi_spec":return {paths:{"/nodes/webCert/{id}":{get:{}}}};
      case "call_api":assert.equal(args.path,"/nodes/webCert/3");return cert;
      case "generate_credentials":assert.deepEqual(args,{kind:"x25519"});return {privateKey:"new-key",publicKey:"new-public"};
      case "save_inbound":{
        assert.deepEqual(Object.keys(args),["inbound"]);
        state.saves++;const r={...structuredClone(args.inbound),id:40,originNodeGuid:"remote"};
        rows.push(r);return {id:r.id};
      }
      case "get_inbound":return structuredClone(rows.find(r=>r.id===args.inbound_id));
      case "get_client_links":return ["example-selected-uri"];
      default:throw Error(method);
    }
  }
  async function local(action,d) {
    if(action==="prepare")return {...base,email:"this-request"};
    if(action==="preflight"){state.tagged.push(d.claim);return {};}
    assert.equal(action,"deliver");
    state.delivery=d;
    return {verified:true,httpStatus:204,country:"US",...(d.reveal?{uri:"returned-direct"}:{}),subscriptions:{
      sub:{verified:true,...(d.reveal?{url:"https://subscriptions.example/sub/fixture-sub"}:{})},
      clash:{verified:true,...(d.reveal?{url:"https://subscriptions.example/clash/fixture-sub"}:{})}}};
  }
  state.run=req=>run({...req,region:"US"},api,local);
  return state;
}

for(const [key,p] of Object.entries(profiles)){
  test(key+" creates in its remote scope once, redelivers three links and verifies without secret output",async()=>{
    const f=panel(),res=await f.run({mode:"create",profile:key});
    assert.equal(f.saves,1);assert.equal(res.wrote,true);assert.equal(res.name,"261202-"+p.code+"-US");
    const saved=f.rows.at(-1);
    assert.equal(saved.nodeId,3);assert.equal(saved.protocol,p.protocol);
    assert.equal(saved.settings.clients[0].subId,base.subId);
    assert.equal(f.delivery.expected.network,p.network);
    assert.deepEqual(f.delivery.receipt,{name:saved.remark,id:saved.id,port:saved.port,region:"US",account:saved.settings.clients[0].email,
      clientStatus:undefined,created:true,protocol:protocolMenu({profile:key}).profiles[0].combination});
    assert.equal(f.delivery.subscriptions.subURI,"https://subscriptions.example/sub/");
    if(p.security==="reality"){
      assert.equal(saved.streamSettings.realitySettings.privateKey,"new-key");
      assert.equal(f.delivery.expected.publicKey,"new-public");
      assert.deepEqual(f.delivery.expected.shortIds,[base.shortId]);
    }
    if(p.method?.startsWith("2022-")){
      assert.equal(Object.hasOwn(saved.settings.clients[0],"method"),false);
      assert.equal(expectation(saved,saved.settings.clients[0],p).auth,base.serverPassword+":"+base.auth);
    }
    const again=await f.run({mode:"deliver",profile:key,inboundId:saved.id});
    assert.equal(f.saves,1);assert.equal(again.uri,"returned-direct");assert.ok(again.subscriptions.clash.url);
    assert.equal(f.delivery.receipt.created,false);assert.equal(f.delivery.receipt.account,saved.settings.clients[0].email);
    const readonly=await f.run({mode:"verify",profile:key,inboundId:saved.id});
    assert.equal(f.saves,1);assert.equal(readonly.uri,undefined);assert.equal(readonly.subscriptions.sub.url,undefined);
    assert.equal(f.delivery.receipt,undefined);
  });
}
