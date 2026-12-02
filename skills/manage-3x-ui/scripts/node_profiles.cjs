"use strict";

const codes = {vless:"VL", vmess:"VM", shadowsocks:"SS", trojan:"TJ", hysteria:"HY2"};
// The order within a family sets its default and first alternative after filtering.
const definitions = [
  ["vless-reality","日常直连","vless","tcp","reality"],
  ["vless-ws-tls","使用域名证书","vless","ws","tls"],
  ["vless-xhttp-reality","用 XHTTP 直连","vless","xhttp","reality"],
  ["vless-grpc-reality","用 gRPC 直连","vless","grpc","reality"],
  ["vless-tcp-tls","用证书直接连接","vless","tcp","tls"],
  ["vless-xhttp-tls","用证书接入 XHTTP","vless","xhttp","tls"],
  ["vless-grpc-tls","用证书接入 gRPC","vless","grpc","tls"],
  ["vmess-ws-tls","日常使用","vmess","ws","tls"],
  ["vmess-tcp-tls","直接连接服务器","vmess","tcp","tls"],
  ["vmess-grpc-tls","沿用 gRPC 设置","vmess","grpc","tls"],
  ["vmess-tcp","沿用旧版 TCP 设置","vmess","tcp","none"],
  ["vmess-ws","沿用旧版 WS 设置","vmess","ws","none"],
  ["trojan-tls","日常直连","trojan","tcp","tls"],
  ["trojan-ws-tls","使用 WebSocket","trojan","ws","tls"],
  ["trojan-grpc-tls","沿用 gRPC 设置","trojan","grpc","tls"],
  ["ss-chacha20","日常使用","shadowsocks","tcp","none","chacha20-ietf-poly1305"],
  ["ss-2022-aes128","使用新版 SS 2022","shadowsocks","tcp","none","2022-blake3-aes-128-gcm"],
  ["ss-aes128","沿用 AES-128 设置","shadowsocks","tcp","none","aes-128-gcm"],
  ["ss-aes256","沿用 AES-256 设置","shadowsocks","tcp","none","aes-256-gcm"],
  ["ss-2022-aes256","新版 AES-256","shadowsocks","tcp","none","2022-blake3-aes-256-gcm"],
  ["hy2","日常使用","hysteria","hysteria","tls"],
  ["hy2-salamander","启用额外混淆","hysteria","hysteria","tls"]
];
const profiles = Object.fromEntries(definitions.map(([key,title,protocol,network,security,method]) =>
  [key,{key,title,protocol,network,security,method,code:codes[protocol]}]));
const obj = v => typeof v === "string" ? JSON.parse(v) : (v || {});

const families = {
  vless:{protocol:"vless",label:"VLESS"}, vmess:{protocol:"vmess",label:"VMess"},
  ss:{protocol:"shadowsocks",label:"Shadowsocks"}, "ss-2022":{protocol:"shadowsocks",label:"SS 2022"},
  trojan:{protocol:"trojan",label:"Trojan"}, hy2:{protocol:"hysteria",label:"Hysteria 2"}
};

function optionLabel(p) {
  if (p.protocol==="shadowsocks") {
    if (p.method.startsWith("2022-")) return "SS 2022 · "+p.method.slice("2022-blake3-".length).toUpperCase();
    return p.key==="ss-chacha20" ? "ChaCha20-IETF-Poly1305" : p.method.toUpperCase();
  }
  if (p.protocol==="hysteria") return p.key==="hy2" ? "QUIC + TLS" : "QUIC + TLS + Salamander";
  const transport={tcp:"TCP",ws:"WS",grpc:"gRPC",xhttp:"XHTTP"}[p.network];
  if (p.security==="none") return transport+"（无 TLS）";
  const vision=p.protocol==="vless" && p.network==="tcp";
  return transport+" + "+p.security.toUpperCase()+(vision?" + Vision":"");
}

function protocolMenu({profile,family,network,security},targetRows) {
  if (profile && (family || network || security)) throw new Error("请使用完整协议组合或按协议类型筛选");
  if (profile && !Object.hasOwn(profiles,profile)) throw new Error("未知协议组合");
  const aliases={shadowsocks:"ss",hysteria:"hy2",hysteria2:"hy2",ss2022:"ss-2022"};
  const name=String(family || "").trim().toLowerCase().replace(/\s+/g,"");
  const familyKey=Object.hasOwn(aliases,name)?aliases[name]:name;
  const spec=profile ? Object.values(families).find(f=>f.protocol===profiles[profile].protocol)
    : Object.hasOwn(families,familyKey) && families[familyKey];
  if (!spec) throw new Error("请选择 VLESS、Shadowsocks、VMess、Trojan 或 Hysteria 2");
  const choices=profile ? [profiles[profile]] : Object.values(profiles).filter(p=>p.protocol===spec.protocol &&
    (familyKey!=="ss-2022" || p.key.startsWith("ss-2022-")) && (!network || p.network===network) &&
    (!security || p.security===security));
  if (!choices.length) throw new Error("快速目录中没有符合所给传输和安全层的协议组合");
  if (targetRows && choices[0].security==="reality" && choices.some(p=>p.security==="tls") && !findRealityTarget(targetRows)) {
    choices.sort((a,b)=>Number(b.security==="tls")-Number(a.security==="tls"));
  }
  const options=choices.map(p=>{
    const label=optionLabel(p);
    const combination=p.method?.startsWith("2022-") ? "Shadowsocks 2022 + "+p.method.slice(5).toUpperCase() : spec.label+" + "+label;
    return {key:p.key,label,title:p.title,combination};
  });
  return {family:spec.label,profiles:options,recommendedProfile:options[0].key};
}

function build(key, identity, material) {
  const p = profiles[key];
  if (!p) throw new Error("未知协议组合");
  const {protocol,network,security,method} = p;
  const client = {email:identity.email, enable:true, totalGB:0, expiryTime:0, limitIp:0, reset:0, subId:identity.subId};
  const settings = {clients:[client]}, stream = {network,security};
  if (["vless","vmess","hysteria"].includes(protocol)) client.id = identity.id;
  if (protocol === "vless") {
    Object.assign(settings,{decryption:"none",encryption:"none"});
    if (network === "tcp") client.flow = "xtls-rprx-vision";
  } else if (protocol === "vmess") {
    client.security = "auto";
  } else if (protocol === "shadowsocks") {
    Object.assign(settings,{method,network:"tcp,udp",password:identity.serverPassword});
    client.password=identity.auth;
    if (!method.startsWith("2022-")) client.method=method;
  } else if (protocol === "trojan") {
    client.password = identity.auth;
  } else {
    settings.version = 2;
    client.auth = identity.auth;
  }
  if (network === "hysteria") stream.hysteriaSettings = {version:2};
  if (network === "tcp") stream.tcpSettings = {header:{type:"none"},acceptProxyProtocol:false};
  if (network === "ws") stream.wsSettings = {path:"/" + identity.pathKey,host:material.sni || "",headers:{},acceptProxyProtocol:false};
  if (network === "grpc") stream.grpcSettings = {serviceName:"svc" + identity.pathKey,multiMode:false,authority:""};
  if (network === "xhttp") stream.xhttpSettings = {path:"/" + identity.pathKey,host:"",mode:"auto"};
  if (key === "hy2-salamander") stream.finalmask = {udp:[{type:"salamander",settings:{password:identity.obfsPassword}}]};
  if (security === "tls") {
    const alpn = {hysteria:["h3"],ws:["http/1.1"],grpc:["h2"],tcp:["h2","http/1.1"],xhttp:["h2","http/1.1"]}[network];
    stream.tlsSettings = {serverName:material.sni,alpn,minVersion:network==="hysteria"?"1.3":"1.2",maxVersion:"1.3",
      certificates:[{certificateFile:material.cert.webCertFile,keyFile:material.cert.webKeyFile,usage:"encipherment",oneTimeLoading:false}]};
  }
  if (security === "reality") {
    const r = material.reality;
    stream.realitySettings = {show:false,xver:0,target:r.target,serverNames:r.serverNames,privateKey:r.privateKey,shortIds:[identity.shortId],
      settings:{publicKey:r.publicKey,serverName:r.serverNames[0],fingerprint:"chrome",spiderX:"/"}};
  }
  return {protocol,settings,streamSettings:stream};
}

function direct(row) {
  const s=obj(row.streamSettings);
  return row.enable === true && ["","0.0.0.0","::"].includes(row.listen || "") &&
    row.shareAddrStrategy === "node" && !row.shareAddr && !s.externalProxy?.length && !s.sockopt?.acceptProxyProtocol;
}

function matches(row,p) {
  if (!row || !direct(row) || row.protocol !== p.protocol) return false;
  const s=obj(row.streamSettings), cfg=obj(row.settings);
  if ((s.network==="raw"?"tcp":s.network)!==p.network || (s.security||"none")!==p.security) return false;
  if (p.method && p.method!==cfg.method) return false;
  if (p.protocol==="hysteria" && (cfg.version!==2 || s.hysteriaSettings?.version!==2)) return false;
  if (p.protocol==="vless" && (cfg.encryption || "none")!=="none") return false;
  if (p.key==="hy2-salamander") {
    if (s.finalmask?.udp?.length!==1 || s.finalmask.udp[0].type!=="salamander" || !s.finalmask.udp[0].settings?.password ||
        Object.keys(s.finalmask).some(k=>k!=="udp")) return false;
  } else if (s.finalmask && Object.keys(s.finalmask).length) return false;
  if (p.network==="tcp" && !["none",""].includes(s.tcpSettings?.header?.type||"none")) return false;
  return true;
}

function tlsName(rows,cert) {
  const names = new Set(rows.filter(direct).map(r=>obj(r.streamSettings)).filter(s=>s.security==="tls")
    .map(s=>s.tlsSettings).filter(t=>t?.serverName && t.certificates?.length===1 &&
      t.certificates[0].certificateFile===cert.webCertFile && t.certificates[0].keyFile===cert.webKeyFile)
    .map(t=>t.serverName.toLowerCase()));
  if(names.size!==1) throw new Error("目标缺少证书匹配且身份唯一的 TLS 模板");
  return [...names][0];
}

function findRealityTarget(rows) {
  const candidates = rows.filter(direct).sort((a,b)=>b.id-a.id).map(r=>obj(r.streamSettings))
    .filter(s=>s.security==="reality").map(s=>s.realitySettings).filter(r=>r?.target && Array.isArray(r.serverNames) && r.serverNames.length);
  for (const r of candidates) {
    const sni = [r.settings?.serverName, ...r.serverNames].find(s=>r.serverNames.includes(s) && /^[a-z0-9.-]+$/i.test(s));
    if (sni && !r.xver) return {target:r.target,serverNames:[sni]};
  }
  return null;
}

function realityTarget(rows) {
  const target=findRealityTarget(rows);
  if(!target) throw new Error("目标实例缺少可核对的 REALITY 目标与 SNI");
  return target;
}

function expectation(row,client,p) {
  const s=obj(row.streamSettings), cfg=obj(row.settings), reality=s.realitySettings, tls=s.tlsSettings;
  const transport=s[p.network+"Settings"] || {};
  const secret = {hysteria:client.auth,vless:client.id,vmess:client.id,trojan:client.password,shadowsocks:client.password}[p.protocol];
  if (!secret) throw new Error("回读缺少所选客户端的认证信息");
  let password=secret;
  if (p.method?.startsWith("2022-")) {
    if (!cfg.password) throw new Error("缺少 SS 2022 服务端 PSK");
    password=cfg.password+":"+secret;
  }
  if (p.security==="reality" && (!reality?.settings?.publicKey || !reality?.shortIds?.length || !reality?.serverNames?.length))
    throw new Error("REALITY 回读缺少客户端公钥、short ID 或 SNI");
  return {profile:p.key,protocol:p.protocol,network:p.network,security:p.security,auth:password,method:p.method,
    port:row.port,flow:client.flow||"",cipher:client.security||"auto",
    sni:p.security==="reality"?(reality.settings.serverName||reality.serverNames[0]):(tls?.serverName||""),
    names:reality?.serverNames,publicKey:reality?.settings?.publicKey,shortIds:reality?.shortIds,fingerprint:reality?.settings?.fingerprint,
    path:transport.path||"",wsHost:transport.host||transport.headers?.Host||"",serviceName:transport.serviceName||"",
    mode:transport.mode||"auto",padding:transport.xPaddingBytes||"",alpn:tls?.alpn||[],obfs: s.finalmask?.udp?.[0]?.settings?.password||""};
}

function contains(actual,wanted) {
  if (Array.isArray(wanted)) return Array.isArray(actual) && actual.length===wanted.length && wanted.every((v,i)=>contains(actual[i],v));
  if (wanted && typeof wanted==="object") return !!actual && Object.entries(wanted).every(([k,v])=>contains(actual[k],v));
  return actual===wanted;
}
module.exports={profiles,protocolMenu,build,direct,matches,tlsName,findRealityTarget,realityTarget,expectation,contains};
