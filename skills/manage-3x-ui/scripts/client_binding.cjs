"use strict";

function check(test, message) { if (!test) throw new Error(message); }
const validId = id => Number.isSafeInteger(id) && id > 0;

function accountStatus(client, used) {
  if (client.enable === false) return "已停用";
  if (client.expiryTime > 0 && client.expiryTime <= Date.now()) return "已到期";
  if (client.totalGB > 0 && used >= client.totalGB) return "流量已用尽";
  return "可用";
}

async function accounts(api, {withBindings=false}={}) {
  const fetchPage = page => api("list_clients", {page, page_size:100, sort:"email", order:"asc"});
  const first = await fetchPage(1);
  check(Array.isArray(first?.items) && Number.isSafeInteger(first.total) && first.total >= 0 &&
    validId(first.pageSize), "面板未返回完整的客户端分页信息");
  const items = [...first.items];
  const pages = Math.ceil(first.total / first.pageSize);
  for (let start = 2; start <= pages; start += 4) {
    const batch = Array.from({length:Math.min(4, pages-start+1)}, (_,i) => fetchPage(start+i));
    const results = await Promise.all(batch);
    for (const [i, page] of results.entries()) {
      check(Array.isArray(page?.items) && page.page === start+i && page.total === first.total &&
        page.pageSize === first.pageSize, "客户端清单在分页期间有变化，请刷新");
      items.push(...page.items);
    }
  }
  check(items.length === first.total && new Set(items.map(c => c.email)).size === items.length,
    "客户端清单在分页期间有变化，请刷新");
  return items.sort((a,b) => a.email < b.email ? -1 : a.email > b.email ? 1 : 0).map(c => {
    check(typeof c.email === "string" && c.email && typeof c.enable === "boolean" &&
      (!c.inboundIds || Array.isArray(c.inboundIds)), "客户端清单缺少识别字段");
    return {email:c.email, count:new Set(c.inboundIds || []).size, enabled:c.enable,
      status:accountStatus(c, (c.traffic?.up || 0) + (c.traffic?.down || 0)),
      created:c.createdAt ?? null, subId:c.subId || "", accountId:c.id || null,
      ...(withBindings ? {inboundIds:c.inboundIds || []} : {})};
  });
}

function subject(detail, email) {
  const a = detail?.client;
  check(a && a.email === email && validId(a.id) && Array.isArray(detail.inboundIds || []),
    "所选客户端不存在、已更名或面板缺少身份详情，请刷新客户端清单");
  return a;
}

function compatible(p, a) {
  if (!p.method?.startsWith("2022-") || !a.password) return;
  const bytes = p.method.includes("128") ? 16 : 32;
  const format = bytes === 16 ? /^[A-Za-z0-9+/]{22}==$/ : /^[A-Za-z0-9+/]{43}=$/;
  if (!format.test(a.password)) {
    const error=new Error("所选客户端的现有密码与 SS 2022 的 "+bytes+" 字节密钥不兼容。请从原清单另选客户端，或选 0 新建");
    error.code="CLIENT_INCOMPATIBLE";
    throw error;
  }
}

function isSameAccount(before, after, email) {
  const a = subject(before,email), b = subject(after,email);
  const fields = ["id","email","subId","enable","totalGB","expiryTime","limitIp","limitHwid","group",
    "tgId","comment","reset","resetDay","resetWeekday","resetMax","trafficReset","trafficResetDay","createdAt"];
  check(fields.every(k => a[k] === b[k]) && ["uuid","password","auth"].every(k => !a[k] || a[k] === b[k]) &&
    (before.inboundIds || []).every(id => (after.inboundIds || []).includes(id)),
    "所选客户端的身份、原绑定或配额已变化，请核对");
}

async function ensureInterfaces(p, api) {
  const vision = p.protocol === "vless" && p.network === "tcp";
  const [attach, update] = await Promise.all([api("get_openapi_spec", {prefix:"/clients/bulkAttach"}),
    vision ? api("get_openapi_spec", {prefix:"/clients/update"}) : null]);
  check(attach?.paths?.["/clients/bulkAttach"]?.post, "面板缺少按客户端 ID 追加绑定的接口");
  if (vision) check(update?.paths?.["/clients/update/{email}"]?.post, "面板缺少按新入站设置 Vision 的接口");
}

async function waitForAttachment(jobId, api, rememberJob) {
  check(typeof jobId === "string" && /^[0-9a-f-]{36}$/i.test(jobId), "面板绑定任务标识无效");
  for (let attempt=0; attempt<15; attempt++) {
    if (attempt) await new Promise(resolve => setTimeout(resolve, Math.min(1200,100*attempt)));
    const state=await api("call_api",{method:"GET",path:"/clients/bulkAttach/"+jobId});
    check(typeof state?.running==="boolean", "面板绑定任务状态未确认");
    if (!state.running) {
      await rememberJob(null);
      check(!state.error && state.result && !(state.result.errors>0), "面板后台绑定失败");
      return;
    }
  }
  throw new Error("面板仍在绑定，可按原选择继续查询进度");
}

async function finishBinding({id, p, before, api, readRow, getClients, jobId, rememberJob}) {
  const email = before.client.email;
  check(validId(id), "待绑定的入站 ID 无效");
  async function inspect() {
    const [row, detail] = await Promise.all([readRow(), api("get_client", {email})]);
    isSameAccount(before,detail,email);
    const entries = getClients(row);
    check(entries.length <= 1 && entries.every(c => c.email === email), "新入站已有不同的客户端");
    const attached = (detail.inboundIds || []).includes(id);
    check(attached === (entries.length === 1), "面板的两侧绑定记录尚未一致，请按原入站续办");
    if (attached) {
      const key=["vless","vmess"].includes(p.protocol)?"uuid":p.protocol==="hysteria"?"auth":"password";
      const secret=detail.client[key];
      check(typeof secret==="string" && secret.length>0 && entries[0][key==="uuid"?"id":key]===secret,
        "入站认证与所选客户端的协议凭据不符，请核对原绑定");
    }
    return {row, detail, entry:entries[0], attached};
  }
  async function changeAndRead(write, accepts, label) {
    let failure;
    try { await write(); } catch (error) { failure = error; }
    const observed = await inspect();
    check(accepts(observed), label + (failure ? "，"+failure.message : "，面板回读尚未确认"));
    return observed;
  }
  let state = await inspect();
  if (!state.attached && jobId) {
    await waitForAttachment(jobId,api,rememberJob);
    state=await inspect();
    check(state.attached,"原绑定任务已结束，请按原入站核对结果");
  }
  if (!state.attached) {
    check(state.row.enable === false, "待绑定的空入站已被其他操作启用");
    compatible(p, state.detail.client);
    const body = {inboundIds:[id], selection:{mode:"explicit",clientIds:[before.client.id]}};
    state = await changeAndRead(async () => {
      const answer=await api("call_api",{method:"POST",path:"/clients/bulkAttach",body});
      if (answer?.jobId) {
        await rememberJob(answer.jobId);
        await waitForAttachment(answer.jobId,api,rememberJob);
      }
    },
      s => s.attached, "追加所选客户端失败");
  }
  const flow = "xtls-rprx-vision";
  if (p.protocol === "vless" && p.network === "tcp" && state.entry.flow !== flow) {
    check(state.row.enable === false, "已启用的入站与所选 Vision 组合不符，请核对该入站");
    state = await changeAndRead(() => api("call_api", {method:"POST",path:"/clients/update/"+encodeURIComponent(email),
      query:{inboundIds:String(id)},body:{flow}}), s => s.entry?.flow === flow, "新入站的 Vision 配置失败");
  }
  check(state.entry.enable === before.client.enable && state.entry.subId === before.client.subId,
    "新绑定的启用状态或订阅身份与所选客户端不符");
  if (state.row.enable === false) {
    state = await changeAndRead(() => api("set_inbound_enabled",{inbound_id:id,enabled:true}),
      s => s.attached && s.row.enable === true, "新入站启用失败");
  }
  return state;
}

module.exports = {accounts, subject, compatible, ensureInterfaces, finishBinding, accountStatus};
