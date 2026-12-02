"use strict";

// This module uses only JSON data. It performs no I/O and sends no panel requests.
function decode(value) {
  for (let layer = 0; layer < 8 && typeof value === "string"; layer++) {
    if (!['[', '{', '"'].includes(value.trimStart()[0])) break;
    try { value = JSON.parse(value); } catch { break; }
  }
  return value;
}

function object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function unpack(input) {
  const value = decode(input);
  if (!object(value)) return value;
  if (value.isError === true || value.success === false) {
    throw new Error("面板或 MCP 返回失败，请从原始响应提取脱敏错误。");
  }
  if (Array.isArray(value.content)) {
    if (value.structuredContent != null && Object.keys(value.structuredContent).length) {
      return unpack(value.structuredContent);
    }
    const blocks = value.content.filter(block => block.type === "text").map(block => unpack(block.text));
    return blocks.length === 1 ? blocks[0] : blocks;
  }
  if (value.success === true && Object.hasOwn(value, "obj")) return unpack(value.obj);
  if (Object.keys(value).length === 1) {
    if (Object.hasOwn(value, "result")) return unpack(value.result);
    if (Object.hasOwn(value, "data")) return unpack(value.data);
  }
  return value;
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (!object(value)) return value;
  return Object.fromEntries(Object.keys(value).sort().map(k => [k, canonical(value[k])]));
}

function equal(left, right) {
  return JSON.stringify(canonical(left)) === JSON.stringify(canonical(right));
}

function snapshot(raw) {
  const meta = unpack(raw);
  const config = decode(meta?.xraySetting);
  if (!object(config) || !Array.isArray(config.outbounds) || typeof meta.outboundTestUrl !== "string") {
    throw new Error("缺少可编辑模板、出站列表或原出站测试 URL，请检查接口响应。");
  }
  return { ...meta, xraySetting: config };
}

const setFields = new Set(["domain", "ip", "inboundTag", "protocol", "user", "source", "sourceIP", "localIP"]);
const portFields = new Set(["port", "sourcePort", "localPort"]);
const control = new Set(["type", "ruleTag", "outboundTag", "balancerTag", "webhook"]);
const words = value => Array.isArray(value) && value.length > 0 && value.every(s => typeof s === "string" && s.trim().length > 0);
const unique = values => [...new Set(values)].sort();

function conditions(rule) {
  const entries = [];
  for (const [key, value] of Object.entries(rule)) {
    if (control.has(key)) continue;
    let norm = value;
    if (setFields.has(key) && words(value)) norm = unique(value);
    if (key === "network" && typeof value === "string") norm = unique(value.split(",").map(s => s.trim())).join(",");
    if (portFields.has(key) && typeof value === "number") norm = String(value);
    entries.push([key, norm]);
  }
  return Object.fromEntries(entries);
}

function validPorts(value) {
  return String(value).split(",").every(item => {
    const range = /^(\d+)(?:-(\d+))?$/.exec(item.trim());
    if (!range) return false;
    const start = Number(range[1]), end = Number(range[2] ?? range[1]);
    return start >= 1 && end >= start && end <= 65535;
  });
}

function target(rule) {
  const keys = ["outboundTag", "balancerTag"].filter(k => Object.hasOwn(rule, k));
  return keys.length === 1 && typeof rule[keys[0]] === "string" && rule[keys[0]].trim()
    ? [keys[0], rule[keys[0]]] : null;
}

function domainCovers(entry, wanted) {
  if (entry === wanted) return true;
  if (!entry.startsWith("domain:") || !/^(?:full|domain):/.test(wanted)) return false;
  const suffix = entry.slice(7).toLowerCase();
  const host = wanted.slice(wanted.indexOf(":") + 1).toLowerCase();
  return Boolean(suffix && host && (host === suffix || host.endsWith("." + suffix)));
}

// Only prove coverage for selectors with simple, known semantics. The live router resolves Geo and regex matches.
function covers(earlier, wanted) {
  if (earlier.type && earlier.type !== "field") return false;
  const match = conditions(earlier);
  const fields = Object.entries(match);
  return fields.length > 0 && fields.every(([key, value]) => {
    if (key === "network" && value === "tcp,udp") return true;
    if (key === "port" && value === "1-65535") return true;
    const goal = wanted[key];
    if (goal === undefined) return false;
    if (key === "domain" && words(value) && words(goal)) return goal.every(v => value.some(entry => domainCovers(entry, v)));
    if (setFields.has(key) && words(value) && words(goal)) return goal.every(v => value.includes(v));
    return equal(value, goal);
  });
}

function checkRule(rule, tags) {
  if (!object(rule)) return "新规则格式不正确";
  if ((rule.type !== undefined && rule.type !== "field") || Object.hasOwn(rule, "webhook")) return "扩展规则需按当前内核规范单独核对";
  if (rule.ruleTag !== undefined && (typeof rule.ruleTag !== "string" || !rule.ruleTag.trim())) return "规则标识无效";
  const dest = target(rule);
  if (!dest) return "请选择一个有效的 outboundTag 或 balancerTag";
  if (!tags[dest[0]].has(dest[1])) return "目标实例缺少指定的出站或均衡器标签";
  const match = conditions(rule);
  if (!Object.keys(match).length) return "规则需要匹配条件";
  for (const [key, value] of Object.entries(match)) {
    if (setFields.has(key) && words(value)) continue;
    if (portFields.has(key) && (typeof value === "string" || typeof value === "number") && validPorts(value)) continue;
    if (key === "network" && ["tcp", "udp", "tcp,udp"].includes(value)) continue;
    return "匹配字段超出普通插入工具的范围，或字段值无效";
  }
  if (match.inboundTag?.some(t => !tags.inbound.has(t))) return "目标实例缺少指定的入站标签";
  return null;
}

function planInsert(original, latest, change) {
  const before = snapshot(original), now = snapshot(latest);
  if (!equal(before, now)) return { status: "stale", reason: "写前模板或关联元数据已变化，重新读取并定位规则" };
  const cfg = now.xraySetting;
  const routing = cfg.routing === undefined ? {} : cfg.routing;
  const review = (reason, at) => ({ status: "review", reason, ...(at === undefined ? {} : { at: at + 1 }) });
  if (!object(routing) || routing.script) return review("路由结构或活动脚本需要单独核对");
  const existing = routing.rules === undefined ? [] : routing.rules;
  if (!Array.isArray(existing) || !existing.every(object)) return review("现有规则列表结构异常");
  if (cfg.inbounds !== undefined && !Array.isArray(cfg.inbounds)) return review("入站列表结构异常");
  if (routing.balancers !== undefined && !Array.isArray(routing.balancers)) return review("均衡器列表结构异常");
  if (!Array.isArray(change?.rules) || !change.rules.length || !Number.isInteger(change.before) ||
      change.before < 1 || change.before > existing.length + 1) return review("需提供新规则和有效的从 1 开始的插入位置");
  const extraOut = change.runtimeOutboundTags ?? [], extraIn = change.runtimeInboundTags ?? [];
  if (![extraOut, extraIn].every(list => Array.isArray(list) && list.every(v => typeof v === "string" && v.trim()))) return review("运行态标签格式无效");
  const metaIn = decode(now.inboundTags);
  const tags = {
    outboundTag: new Set([...cfg.outbounds.map(o => o?.tag), ...extraOut]),
    balancerTag: new Set((routing.balancers ?? []).map(b => b?.tag)),
    inbound: new Set([...(Array.isArray(metaIn) ? metaIn : []), ...(cfg.inbounds ?? []).map(i => i?.tag), ...extraIn])
  };
  const rules = existing.slice(), inserted = [], kept = [];
  let cursor = change.before - 1;
  for (const rule of change.rules) {
    const error = checkRule(rule, tags);
    if (error) return review(error);
    const match = conditions(rule), dest = target(rule);
    const definitions = dest[0] === "outboundTag" ? cfg.outbounds : (routing.balancers ?? []);
    if (definitions.filter(o => o?.tag === dest[1]).length > 1) return review("目标标签在同类定义中重名，请定位唯一出口");
    const matches = rules.map((r, i) => (!r.type || r.type === "field") && equal(conditions(r), match) ? i : -1).filter(i => i >= 0);
    const collision = rules.findIndex((r,i) => rule.ruleTag && r.ruleTag === rule.ruleTag && !matches.includes(i));
    if (collision >= 0) return review("规则标识已经用于其他条件", collision);
    if (matches.length > 1) return review("有多条相同匹配条件的规则", matches[0]);
    const index = matches[0];
    if (index !== undefined) {
      const found = rules[index];
      if (!equal(target(found), dest) || found.webhook || (rule.ruleTag && found.ruleTag !== rule.ruleTag)) return review("相同条件已有不同出口、规则标识或附加动作", index);
      if (index > cursor) return review("相同规则位于计划位置之后，先判断需不需要移动", index);
    }
    const boundary = index ?? cursor;
    const shadow = rules.slice(0, boundary).findIndex(r => covers(r, match));
    if (shadow >= 0) return review("前序规则已覆盖拟插入条件，请重新选择位置", shadow);
    if (index !== undefined) {
      kept.push(index + 1);
      if (index === cursor) cursor++;
    } else {
      rules.splice(cursor, 0, rule);
      inserted.push(++cursor);
    }
  }
  if (!inserted.length) return { status: "unchanged", kept };
  return { status: "ready", inserted, kept, payload: {
    xray_setting: { ...cfg, routing: { ...routing, rules } },
    outbound_test_url: now.outboundTestUrl
  } };
}

module.exports = { unpack, snapshot, planInsert };
