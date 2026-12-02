"use strict";
const assert = require("node:assert/strict");
const test = require("node:test");
const { unpack, planInsert } = require("../scripts/panel.cjs");

const rule = { type: "field", inboundTag: ["hk-entry"], domain: ["domain:example.org"], outboundTag: "us" };
const change = { before: 3, rules: [rule] };
function fixture() {
  return {
    inboundTags: ["hk-entry", "other"], outboundTestUrl: "https://probe.example.invalid/check",
    xraySetting: {
      inbounds: [{ tag: "api" }],
      outbounds: [{ tag: "direct" }, { tag: "us" }, { tag: "block" }],
      dns: { servers: ["localhost"] }, extra: { untouched: true },
      routing: {
        domainStrategy: "AsIs", futureOption: 7, balancers: [{ tag: "pool", selector: ["us"] }],
        rules: [
          { inboundTag: ["api"], outboundTag: "api" }, { ip: ["geoip:private"], outboundTag: "block" },
          { network: "tcp,udp", outboundTag: "direct" }
        ]
      }
    }
  };
}

test("double-encoded template and text-block lists are unpacked without printing values", () => {
  const src = fixture();
  const wire = { content: [{ type: "text", text: JSON.stringify(JSON.stringify(src)) }] };
  assert.deepEqual(unpack(wire), src);
  assert.deepEqual(unpack({ content: ["one", "two"].map(text => ({ type: "text", text })) }), ["one", "two"]);
  assert.deepEqual(unpack({ structuredContent: { result: { success: true, obj: src } }, content: [] }), src);
  for (const failure of [{ isError: true, content: [{ type: "text", text: "private-test-value" }] },
    { success: false, msg: "private-test-value" }]) {
    assert.throws(() => unpack(failure), e => e.message.includes("失败") && !e.message.includes("private-test-value"));
  }
});

test("insertion leaves all unrelated fields, rule order and original object intact", () => {
  const base = fixture(), original = structuredClone(base);
  const legacy = { ...base, xraySetting: JSON.stringify(base.xraySetting) };
  const plan = planInsert(legacy, base, change);
  assert.equal(plan.status, "ready");
  assert.deepEqual(plan.inserted, [3]);
  const expected = structuredClone(original.xraySetting);
  expected.routing.rules.splice(2, 0, rule);
  assert.deepEqual(plan.payload, { xray_setting: expected, outbound_test_url: base.outboundTestUrl });
  assert.deepEqual(base, original);
  const after = { ...base, xraySetting: plan.payload.xray_setting };
  assert.deepEqual(planInsert(after, after, change), { status: "unchanged", kept: [3] });
});

test("drift in unrelated configuration, original URL or instance tags stops a full-template write", () => {
  const base = fixture();
  for (const edit of [s => s.xraySetting.extra.untouched = false, s => s.outboundTestUrl += "/changed",
    s => s.inboundTags.push("new")]) {
    const latest = structuredClone(base);
    edit(latest);
    const result = planInsert(base, latest, change);
    assert.equal(result.status, "stale");
    assert.equal(result.payload, undefined);
  }
});

test("known shadow, conflicting target, occupied rule label and later duplicate require review", () => {
  const base = fixture();
  assert.equal(planInsert(base, base, { ...change, before: 4 }).at, 3);
  for (const existing of [{ ...rule, outboundTag: "block" }, { ...rule, webhook: { url: "https://probe.example.invalid/hook" } }]) {
    const src = fixture();
    src.xraySetting.routing.rules.splice(2, 0, existing);
    assert.equal(planInsert(src, src, change).status, "review");
  }
  base.xraySetting.routing.rules.splice(2, 0, { ...rule, ruleTag: "same-name" });
  assert.equal(planInsert(base, base, { ...change, before: 2 }).status, "review");
  assert.equal(planInsert(base, base, { ...change, rules: [{ ...rule, ruleTag: "same-name", ip: ["192.0.2.3"] }] }).status, "review");
});

test("checks rule references and simple scoped coverage without rejecting other entries", () => {
  const src = fixture();
  src.xraySetting.routing.rules.splice(2, 0, { inboundTag: ["other"], outboundTag: "direct" });
  assert.equal(planInsert(src, src, { ...change, before: 4 }).status, "ready");
  src.xraySetting.routing.rules[2].inboundTag.push("hk-entry");
  assert.equal(planInsert(src, src, { ...change, before: 4 }).at, 3);
  for (const item of [{ ...rule, inboundTag: ["missing"] }, { ...rule, outboundTag: "missing" },
    { ...rule, balancerTag: "pool" }, { type: "field", outboundTag: "us" },
    { port: "65536", outboundTag: "us" }, { domain: [], outboundTag: "us" }]) {
    const res = planInsert(src, src, { ...change, rules: [item] });
    assert.equal(res.status, "review");
    assert.equal(res.payload, undefined);
  }
  assert.equal(planInsert(src, src, { ...change, rules: [{ ...rule, outboundTag: "generated" }],
    runtimeOutboundTags: ["generated"] }).status, "ready");
});

test("domain and IP alternatives can be inserted atomically and retried as a group", () => {
  const src = fixture();
  const rules = [{ domain: ["geosite:cn"], inboundTag: ["hk-entry"], balancerTag: "pool" },
    { ip: ["geoip:cn"], inboundTag: ["hk-entry"], balancerTag: "pool" }];
  const plan = planInsert(src, src, { before: 3, rules });
  assert.deepEqual(plan.inserted, [3, 4]);
  const after = { ...src, xraySetting: plan.payload.xray_setting };
  assert.deepEqual(planInsert(after, after, { before: 3, rules }), { status: "unchanged", kept: [3, 4] });
  const invalid = planInsert(src, src, { before: 3, rules: [rules[0], { ...rules[1], balancerTag: "missing" }] });
  assert.equal(invalid.payload, undefined);
  assert.equal(src.xraySetting.routing.rules.length, 3);
  src.xraySetting.routing.script = "custom.lua";
  assert.equal(planInsert(src, src, change).status, "review");
});

test("rejects conflicting target definitions but permits the same tag observed in template and running core", () => {
  const base = fixture();
  assert.equal(planInsert(base, base, { ...change, runtimeOutboundTags: ["us"] }).status, "ready");
  base.xraySetting.outbounds.push({ tag: "us", protocol: "blackhole" });
  assert.equal(planInsert(base, base, change).status, "review");
  base.xraySetting.routing.balancers.push({ tag: "pool", selector: ["block"] });
  const req = { ...change, rules: [{ domain: ["domain:example.org"], balancerTag: "pool" }] };
  assert.equal(planInsert(base, base, req).status, "review");
});

test("a broader suffix shadows its subdomain without capturing a lookalike hostname", () => {
  const base = fixture();
  base.xraySetting.routing.rules.splice(2, 0, { inboundTag: ["hk-entry"], domain: ["domain:example.org"], outboundTag: "block" });
  const request = domain => ({ before: 4, rules: [{ ...rule, domain: [domain] }] });
  assert.equal(planInsert(base, base, request("full:www.example.org")).at, 3);
  assert.equal(planInsert(base, base, request("full:notexample.org")).status, "ready");
});
