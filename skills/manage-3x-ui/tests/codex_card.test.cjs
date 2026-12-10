"use strict";

const assert = require("node:assert/strict");
const {test} = require("node:test");
const {activeSubmission} = require("../scripts/codex_card.cjs");

const thread = "12345678-0000-4000-8000-123456789abc";
const id = "a".repeat(32);
const startedAt = Date.parse("2026-12-05T03:38:11.394Z");
const wire = "提交 S-UI 分流 · " + id + "\nXUI1.fixture.nonce.body";
const call = "untrusted_input_fixture";

function item(type,payload,offset=0) {
  return {type,payload,timestamp:new Date(startedAt+offset).toISOString()};
}

function fixtures(submission=wire) {
  return [
    item("event_msg",{type:"task_complete"},-400),
    item("response_item",{type:"function_call",name:"untrusted_input",call_id:call},-51),
    item("response_item",{type:"function_call_output",call_id:call,output:[
      {type:"input_text",text:JSON.stringify({kind:"message",source:"visualization",
        sourceId:"visualization-7ada90",text:submission})}]},-50),
    item("event_msg",{type:"thread_settings_applied",thread_id:thread},-10),
    item("event_msg",{type:"task_started",turn_attribution:{turn_trigger:"visualization_follow_up"}}),
  ];
}

test("forwards the original wire of the current visualization follow-up by card ID",()=>{
  assert.deepEqual(activeSubmission(fixtures(),thread,id,startedAt+500),{wire,startedAt});
  assert.equal(activeSubmission(fixtures(),thread,"b".repeat(32),startedAt+500),null);
});

test("passes the encrypted residential relay submission through the same chat envelope",()=>{
  const relay = "创建住宅 IP 中转 · " + id + "\nXUI1.fixture.nonce.body";
  assert.deepEqual(activeSubmission(fixtures(relay),thread,id,startedAt+500),{wire:relay,startedAt});
});

test("passes the current 3X-UI deployment submission by card ID",()=>{
  const deployment = "部署 3X-UI · " + id + "\nXUI1.fixture.nonce.body";
  assert.deepEqual(activeSubmission(fixtures(deployment),thread,id,startedAt+500),{wire:deployment,startedAt});
});

test("rejects wrong chats, ordinary turns, stale events and completed turns",()=>{
  assert.equal(activeSubmission(fixtures(),"a2345678-0000-4000-8000-123456789abc",id,startedAt+500),null);
  assert.equal(activeSubmission(fixtures(),thread,id,startedAt+121000),null);
  const ordinary=fixtures();
  ordinary.at(-1).payload.turn_attribution.turn_trigger="user_input";
  assert.equal(activeSubmission(ordinary,thread,id,startedAt+500),null);
  const complete=[...fixtures(),item("event_msg",{type:"task_complete"},100)];
  assert.equal(activeSubmission(complete,thread,id,startedAt+500),null);
});

test("refuses detached, repeated and older card inputs rather than selecting one",()=>{
  const detached=fixtures();
  detached.splice(1,1);
  assert.equal(activeSubmission(detached,thread,id,startedAt+500),null);
  const duplicate=fixtures();
  const second=structuredClone(duplicate.slice(1,3));
  for(const event of second) event.payload.call_id=call+"_second";
  duplicate.splice(3,0,...second);
  assert.equal(activeSubmission(duplicate,thread,id,startedAt+500),null);
  const older=fixtures();
  older.splice(3,0,item("event_msg",{type:"task_complete"},-40));
  assert.equal(activeSubmission(older,thread,id,startedAt+500),null);
});
