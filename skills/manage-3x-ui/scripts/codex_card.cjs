"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const TAIL_BYTES = 1024 * 1024;
const MAX_TURN_AGE = 120_000;
const MAX_EVENT_GAP = 15_000;
const THREAD_ID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const CARD_ID = /^[a-f0-9]{32}$/;
const HEADING = /^(?:部署 3X-UI|部署 S-UI|部署 Hiddify Manager|创建节点 · Hiddify|创建住宅 IP 中转|(?:创建节点|刷新用户|刷新客户端|取消创建) · S-UI|(?:提交|应用|预览|复验) S-UI 分流) · ([a-f0-9]{32})$/;

function parse(value) {
  try { return JSON.parse(value); } catch { return null; }
}

function activeSubmission(events, thread, id, now) {
  if (!THREAD_ID.test(thread) || !CARD_ID.test(id)) return null;
  let start = events.length - 1;
  while (start >= 0 && events[start].payload?.type !== "task_started") start--;
  if (start < 0 || events.slice(start + 1).some(event =>
      event.payload?.type === "task_complete" || event.payload?.type === "turn_aborted")) return null;
  const turn = events[start];
  const startedAt = Date.parse(turn.timestamp);
  if (turn.type !== "event_msg" || turn.payload.turn_attribution?.turn_trigger !== "visualization_follow_up" ||
      !(now - startedAt >= 0 && now - startedAt <= MAX_TURN_AGE)) return null;
  const threadSettings = events.slice(0,start).findLast(event => event.payload?.type === "thread_settings_applied");
  if (threadSettings?.payload.thread_id !== thread) return null;

  const pending = new Map();
  const received = [];
  for (let index = start - 1; index >= 0; index--) {
    const event = events[index];
    const payload = event.payload || {};
    const age = startedAt - Date.parse(event.timestamp);
    if (!(age >= 0 && age <= MAX_EVENT_GAP) ||
        ["task_started","task_complete","turn_aborted"].includes(payload.type)) break;
    if (event.type !== "response_item") continue;
    if (payload.type === "function_call_output" && payload.call_id?.startsWith("untrusted_input_")) {
      if (!Array.isArray(payload.output) || payload.output.length !== 1) continue;
      const message = parse(payload.output[0].text);
      if (message?.kind === "message" && message.source === "visualization" &&
          /^visualization-[a-f0-9]+$/i.test(message.sourceId || "") &&
          typeof message.text === "string" && message.text.length <= 18_000) {
        pending.set(payload.call_id,message.text);
      }
    }
    if (payload.type === "function_call" && payload.name === "untrusted_input" && pending.has(payload.call_id)) {
      const text = pending.get(payload.call_id);
      pending.delete(payload.call_id);
      const firstLine = text.split(/\r?\n/,1)[0];
      if (HEADING.exec(firstLine)?.[1] === id) received.push(text);
    }
  }
  return received.length === 1 ? {wire:received[0],startedAt} : null;
}

function readLog(file, thread, id) {
  const fd = fs.openSync(file,"r");
  try {
    const size = fs.fstatSync(fd).size;
    const header = Buffer.alloc(Math.min(size,256 * 1024));
    fs.readSync(fd,header,0,header.length,0);
    const meta = parse(header.toString("utf8").split("\n",1)[0]);
    if (meta?.type !== "session_meta" || meta.payload?.id !== thread) return null;
    const length = Math.min(size,TAIL_BYTES);
    const tail = Buffer.alloc(length);
    fs.readSync(fd,tail,0,length,size-length);
    const lines = tail.toString("utf8").split(/\r?\n/);
    if (size > length) lines.shift();
    return activeSubmission(lines.map(parse).filter(Boolean),thread,id,Date.now());
  } finally {
    fs.closeSync(fd);
  }
}

function currentCard(thread, id, visualDir) {
  if (!THREAD_ID.test(thread) || !CARD_ID.test(id) || !visualDir) return null;
  const home = path.resolve(process.env.CODEX_HOME || path.join(os.homedir(),".codex"));
  const dates = visualDir.split(path.sep).slice(-4,-1);
  const location = path.join(home,"sessions",...dates);
  try {
    const names = fs.readdirSync(location,{withFileTypes:true}).filter(entry =>
      entry.isFile() && entry.name.startsWith("rollout-") && entry.name.endsWith("-" + thread + ".jsonl"));
    return names.length === 1 ? readLog(path.join(location,names[0].name),thread,id) : null;
  } catch (error) {
    if (["ENOENT","EACCES","EPERM"].includes(error.code)) return null;
    throw error;
  }
}

module.exports = {activeSubmission,currentCard};
