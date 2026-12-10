"use strict";

const {spawnSync} = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const {randomUUID} = require("node:crypto");
const {performance} = require("node:perf_hooks");
const runtime = require("./runtime.cjs");

const commands = new Set(["form", "submit", "retry", "receipt", "open", "mcp-form",
  "mcp-submit", "mcp-add", "mcp-list", "mcp-status", "sui-node-form", "sui-node-reply", "sui-node-verify",
  "sui-route-form", "sui-route-reply", "sui-route-result"]);
const usage = "node skill.cjs --host codex|claude-code [--session ID] [--visual-dir DIR] <command>\n" +
  "  form [3x-ui|s-ui|hiddify]\n  sui-node-form <deployment-id> [protocol] | sui-node-reply | sui-node-verify <card-id>\n" +
  "  sui-route-form <deployment-id> | sui-route-reply | sui-route-result <plan-id> | sui-submit [--card ID]\n" +
  "  hiddify-node-form <deployment-id> [profile] | hiddify-submit [--card ID]\n" +
  "  panel-list | panel-detail <panel-id> | panel-refresh <panel-id> | panel-open <panel-id> | panel-remove <panel-id> [panel-id ...]\n  relay-list | relay-form <panel-id> | relay-submit [--card ID]\n" +
  "  submit [--card ID]\n  doctor|setup|node|retry|receipt|open|mcp-form|mcp-submit|mcp-add|mcp-list|mcp-status [ID]";

function runPython(executable, args, options={}) {
  const result = spawnSync(executable, args, {windowsHide:true, stdio:"inherit", ...options});
  if (result.error?.code === "ENOENT") throw new Error("找不到 Python 3.11+，请安装 Python 或设置 XUI_PYTHON。");
  if (result.error || result.status !== 0) throw new Error("Python 命令未完成，请检查上方输出和运行环境。");
  return result;
}

function visualDirectory(root, host, thread) {
  if (!root) return null;
  const active = process.env.CODEX_THREAD_ID;
  const resolved = path.resolve(root);
  const [scope, year, month, day, id] = resolved.split(path.sep).slice(-5);
  if (host !== "codex" || !active || thread !== active || id !== active || scope !== "visualizations" ||
      !/^\d{4}$/.test(year || "") || !/^\d\d$/.test(month || "") || !/^\d\d$/.test(day || "") ||
      !path.isAbsolute(root)) {
    throw new Error("请为 --visual-dir 指定当前 Codex 聊天的绝对可视化目录。");
  }
  fs.mkdirSync(resolved,{recursive:true,mode:0o700});
  const actual = fs.realpathSync(resolved);
  const samePath = process.platform === "win32"
    ? actual.toLowerCase() === resolved.toLowerCase() : actual === resolved;
  if (!samePath) throw new Error("当前聊天的可视化目录不能是重定向路径。");
  return actual;
}

function publishCard(result, state, directory) {
  const card = result.visualPath || result.receiptPath;
  if (!card) return;
  const source = fs.realpathSync(card);
  const relative = path.relative(fs.realpathSync(state),source);
  if (!relative || relative === ".." || relative.startsWith(".." + path.sep) || path.isAbsolute(relative) ||
      path.extname(source).toLowerCase() !== ".html") {
    throw new Error("回执路径超出了技能的私有工作目录。");
  }
  const bytes = fs.readFileSync(source);
  const target = path.join(directory,path.basename(source));
  const temp = path.join(directory,"." + randomUUID() + ".tmp");
  try {
    fs.writeFileSync(temp,bytes,{flag:"wx",mode:0o600});
    fs.renameSync(temp,target);
  } finally {
    if (fs.existsSync(temp)) fs.unlinkSync(temp);
  }
  result.visualPath = target.replaceAll(path.sep,"/");
}

async function main() {
  const started = performance.now();
  const args = process.argv.slice(2);
  if (!args.length || args.includes("--help")) { console.log(usage); return; }
  let host, session, visual;
  while (["--host","--session","--visual-dir"].includes(args[0])) {
    const flag = args.shift();
    const value = args.shift();
    if (!value || value.startsWith("--")) throw new Error(usage);
    if (flag === "--host") host = value;
    else if (flag === "--session") session = value;
    else visual = value;
  }
  if (!["codex", "claude-code"].includes(host)) throw new Error(usage);
  process.env.XUI_AGENT_HOST = host;
  const thread = session || (host === "codex" ? process.env.CODEX_THREAD_ID : process.env.CLAUDE_SESSION_ID);
  const directory = visualDirectory(visual,host,thread);
  const core = path.join(runtime.data,"bin",process.platform === "win32" ? "sing-box.exe" : "sing-box");
  if (!process.env.SING_BOX_BIN && fs.existsSync(core)) process.env.SING_BOX_BIN = core;
  let command = args.shift();
  let wire, card, cardLookupMs;
  if (["sui-submit","hiddify-submit","relay-submit"].includes(command) || (command === "submit" && args[0] === "--card")) {
    const submitCommand = command;
    if (args.length === 2 && args[0] === "--card" && /^[a-f0-9]{32}$/.test(args[1])) {
      const lookupStarted = performance.now();
      card = require("./codex_card.cjs").currentCard(thread || "",args[1],directory);
      if (!card) throw new Error("当前轮未找到对应的卡片提交，请将本轮卡片完整原文经 stdin 传给 " + submitCommand + "。");
      wire = card.wire;
      cardLookupMs = Math.round(performance.now()-lookupStarted);
      args.length = 0;
    } else if (!args.length) {
      wire = fs.readFileSync(0,"utf8").replace(/^\uFEFF/,"");
    } else {
      throw new Error(usage);
    }
    const heading = wire.trimStart().split(/\r?\n/,1)[0];
    if (submitCommand === "submit") {
      if (!/^部署 (?:3X-UI|S-UI|Hiddify Manager) · [a-f0-9]{32}$/.test(heading)) {
        throw new Error("请提交当前部署卡的完整原文。");
      }
    } else if (submitCommand === "relay-submit") {
      if (!/^创建住宅 IP 中转 · [a-f0-9]{32}$/.test(heading)) throw new Error("请提交原住宅中转卡的完整原文。");
      command = "relay-reply";
    } else if (submitCommand === "hiddify-submit") {
      if (heading.startsWith("部署 Hiddify Manager · ")) command = "submit";
      else if (heading.startsWith("创建节点 · Hiddify · ")) command = "hiddify-node-reply";
      else throw new Error("请提交当前 Hiddify 卡片的完整原文。");
    } else if (heading.startsWith("部署 S-UI · ")) command = "submit";
    else if (/^(创建节点|刷新用户|刷新客户端|取消创建) · S-UI · /.test(heading)) command = "sui-node-reply";
    else if (/^(提交|应用|预览|复验) S-UI 分流 · /.test(heading)) command = "sui-route-reply";
    else throw new Error("请提交当前 S-UI 卡片的完整原文。");
  }
  if (command === "setup" && !args.length) {
    runPython(runtime.systemPython, ["-c", "import sys; sys.exit(0 if sys.version_info >= (3,11) else 'Python 3.11+ required')"]);
    if (!fs.existsSync(runtime.venvPython)) runPython(runtime.systemPython, ["-m", "venv", runtime.venv]);
    runPython(runtime.venvPython, ["-m", "pip", "install", "-r", path.join(__dirname, "../requirements.txt")]);
    return;
  }
  if (command === "doctor" && !args.length) {
    const check = "import importlib.util as u,json,os,shutil,sys; " +
      "print(json.dumps(dict(python=sys.version.split()[0],pythonSupported=sys.version_info >= (3,11)," +
      "dependencies={m:u.find_spec(m) is not None for m in ('cryptography','yaml','paramiko','bcrypt')}," +
      "tools={'curl':bool(shutil.which('curl')),'xray':bool(shutil.which(os.getenv('XRAY_BIN') or 'xray'))," +
      "'singBox':bool(shutil.which(os.getenv('SING_BOX_BIN') or 'sing-box'))," +
      "'hysteria2':bool(shutil.which(os.getenv('HYSTERIA2_BIN') or 'hysteria2') or shutil.which('hysteria'))})))";
    const test = runPython(runtime.python(), ["-B", "-c", check], {stdio:"pipe", encoding:"utf8"});
    console.log(JSON.stringify({host, node:process.versions.node, ...JSON.parse(test.stdout)}));
    return;
  }
  if (!commands.has(command) && !["node","hiddify-node-form","hiddify-node-reply","panel-list",
    "panel-detail","panel-refresh","panel-open","panel-remove","relay-list","relay-form","relay-reply"].includes(command)) throw new Error(usage);
  const state = runtime.workspace(host, process.cwd());
  const project = process.cwd();
  function runWorker(script, argv) {
    const capture = Boolean(directory);
    const options = {cwd:state,encoding:"utf8",env:{...process.env,XUI_PROJECT_DIR:project}};
    if (capture || wire) options.stdio = [wire ? "pipe" : "inherit",capture ? "pipe" : "inherit","inherit"];
    if (wire) options.input = wire;
    const workerStarted = performance.now();
    const fromTurnStartMs = card ? Date.now()-card.startedAt : undefined;
    const completed = runPython(runtime.python(),["-B","-X","utf8",path.join(__dirname,script),...argv],options);
    if (!capture) return;
    const result = JSON.parse(completed.stdout);
    const deliveryStarted = performance.now();
    try {
      publishCard(result,state,directory);
    } catch {
      result.visualDeliveryError = "操作已返回结果，结果卡暂未复制到当前聊天。";
    }
    result.workflowMs = {script:Math.round(deliveryStarted-workerStarted),
      delivery:Math.round(performance.now()-deliveryStarted),total:Math.round(performance.now()-started),
      cardLookup:cardLookupMs,fromTurnStart:fromTurnStartMs};
    console.log(JSON.stringify(result));
  }
  if (["panel-list","panel-detail","panel-refresh","panel-open","panel-remove","relay-list","relay-form","relay-reply"].includes(command)) {
    const idRequired = ["panel-detail","panel-refresh","panel-open","relay-form"].includes(command);
    const validCount = command === "panel-remove" ? args.length > 0 : args.length === Number(idRequired);
    if (!validCount || args.some(id => !/^[a-f0-9]{32}$/.test(id))) throw new Error(usage);
    if (["relay-form","relay-reply"].includes(command)) {
      if (!thread) throw new Error("请用 --session 指定当前聊天的固定标识。");
      runWorker("residential_relay.py",[command.slice(6),thread,...args]);
    } else {
      const mode = command === "relay-list" ? "relay" : command.slice(6);
      runWorker("panel_inventory.py",[mode,...args]);
    }
    return;
  }
  if (/^sui-(node|route)-(form|reply|verify|result)$/.test(command)) {
    const [, feature, mode] = command.split("-");
    const validId = /^[a-f0-9]{32}$/.test(args[0] || "");
    const maxArguments = mode === "form" && feature === "node" ? 2 : 1;
    if (mode === "reply" ? args.length !== 0 : !validId || args.length > maxArguments) throw new Error(usage);
    if (!thread) throw new Error("请用 --session 指定当前聊天的固定标识。");
    const script = feature === "node" ? "sui_nodes.py" : "sui_routes.py";
    runWorker(script,[mode,thread,...args]);
    return;
  }
  if (["hiddify-node-form","hiddify-node-reply"].includes(command)) {
    const mode = command === "hiddify-node-form" ? "form" : "reply";
    if (mode === "form" ? !/^[a-f0-9]{32}$/.test(args[0] || "") || args.length > 2 : args.length !== 0)
      throw new Error(usage);
    if (!thread) throw new Error("请用 --session 指定当前聊天的固定标识。");
    runWorker("hiddify_nodes.py",[mode,thread,...args]);
    return;
  }
  if (command === "node" && !args.length) {
    let body;
    try { body = JSON.parse(fs.readFileSync(0, "utf8").replace(/^\uFEFF/, "")); }
    catch { throw new Error("请从标准输入传入一个 JSON 请求对象。"); }
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("请求必须是 JSON 对象。");
    if (!thread && ["create","confirm","receipt_text","deliver","route_form","route_submit"].includes(body.mode))
      throw new Error("请用 --session 传入当前聊天的标识，提交与重发须沿用同一个标识。");
    const {execute} = require("./named_nodes.cjs");
    const workerStarted = performance.now();
    const result = await execute(body, {workspace:state, threadKey:thread || randomUUID(), turnKey:randomUUID()});
    if (directory) {
      const deliveryStarted = performance.now();
      try {
        publishCard(result,state,directory);
      } catch {
        result.visualDeliveryError = "操作已返回结果，结果卡暂未复制到当前聊天。";
      }
      result.workflowMs = {script:Math.round(deliveryStarted-workerStarted),
        delivery:Math.round(performance.now()-deliveryStarted),total:Math.round(performance.now()-started)};
    }
    console.log(JSON.stringify(result));
    return;
  }
  if (!commands.has(command)) throw new Error(usage);
  const takesId = ["retry","receipt","open","mcp-add","mcp-status"].includes(command);
  const idPattern = command === "mcp-status" ? /^[a-z0-9][a-z0-9_-]{0,63}$/i : /^[a-f0-9]{32}$/;
  if (command === "form" ? args.length > 1 || (args.length === 1 && !["3x-ui","s-ui","hiddify"].includes(args[0])) :
      takesId ? args.length !== 1 || !idPattern.test(args[0]) : args.length !== 0) throw new Error(usage);
  runWorker("panel_deploy.py",[command,...args]);
}

main().catch(error => { console.error(error.message); process.exitCode=1; });
