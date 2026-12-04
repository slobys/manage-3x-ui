"use strict";

const {spawnSync} = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const {randomUUID} = require("node:crypto");
const runtime = require("./runtime.cjs");

const commands = new Set(["form", "submit", "retry", "receipt", "open", "mcp-form",
  "mcp-submit", "mcp-add", "mcp-list", "mcp-status", "sui-node-form", "sui-node-reply", "sui-node-verify",
  "sui-route-form", "sui-route-reply", "sui-route-result"]);
const usage = "node skill.cjs --host codex|claude-code [--session ID] <command>\n" +
  "  form [3x-ui|s-ui|hiddify]\n  sui-node-form <deployment-id> [protocol] | sui-node-reply | sui-node-verify <card-id>\n" +
  "  sui-route-form <deployment-id> | sui-route-reply | sui-route-result <plan-id>\n  doctor|setup|node|submit|retry|receipt|open|mcp-form|mcp-submit|mcp-add|mcp-list|mcp-status [ID]";

function runPython(executable, args, options={}) {
  const result = spawnSync(executable, args, {windowsHide:true, stdio:"inherit", ...options});
  if (result.error?.code === "ENOENT") throw new Error("找不到 Python 3.11+，请安装 Python 或设置 XUI_PYTHON。");
  if (result.error || result.status !== 0) throw new Error("Python 命令未完成，请检查上方输出和运行环境。");
  return result;
}

async function main() {
  const args = process.argv.slice(2);
  if (!args.length || args.includes("--help")) { console.log(usage); return; }
  let host, session;
  while (args[0] === "--host" || args[0] === "--session") {
    const flag = args.shift();
    const value = args.shift();
    if (!value || value.startsWith("--")) throw new Error(usage);
    if (flag === "--host") host = value; else session = value;
  }
  if (!["codex", "claude-code"].includes(host)) throw new Error(usage);
  process.env.XUI_AGENT_HOST = host;
  const command = args.shift();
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
  if (!commands.has(command) && command !== "node") throw new Error(usage);
  const state = runtime.workspace(host, process.cwd());
  if (/^sui-(node|route)-(form|reply|verify|result)$/.test(command)) {
    const [, feature, mode] = command.split("-");
    const validId = /^[a-f0-9]{32}$/.test(args[0] || "");
    const maxArguments = mode === "form" && feature === "node" ? 2 : 1;
    if (mode === "reply" ? args.length !== 0 : !validId || args.length > maxArguments) throw new Error(usage);
    const thread = session || (host === "codex" ? process.env.CODEX_THREAD_ID : process.env.CLAUDE_SESSION_ID);
    if (!thread) throw new Error("请用 --session 指定当前聊天的固定标识。");
    const script = feature === "node" ? "sui_nodes.py" : "sui_routes.py";
    runPython(runtime.python(), ["-B","-X","utf8",path.join(__dirname,script),mode,thread,...args],{cwd:state});
    return;
  }
  if (command === "node" && !args.length) {
    let body;
    try { body = JSON.parse(fs.readFileSync(0, "utf8").replace(/^\uFEFF/, "")); }
    catch { throw new Error("请从标准输入传入一个 JSON 请求对象。"); }
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("请求必须是 JSON 对象。");
    const thread = session || (host === "codex" ? process.env.CODEX_THREAD_ID : process.env.CLAUDE_SESSION_ID);
    if (!thread && ["create","confirm","receipt_text","deliver","route_form","route_submit"].includes(body.mode))
      throw new Error("请用 --session 传入当前聊天的标识，提交与重发须沿用同一个标识。");
    const {execute} = require("./named_nodes.cjs");
    const result = await execute(body, {workspace:state, threadKey:thread || randomUUID(), turnKey:randomUUID()});
    console.log(JSON.stringify(result));
    return;
  }
  if (!commands.has(command)) throw new Error(usage);
  const takesId = ["retry","receipt","open","mcp-add","mcp-status"].includes(command);
  const idPattern = command === "mcp-status" ? /^[a-z0-9][a-z0-9_-]{0,63}$/i : /^[a-f0-9]{32}$/;
  if (command === "form" ? args.length > 1 || (args.length === 1 && !["3x-ui","s-ui","hiddify"].includes(args[0])) :
      takesId ? args.length !== 1 || !idPattern.test(args[0]) : args.length !== 0) throw new Error(usage);
  runPython(runtime.python(), ["-B", "-X", "utf8", path.join(__dirname,"panel_deploy.py"), command, ...args], {cwd:state});
}

main().catch(error => { console.error(error.message); process.exitCode=1; });
