---
name: manage-3x-ui
description: 在 Codex 或 Claude Code 中管理自己的 3X-UI 面板。通过 SSH 部署 HTTPS 面板，接入 MCP，查询 Xray 状态与版本，创建 VLESS、VMess、Shadowsocks、Trojan、Hysteria 2 节点，管理客户端、订阅、路由与分流。
---

# 3X-UI 面板管理

沿用用户的语言。用用户指名的 MCP 或上下文中已确认的连接。首次使用可以先列出 `mcp-list`，空列表就用 `mcp-form` 接入用户自己的面板。多个面板可能符合地区描述时，先让用户选目标。按请求分别执行查询、预览或变更。

## 运行入口

以本次加载的 **SKILL.md 所在目录** 定位同目录下的脚本。Claude Code 可直接使用 `${CLAUDE_SKILL_DIR}` 和当前聊天标识 `${CLAUDE_SESSION_ID}`。Codex 从已加载技能路径取绝对目录，终端沿用 `CODEX_THREAD_ID`，桌面端也可用下方的 Node REPL。

- 在 Claude Code 执行 `node "${CLAUDE_SKILL_DIR}/scripts/skill.cjs" --host claude-code --session "${CLAUDE_SESSION_ID}" <命令>`。
- 在 Codex 终端执行 `node "<技能绝对目录>/scripts/skill.cjs" --host codex <命令>`。如果环境没有聊天标识，用 `--session` 传当前聊天的固定标识。同一会话使用同一项目目录发卡和提交。
- `doctor` 检查本机 Node、Python 和依赖。需要安装依赖时用 `setup` 创建专用 Python 虚拟环境。需要 Node.js 18+ 和 Python 3.11+。
- `node` 子命令从标准输入读取单个 JSON 请求。使用结构化参数或可靠的 stdin 写入方式传递卡片回执，保留原文。查询示例为 `{"mode":"status","connection":"3x-ui-hk"}`。其中连接名须换成用户实际登记的名称。
- Codex 桌面带 Node REPL 时可在同一聊天中复用模块，按实际安装位置替换下例路径。

```js
var req = (await import("node:module")).createRequire(nodeRepl.cwd + "/skill-entry.cjs");
var panel = req("<技能绝对目录>/scripts/named_nodes.cjs");
nodeRepl.write(await panel.inChat(nodeRepl, {mode:"status", connection:"实际连接名"}));
```

## 接入与部署

| 用户意图 | 命令与交付 |
| --- | --- |
| 接入已有面板 | `mcp-form` 打开本机加密表单。用户填写 HTTPS 登录地址与管理员。收到两行加密提交后原样经 stdin 交给 `mcp-submit`。面板签发的专用 Token 在本机保存，成功后回执给出连接名称、工具数及 Xray 状态。 |
| 部署 3X-UI | `form` 打开 SSH 表单。收到用户从该卡提交的两行密文后，原样经 stdin 交给 `submit`。填域名时申请域名证书，留空则申请公网 IPv4 / IPv6 证书。新面板可选双订阅与自动接入当前客户端。 |
| 部署后添加 MCP | `mcp-add <原部署 ID>`。用户要求查看、重试部署或打开面板时，分别用 `receipt`、`retry`、`open` 加原部署 ID。 |
| 查询面板 | `mcp-list` 列出本机连接名。只查状态和版本使用 `node` 的 `status`；完整接入诊断使用 `mcp-status <连接名>`。 |

Codex 支持内嵌卡时，取返回的 `visualPath` 或 `receiptPath`，使用 `visualize{"path":"实际绝对路径"}` 展示，Windows 路径改为正斜线。Claude Code 和普通终端用可点击的本地 HTML 文件链接。表单在本机浏览器中加密，用户把卡片生成的两行指令发回当前聊天。面板入口、Token、SSH 密码和含凭据的回执保留在本地。

部署支持范围、证书续期和幂等重试见[部署说明](references/deployment.md)。接入选项与凭据存储见[MCP 接入](references/mcp.md)。

## 创建、交付和复用客户端

1. 传 `{"mode":"create","connection":"实际连接名","region":"HK","family":"vless"}`。地区用入口所在国家或地区的两位码。点名连接管理该面板的本机 Xray；已有名为 `3x-ui` 的多服务器目录，可省略连接名，用香港或美国目录映射到远端。需要登记另一台服务器时见[节点与客户端](references/nodes.md)。
2. 只说协议时，同一张青绿双列卡显示推荐的完整搭配、备选方案和现有客户端。家族有 `vless`、`vmess`、`ss`、`ss-2022`、`trojan`、`hy2`。用户指定 REALITY 时用 `family:"vless",security:"reality"`，明确指定 WS + TLS 时可用 `profile:"vless-ws-tls"`。等用户选已有账号或新建独立账号，再创建。
3. 收到“创建节点 · ”、“刷新客户端 · ”或“取消创建 · ”的卡片消息，将完整原文交给 `{"mode":"confirm","cardReply":"原文"}`。文本客户端也可直接显示返回的推荐方案及账号编号，收到选择后用 `menuId`、`choice` 和可选的 `profileChoice` 提交；0 表示新建。Codex 原生提问控件的答复传完整 `responses` 数组。已完成卡的相同提交会返回原回执。
4. 节点默认使用日期、类型缩写和地区码，例如 `260101-VL-HK`。同名时补时分，再按需要补秒。复用账号时保留原订阅、有效期和配额。结果卡提供节点、通用 Sub 和 Clash / Mihomo 三项复制标签。
5. 首轮并行实测节点和两种订阅，分别显示验证状态。用户要求重发时用 `deliver`，只复验用 `verify`，计时用 `benchmark`，传 `connection`、`region`、`profile`、`inboundId`；多账号时指定 `email`。需要纯文本用 `format:"text"`。回执渲染失败时，用原聊天调用 `{"mode":"receipt_text","id":"原fallbackId"}`，取回链接后分三个代码块交付。细节见[回执格式](references/results.md)。

## 路由与分流

查询使用 `routes`。预览追加规则使用 `route_preview`，明确要求应用时使用 `route_apply`。传目标连接、规则和匹配样本。核对引用的实际出口 tag、规则顺序与对照样本。并发变化或写入超时先回读现状，然后决定下一步。已有规则的替换、删除与重排见[路由与分流](references/routing.md)。

用户只查客户端时用 `list_clients`。自定义入站、配额、远端节点和出口按[节点与客户端](references/nodes.md)处理。错误消息保留可诊断的状态码，隐去令牌、面板地址及其他客户端资料。
