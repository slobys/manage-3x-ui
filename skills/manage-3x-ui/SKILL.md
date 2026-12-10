---
name: manage-3x-ui
description: 部署和管理 3X-UI、S-UI、Hiddify Manager。查看已登记的面板和登录资料，创建与验证节点和订阅，配置分流及住宅 IP 中转。
---

# 面板部署与 3X-UI 管理

沿用用户的语言。用用户指名的 MCP 或上下文中已确认的连接。首次使用可以先列出 `mcp-list`，空列表就用 `mcp-form` 接入用户自己的面板。多个面板可能符合地区描述时，先让用户选目标。按请求分别执行查询、预览或变更。

## 运行入口

以本次加载的 **SKILL.md 所在目录** 定位同目录下的脚本。Claude Code 可直接使用 `${CLAUDE_SKILL_DIR}` 和当前聊天标识 `${CLAUDE_SESSION_ID}`。Codex 从已加载技能路径取绝对目录，终端沿用 `CODEX_THREAD_ID`，桌面端也可用下方的 Node REPL。

- 在 Claude Code 执行 `node "${CLAUDE_SKILL_DIR}/scripts/skill.cjs" --host claude-code --session "${CLAUDE_SESSION_ID}" <命令>`。
- 在 Codex 终端执行 `node "<技能绝对目录>/scripts/skill.cjs" --host codex <命令>`。如果环境没有聊天标识，用 `--session` 传当前聊天的固定标识。同一会话使用同一项目目录发卡和提交。
- Codex 桌面发卡和处理提交时，用 `--host codex --visual-dir "<当前聊天的绝对可视化目录>"`。收到部署卡提交立即执行 `submit --card <消息第一行的卡片 ID>`，S-UI 与 Hiddify 原快捷入口也可用。入口从当前聊天、当前卡片的活动轮次读取原始提交。普通文字客户端、手工粘贴或找不到本轮提交时，将完整原文经 stdin 交给对应命令。
- 一次调用完成部署、已选的 MCP 接入、验收和卡片发布。若返回后台会话，等待该命令完成。成功后直接展示 `visualPath`，从同一份 JSON 读取验收状态和 MCP 工具数。有待确认项或发布出错时，按诊断补查。含管理员资料的结果卡在当前私密聊天发布。`workflowMs.fromTurnStart` 记录卡片轮次启动到执行的时间，`workflowMs.total` 记录命令到可展示的时间。
- `doctor` 检查本机 Node、Python 和依赖。需要安装依赖时用 `setup` 创建专用 Python 虚拟环境。需要 Node.js 18+ 和 Python 3.11+。
- `node` 子命令从标准输入读取单个 JSON 请求。使用结构化参数或可靠的 stdin 写入方式传递卡片回执，保留原文。查询示例为 `{"mode":"status","connection":"3x-ui-hk"}`。其中连接名须换成用户实际登记的名称。
- Codex 桌面带 Node REPL 时可在同一聊天中复用模块，按实际安装位置替换下例路径。

```js
var req = (await import("node:module")).createRequire(nodeRepl.cwd + "/skill-entry.cjs");
var panel = req("<技能绝对目录>/scripts/named_nodes.cjs");
nodeRepl.write(await panel.inChat(nodeRepl, {mode:"status", connection:"实际连接名"}));
```

## 接入与部署

收到部署请求且尚未提交表单时，直接运行该面板的 `form` 命令。得到 `awaiting_deployment` 和 `visualPath` 后立即展示原卡，让用户填写。收到加密回执后再按部署流程检查 SSH、服务器环境、域名和证书。

| 用户意图 | 命令与交付 |
| --- | --- |
| 接入已有面板 | `mcp-form` 打开本机加密表单。用户填写 HTTPS 登录地址与管理员。收到两行加密提交后原样经 stdin 交给 `mcp-submit`。面板签发的专用 Token 在本机保存，成功后回执给出连接名称、工具数及 Xray 状态。 |
| 部署 3X-UI | `form` 或 `form 3x-ui` 打开 SSH 表单。填域名时申请域名证书，留空则申请公网 IPv4 / IPv6 证书。可选双订阅与自动接入 MCP。 |
| 部署 S-UI | `form s-ui` 打开同一套部署表单，按钮显示「部署 S-UI」。支持自选端口和管理员，填域名签域名证书，留空签公网 IP 证书。 |
| 部署 Hiddify Manager | `form hiddify` 打开部署表单。使用干净的 Ubuntu VPS、固定 HTTPS 443。域名选填。管理员密码、语言及 VLESS / Hysteria 2 初始选择在原卡填写。结果卡报告 HTTPS、管理员登录和首次设置验收，并提供默认用户 `default` 已验证的通用及 Clash / Mihomo 订阅。 |
| 提交、查看、重试或打开 | 识别 `部署 3X-UI`、`部署 S-UI` 或 `部署 Hiddify Manager` 加 ` · <原部署 ID>` 和下一行 `XUI1.…`。Codex 用 `submit --card <id>`，也可把完整两行原样经 stdin 交给 `submit`。查看、重试或打开用 `receipt <id>`、`retry <id>`、`open <id>`。`mcp-add <id>` 只用于 3X-UI。 |
| 查询面板 | `mcp-list` 列出本机连接名。只查状态和版本使用 `node` 的 `status`；完整接入诊断使用 `mcp-status <连接名>`。 |

Codex 支持内嵌卡时，优先取返回的 `visualPath`，使用 `visualize{"path":"实际绝对路径"}` 展示，Windows 路径改为正斜线。用 `--visual-dir` 直接发布到当前聊天。Hiddify 回执通过按钮请求本机打开官方入口。已有面板不覆盖，S-UI 和 Hiddify 使用专用命令。部署卡收到原卡加密提交后才执行 VPS 部署。

Hiddify 旧回执或订阅暂未取得时，以同一部署 ID 执行 `retry` 重新读取并展示结果卡。卡上的「重新获取用户订阅」也是此操作。成功部署的这一步只读，订阅链接只在原私密回执中按需显示或复制。

3X-UI 与 S-UI 在当前私密 Codex 聊天用命令发布的 `visualPath` 展示面板地址、账号及默认遮挡的密码。通过卡片按钮按需打开面板。Claude Code 和普通终端可提供本机私有 `receiptPath` 链接。SSH 凭据与 Token 在本机受保护的流程中使用，登录资料通过私密卡交付。

部署支持范围、证书续期和幂等重试见[部署说明](references/deployment.md)。接入选项与凭据存储见[MCP 接入](references/mcp.md)。

## 面板管理

- 「列出现有的面板」「查看在线面板」用 `panel-list`。它读取本机的部署回执与已登记的 3X-UI 连接，探测后显示双列可点击标签。标签显示面板名称、类型、版本、状态、记录 IP 及查到的国家或地区和相应图标。窄窗自动改为单列。暂不可达的历史条目可点开「暂不可达的已登记面板」查看。结果的 `count` 是本轮确认可达的台数。
- 收到「查看面板 · <面板 ID>」用 `panel-detail <面板 ID>`，直接读取本机资料并展示上一轮探测状态。详情卡点「刷新状态」触发「刷新面板状态 · <面板 ID>」，用 `panel-refresh <面板 ID>` 只检查这台面板。在原私密聊天展示 `visualPath`。卡片按实际保存的字段显示 HTTPS 地址、管理员、TLS 证书及私钥路径，或本机已知的 SSH 密钥路径。密码默认遮挡，按需显示或复制。旧接入只有 Token 时会标注管理员密码缺失。以后在 `mcp-form` 勾选「在本机保存管理员登录信息」可在成功登录后补录。
- 点击详情卡的打开按钮触发「打开面板 · <面板 ID>」，用 `panel-open <面板 ID>` 交给本机浏览器。
- 暂不可达的面板用紧凑双列显示名称、类型、版本和部署或登记时的 IP，窄窗自动改为单列。仅有历史域名时显示「IP 未记录」。可单项点「删除」，也可勾选或全选再点「删除所选」。收到「删除不可达面板 · <面板 ID>」用 `panel-remove <面板 ID>`；收到「批量删除不可达面板 · <面板 ID>,<面板 ID>,…」时，按逗号拆出该次用户选中的 ID，作为独立参数一次传给同一个 `panel-remove`。直接用该命令返回的 `visualPath` 交付结果。删除按所选身份立即写入本机记录，结果沿用上次探测状态。单独使用 `panel-list` 刷新实时状态。已删除面板从后续面板列表和中转服务器列表排除。
- 管理凭据通过选定面板的私密详情或加密表单处理。普通终端使用返回的本机 HTML。
- 地区按记录的公网 IP 查询。主动刷新时并行发起缺失的 [Country.is](https://country.is/) 地区查询，只发送 IP。成功结果在本机缓存七天，打开详情和删除使用缓存。无记录时展示「IP 未记录」，未取得地区时展示「地区待识别」。图标使用 [Flagpedia](https://flagpedia.net/download/icons) 的本地 PNG。

## Hiddify 节点与订阅

- Codex 部署卡和节点卡的当前轮提交使用 `--host codex --visual-dir "<当前聊天可视化目录>" hiddify-submit --card <本次卡 ID>`。收到「部署 Hiddify Manager」或「创建节点 · Hiddify」加密提交时也可将完整两行经 stdin 交给 `hiddify-submit`。快捷路径只从当前聊天的当前卡片轮次取回原文。收到「重试 Hiddify Manager 部署」用 `retry <原部署 ID>`。
- 「创建 Hiddify 节点 · <部署 ID>」或已确定目标面板时，用 `hiddify-node-form <部署 ID> [方案]`。默认给出「日常使用」和「移动网络 / 丢包较多」。点「更多方案」可选具体传输、Trojan、CDN 和 REALITY。直接点名协议或方案时预选相应项。用已通过 HTTPS 验收、完成首次设置的 v14.2.0 回执。参考[方案与入口要求](references/hiddify-nodes.md)。
- 新用户填写名称、流量与有效期。旧回执、密码变更可在加密卡填写当前管理员密码。改面板协议和传输开关须在原卡勾选「允许为整台面板启用」。原卡重试复用用户标识和所选入口。Hysteria 2 使用结果卡中的实际 UDP 端口。
- 同一私密结果卡交付目标协议的单节点链接、通用 Sub、Clash / Mihomo，两种订阅按实际响应内容分别验证。用本机 sing-box 实连该条链接。结果中区分已创建、订阅可导入及实连成功。只在当前私密聊天发布链接或结果卡。
- 对比冷装在等价的新 VPS 上走 Codex 部署卡真实提交，记录界面「用时」；脚本的 `workflowMs` 与公网管理员验收计时另列。已有服务器的只读或增量验证不计入冷装对比。

## S-UI 节点选择

用当前聊天中已部署并通过 HTTPS 验收的 S-UI 的部署 ID 执行 `sui-node-form <部署 ID> [协议]`。例如「创建 VLESS 节点」传 `vless`。卡片默认显示至多两项，点「更多方案」展开该协议的所有可选组合，收起时保留当前选中的方案。VMess、Trojan、Hysteria 2（`hysteria2` 或 `hy2`）、Shadowsocks（`shadowsocks` 或 `ss`）、TUIC、AnyTLS 沿用同一流程。将返回的 `visualPath` 复制到当前聊天的可视化目录，展示协议组合、用户和监听端口。用户在卡中点选「新建用户」或一个已有用户，再提交创建。

每次发卡优先从 `20000–29999` 随机推荐面板未占用的端口，并避开管理、订阅和已配置入站端口。用户可填写云安全组已放行的端口。提交时重新核对占用，并由 S-UI 实际绑定用户提交的端口。

指定「VLESS REALITY」时传 `reality`。卡片提供 TCP、TCP + Vision 与 gRPC 三种 REALITY 组合。用户提交后，先实连测试同一 VPS 在过去 24 小时内最近验证通过的候选域名。没有近期记录，或近期候选实连失败时，后台按目标 VPS 的 TLS 探测耗时完整排序，再实测排序中的其他候选。结果的 `realitySelection` 记录选择方式和最终通过的域名。旧卡提交的明确握手域名仍按原选择执行。新节点优先复用相同目标且参数完整的 REALITY 配置，失败时只在新入站上切换。已有链接继续沿用各自的密钥、short ID 和握手域名。

选中 Vision 方案时，卡片提示在「用户管理 → 编辑 → 配置 → vless → Flow」查看，并说明同一用户的其他 VLESS TCP TLS／REALITY 入站可能受影响。给已有用户创建首个 Vision 节点前核对全部绑定，确认可安全复用后回读原 UUID、绑定和链接。遇到可能改动既有节点的组合时，请用户选择新建用户。

复用用户创建另一协议时，优先使用该用户已有的协议凭据。所选协议的凭据缺失且用户从未绑定同协议入站时，生成并追加该协议凭据，回读原凭据、账号、绑定和链接。原通用及 Clash 订阅地址保留。

S-UI 用户名也是原生订阅地址的一部分。新用户使用短协议前缀加随机标识，描述使用易辨认的方案和端口，例如 `Vision 2054`。卡片优先显示短描述，既有用户可通过描述整理，直接改用户名之前须确认用户接受订阅地址变化。证书 TLS 用 `TLS-Cert`、`TLS-Vision`、`TLS-H3` 等短名称，按证书、主机名及协商兼容性复用，REALITY 配置用 `R-` 开头的短名称。

收到 `创建节点 · S-UI · <选择卡 ID>`、`刷新用户 · S-UI · …` 或 `取消创建 · S-UI · …` 时，将卡片提交完整原文经 stdin 交给 `sui-node-reply`。旧版卡片的 `刷新客户端` 和 `客户端 · …` 仍可处理。发卡和提交沿用同一聊天标识。S-UI 经原生 API 写入并回读绑定，再用同一张回执交付可复制的节点链接、通用 Sub 及 Clash / Mihomo 订阅。验证两个订阅的 HTTPS 响应实际包含该节点；节点实连与订阅验证分别报告。回执只发在当前私密聊天，部署和节点回执均在聊天中展示。

已有公网 HTTPS 订阅沿用原配置。全新空面板启用公网订阅须随原卡提交 `订阅 · 启用 HTTPS`，使用现有证书和 S-UI 独立订阅端口，保存后重载。若订阅未配置或验证失败，保留已生成的节点链接并如实报告诊断。订阅端口须已在防火墙放行。

创建后用本机 `sing-box` 和 `curl` 实测节点。`doctor` 报告可用性。入口使用显式 `SING_BOX_BIN`、技能私有运行目录 `bin` 中的核心或 PATH 中的核心。复验用 `sui-node-verify <原选择卡 ID>`，生成同一节点的最新回执。TLS、REALITY、订阅或客户端兼容性排查见[验收与排错](references/sui-verification.md)。

## 创建、交付和复用客户端

1. 传 `{"mode":"create","connection":"实际连接名","region":"HK","family":"vless"}`。地区用入口所在国家或地区的两位码。点名连接管理该面板的本机 Xray；已有名为 `3x-ui` 的多服务器目录，可省略连接名，用香港或美国目录映射到远端。需要登记另一台服务器时见[节点与客户端](references/nodes.md)。
2. 只说协议时，同一张青绿双列卡显示推荐的完整搭配、备选方案和现有客户端。家族有 `vless`、`vmess`、`ss`、`ss-2022`、`trojan`、`hy2`。用户指定 REALITY 时用 `family:"vless",security:"reality"`，明确指定 WS + TLS 时可用 `profile:"vless-ws-tls"`。等用户选已有账号或新建独立账号，再创建。
3. 收到“创建节点 · ”、“刷新客户端 · ”或“取消创建 · ”的卡片消息，将完整原文交给 `{"mode":"confirm","cardReply":"原文"}`。文本客户端也可直接显示返回的推荐方案及账号编号，收到选择后用 `menuId`、`choice` 和可选的 `profileChoice` 提交；0 表示新建。Codex 原生提问控件的答复传完整 `responses` 数组。已完成卡的相同提交会返回原回执。
4. 节点默认使用日期、类型缩写和地区码，例如 `260101-VL-HK`。同名时补时分，再按需要补秒。复用账号时保留原订阅、有效期和配额。结果卡提供节点、通用 Sub 和 Clash / Mihomo 三项复制标签。
5. 首轮并行实测节点和两种订阅，分别显示验证状态。用户要求重发时用 `deliver`，只复验用 `verify`，计时用 `benchmark`，传 `connection`、`region`、`profile`、`inboundId`；多账号时指定 `email`。需要纯文本用 `format:"text"`。回执渲染失败时，用原聊天调用 `{"mode":"receipt_text","id":"原fallbackId"}`，取回链接后分三个代码块交付。细节见[回执格式](references/results.md)。

## 路由与分流

「添加中转节点」「添加住宅 IP 中转」先用 `relay-list` 列出可用服务器。收到「选择中转服务器 · <面板 ID>」用 `relay-form <面板 ID>`，等用户在卡内选入口或用户、填写住宅代理并提交。收到「创建住宅 IP 中转 · <卡 ID>」用 `relay-submit --card <卡 ID>` 处理本轮回执，或将完整两行加密原文经 stdin 传给 `relay-submit`。通过 `visualPath` 交付分流样式结果卡。3X-UI MCP 和 S-UI 按入站做 SOCKS5 / HTTP CONNECT 的 TCP 中转。已验收的 Hiddify v14.2.0 按用户配置 SOCKS5 首选出站。见[住宅 IP 中转](references/routing.md#住宅-ip-中转)。

查询使用 `routes`。预览追加规则使用 `route_preview`，明确要求应用时使用 `route_apply`。传目标连接、规则和匹配样本。核对引用的实际出口 tag、规则顺序与对照样本。并发变化或写入超时先回读现状，然后决定下一步。已有规则的替换、删除与重排见[路由与分流](references/routing.md)。

为已接入的 3X-UI 发分流表单时，将 `{"mode":"route_form","connection":"连接名"}` 传给 `node`。收到 `提交 3X-UI 分流 · <卡 ID>` 和下一行 `XUI1.…` 后，将完整原文作为 `{"mode":"route_submit","cardReply":"原文"}` 的回执处理。表单使用面板已有出站。结果卡区分核心选路与实际客户端实测，通过 `visualPath` 在当前聊天交付。

当前聊天的 S-UI 分流用 `sui-route-form <部署 ID>` 发正式表单。点「提交规则」即授权应用。收到 `提交 S-UI 分流 · <卡 ID>` 和下一行 `XUI1.…`，Codex 当前卡片用 `sui-submit --card <卡 ID>`，也可将完整原文经 stdin 传给 `sui-route-reply`。旧卡的预览与确认指令仍由同一入口处理。结果卡用 `visualPath` 在同一聊天展示。重发旧结果用 `sui-route-result <规则 ID>`。点击结果卡的「复验分流」时，用 `sui-submit --card <规则 ID>` 处理，重新验证原规则，不改面板配置。单条节点链接加密提交，出站名称选填。结果卡展示配置回读、出站实测和客户端流向。见[原生链接导入](references/routing.md#s-ui-原生链接导入)。

用户只查客户端时用 `list_clients`。自定义入站、配额、远端节点和出口按[节点与客户端](references/nodes.md)处理。错误消息保留可诊断的状态码，隐去令牌、面板地址及其他客户端资料。

## 维护本技能

在对应功能确实可用、结果正确的前提下，优先用最短时间实现并交付。每个入口关注从用户提交到拿到可用结果的用时。本机资料直接读取，独立请求可并行，连通性探测按操作实际需要触发。保留保证正确性所需的认证、回读与实连验证。排查慢操作时，优先用同一入口和等价输入测前后耗时，分别记录命令执行与实际观察到的聊天整轮用时。

维护者提出新的可复用需求或本次排查确认可复用修法时，在当前任务完成前更新本地技能。先用实际入口复现问题、验证最小修法，再把规则合并到已有相关章节。经常重复且易出错的步骤下沉为脚本，并补上能复现故障的回归测试。记录适用版本、环境、证据和通过标准，待确认的现象留在验证记录中。更新前核对原流程、旧数据及此前针对同类问题的规则，复验通过后再收录。发布、远程变更及凭据处理沿用任务本身的授权边界。
