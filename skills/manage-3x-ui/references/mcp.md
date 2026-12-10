# 接入面板与按连接名调用

使用已安装技能的 `scripts/panel_deploy.ps1`。Windows 在用户当前工作区运行，Python 入口为同目录的 `panel_deploy.py`。复用部署工作区才能读取同一张卡。本机 Codex MCP 设置由官方 app-server 写入，注册时检查用户配置版本，保留其他连接。令牌只发送给卡片指定的可信 HTTPS 面板。无需安装第三方插件。

| 用户操作 | 入口 |
| --- | --- |
| 给刚部署的面板添加 MCP，或 `添加 3X-UI MCP · <id>` | `-Mode mcp-add -Id <id>`。取当前对话中指明的原部署回执标识，不能凭 IP、截图或任意最近目录猜测目标 |
| 接入已有 3X-UI 面板 | `-Mode mcp-form`。展示返回的加密卡，让用户输入含入口路径的 HTTPS 登录地址、面板管理员、密码，可选连接名和当期两步验证码 |
| 收到 `接入 3X-UI MCP · <id>` 和下一行 `XUI1.…` | 验证首行标识为 32 个小写十六进制字符，第二行完整匹配 `^XUI1\.[A-Za-z0-9_.-]+$`，原样传给 `-Mode mcp-submit -Id <id> -Envelope <密文>` |
| 列出已接入的面板 | `-Mode mcp-list` 返回连接名 |
| 用某连接查询 Xray 状态、版本 | 已加载的原生 `get_server_status` 或技能首页 `mode:"status"`，仅获取本次状态 |
| `查询 3X-UI MCP · <连接名>`，或核对注册及完整工具清单 | `-Mode mcp-status -Name <连接名>` |

`awaiting_mcp` 内嵌 `visualPath` 等待提交，`mcp_ready` 内嵌 `receiptPath`。路径换为正斜线，使用与部署卡一致的内嵌引用。验证失败时会给出脱敏原因。不得打印配置、密文解包内容、面板入口或 Token。已有安装没有已知管理员时展示接入卡。单纯查看状态或列举连接均不会签发 Token。

新部署卡同时提交“部署后自动添加到 Codex MCP”的选择。新装成功后按勾选状态接入，接入失败仍保留已完成的安装和可重试按钮。重复接入同一地址会复用其有效连接。专用 Token 名称为 `Codex-<连接名>-<随机标识>`，默认长期有效，可在面板 API Token 页面单独停用或撤销。原生 MCP 需要 `admin` 范围。本机凭据位于当前 Codex 配置目录的 `3x-ui-credentials`，Windows 使用当前用户 DPAPI，POSIX 使用私有文件权限。Codex 通过已安装技能的 stdio 入口代理此面板，地址和令牌均不进入注册项。注册后核对本机 Codex 工具清单，并通过目标面板实际调用 `get_server_status`。

用户点名的状态、节点与普通分流操作优先使用技能首页的固定入口，每次操作复用同一个 MCP 会话。它适用于刚注册、当前聊天还没有加载工具的新面板。其他单项调用可用已加载的对应服务器工具，或 `mcp_onboard.call_named(连接名, 原生工具名, 参数字典)`。只展示脱敏结果，写入中断先回读实际状态。

[3X-UI 原生 MCP 文档](https://github.com/MHSanaei/3x-ui/blob/v3.12.0/docs/content/docs/en/reference/api/mcp.mdx) · [3X-UI API Token 文档](https://github.com/MHSanaei/3x-ui/blob/v3.12.0/docs/content/docs/en/reference/api/api-tokens.mdx)

接入加密表单可勾选「在本机保存管理员登录信息」。成功登录且接入后，登录资料用同样的本机保护机制存入 `3x-ui-credentials/panel-logins`，由 `panel-detail` 按需读取。两步验证码仅用于本次登录。
