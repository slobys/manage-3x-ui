# 接入面板与按连接名调用

Codex 使用其 app-server 的用户配置接口登记连接。Claude Code 使用 `claude mcp add-json --scope user` 登记本地 stdio 代理，并回读同名注册项。两端分别保存连接和专用 Token，也可以复用本客户端已有的带 Bearer 认证的用户级 HTTPS 连接。

| 操作 | [技能入口](../SKILL.md)的子命令 |
| --- | --- |
| 接入已有面板 | `mcp-form`。在本机卡片填写含入口路径的 HTTPS 面板登录地址、管理员、密码、可选的连接名和两步验证码。 |
| 提交接入 | 把“接入 3X-UI MCP · <id>”与下一行 `XUI1.…` 原样通过标准输入交给 `mcp-submit`。同一工作目录发卡及提交。 |
| 接入刚部署的面板 | `mcp-add <原部署ID>`。新装且勾选自动接入时由部署流程完成。 |
| 查看连接名 | `mcp-list`。 |
| 查询 Xray 状态和版本 | `node` 读取 `{"mode":"status","connection":"实际连接名"}`。需要完整工具数和接入回执时用 `mcp-status <连接名>`。 |

在成功回执展示实际连接名、版本与工具数。Codex 的诊断会核对已载入的本机工具清单。Claude Code 显示通过该面板 MCP 枚举的工具数。首次接入后当前聊天即可通过技能调用。已启用的原生工具也可直接使用。

新签发的专用 Token 需要面板 `admin` 权限，用户可以在面板的 API Token 页面单独撤销。注册项只保存本地代理启动参数。本机凭据分别保存在当前 Codex 配置目录或 Claude 配置目录下的 `3x-ui-credentials`。Windows 绑定当前用户，POSIX 使用私有文件权限。已注册的同一面板会复用有效凭据。接入失败时按脱敏提示重试，部署回执独立保留。

[3X-UI 原生 MCP 文档](https://github.com/MHSanaei/3x-ui/blob/v3.12.0/docs/content/docs/en/reference/api/mcp.mdx) · [3X-UI API Token 文档](https://github.com/MHSanaei/3x-ui/blob/v3.12.0/docs/content/docs/en/reference/api/api-tokens.mdx)
