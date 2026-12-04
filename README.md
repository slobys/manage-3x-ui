# 面板助手 · manage-3x-ui

在 Codex 或 Claude Code 里用中文部署面板、创建节点、配置分流。填完表单，就能在结果里复制节点和订阅链接。

| 面板 | 可以做什么 |
| --- | --- |
| **3X-UI** | 部署 HTTPS 面板、接入已有面板、创建节点和订阅。用已有出口按网站或用户分流。 |
| **S-UI** | 部署面板、创建节点、复用用户和订阅。可粘贴节点链接添加出口，再按网站或用户分流。 |
| **Hiddify Manager** | 部署 HTTPS 面板，交付官方管理入口。 |

## 安装

本机需要 Node.js 22.20+ 和 Python 3.11+。在要使用技能的项目目录运行：

```bash
npx --yes skills add slobys/manage-3x-ui --skill manage-3x-ui -a codex claude-code --copy -y
```

重开项目聊天，在 Codex 输入 `$manage-3x-ui`，在 Claude Code 输入 `/manage-3x-ui`。首次使用可以说「检查并安装这个技能的运行依赖」。本机用 Debian 或 Ubuntu 时，Python 需带 `venv` 模块。

## 开始使用

- **部署面板**　说「帮我部署 S-UI 面板」。表单里的域名可留空，留空会为服务器公网 IP 申请 HTTPS 证书。 [部署与证书](skills/manage-3x-ui/references/deployment.md)
- **接入已有 3X-UI**　说「接入我的 3X-UI，连接名用 hk-panel」，再填写 HTTPS 登录地址和管理员信息。 [MCP 接入](skills/manage-3x-ui/references/mcp.md)
- **创建节点**　说「创建一个 VLESS 节点」。在卡片上选协议组合和用户，创建后可复制节点、通用订阅和 Clash / Mihomo 订阅。
- **设置分流**　说「让这个用户走美国出口」或「让 example.com 走指定出口」。从表单选择范围和出口，提交后查看流向和验证结果。 [分流说明](skills/manage-3x-ui/references/routing.md)

支持内嵌卡片的 Codex 桌面可直接填写。其他客户端可打开技能给出的本地表单，再把提交指令发回聊天。部署和新增出站使用加密表单。节点实连测试需要本机的 `curl` 和对应客户端，结果会分别标明实测与待验证项目。
