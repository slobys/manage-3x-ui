# 3X-UI 面板管理技能

在 Codex 或 Claude Code 里用中文管理自己的 3X-UI 面板。比如说「在香港建一个 VLESS 节点」，在同一张卡上选好协议组合和已有客户端，提交后即可复制节点、通用 Sub 和 Clash / Mihomo 订阅。

## 一行安装

在希望使用技能的项目目录执行以下命令。它会把技能复制到 Codex 和 Claude Code 各自识别的项目目录。

```bash
npx --yes skills add slobys/manage-3x-ui --skill manage-3x-ui -a codex claude-code --copy -y
```

只用一个客户端时，将 `-a codex claude-code` 换成 `-a codex` 或 `-a claude-code`。重开该项目的聊天后，在 Codex 中输入 `$manage-3x-ui`，在 Claude Code 中输入 `/manage-3x-ui`。

**安装到个人账户**。在 Codex 中可直接发送下面这句话，让内置的技能安装器按当前配置安装。

```text
请用 $skill-installer 安装 https://github.com/slobys/manage-3x-ui/tree/main/skills/manage-3x-ui
```

在 Claude Code 的任意项目使用同一份个人安装，运行以下命令。

```bash
npx --yes skills add slobys/manage-3x-ui --skill manage-3x-ui -a claude-code --copy -g -y
```

## 首次使用

本机需要 Node.js 18+、Python 3.11+ 和对应客户端。项目级安装后的以下示例可直接从项目根目录运行。Windows、macOS 和 Linux 使用同一套 Node 入口。

1. 在聊天里说 **「检查 3X-UI 技能的运行环境」**。需要补齐 Python 依赖时，说 **「安装这个技能的运行依赖」**。技能的 `setup` 会创建专用虚拟环境，安装 cryptography、PyYAML 和 Paramiko。
2. 说 **「接入我的 3X-UI 面板，连接名用 3x-ui-hk」**。在本机加密卡里填完整的 HTTPS 面板登录地址和管理员信息。技能启用面板 MCP，签发专用 Token，然后在当前客户端注册。自动接入适用于提供原生 MCP 和 API Token 管理的 3X-UI 版本。
3. 说 **「用 3x-ui-hk 只查询 Xray 状态和版本」** 验证连接。随后即可创建节点或管理路由。

也可以直接在终端设置运行环境。

```bash
node .agents/skills/manage-3x-ui/scripts/skill.cjs --host codex setup
node .claude/skills/manage-3x-ui/scripts/skill.cjs --host claude-code doctor
```

两个客户端可以复用同一个依赖环境。节点实连检查还会使用本机的 `curl` 和 Xray 或 Hysteria 2 客户端。可通过 `XRAY_BIN`、`HYSTERIA2_BIN` 指定可执行文件，缺少对应客户端时，回执会标出实连验证状态。使用已有 Python 环境可以设置 `XUI_PYTHON` 指向已安装所需依赖的解释器。

## 可以怎么用

| 对技能说 | 会发生什么 |
| --- | --- |
| 在 3x-ui-hk 建一个香港 VLESS | 点选 VLESS、VMess、SS / SS 2022、Trojan、Hysteria 2 五个协议家族中的相应预设。共 22 套组合，支持 VLESS + REALITY、WS + TLS 等。 |
| 把新节点加到已有客户端 | 选择卡列出客户端和已绑节点数。复用原订阅、配额和有效期，也可创建独立客户端。 |
| 重发这个节点和两种订阅 | 同一张结果卡可分别复制节点、Sub 和 Clash。节点名使用日期、协议缩写和地区码，例如 `260101-VL-HK`。 |
| 查看路由，预览一条按域名分流的规则 | 读取规则与出口，可用正反样本检查命中结果。明确要求应用时再写入。 |
| 部署一个 3X-UI 面板 | 在 SSH 表单输入服务器信息和面板端口。填写域名会申请域名证书，留空会申请公网 IPv4 / IPv6 证书。可以一并启用双订阅并接入 MCP。 |

SSH 部署器绑定上游 3X-UI `v3.12.0` 及发行包 SHA-256，面向带 systemd 的 Debian / Ubuntu、amd64 或 arm64。已有面板按实际提供的 MCP 能力管理。[部署与证书说明](skills/manage-3x-ui/references/deployment.md)

## 卡片与凭据

支持内嵌卡片的 Codex 桌面会在聊天里显示表单和回执。在 Claude Code 或普通终端，打开技能返回的本地 HTML 文件，填写后把生成的两行指令发回当前聊天。SSH 密码和面板密码仅在加密表单中输入。

默认工作数据在 Windows 的 `%LOCALAPPDATA%/manage-3x-ui` 或 macOS / Linux 的 `${XDG_DATA_HOME:-~/.local/share}/manage-3x-ui`，可用 `XUI_DATA_HOME` 自定义。MCP 凭据分别保存在当前客户端配置目录的 `3x-ui-credentials`。Windows 使用当前用户的 DPAPI，POSIX 使用用户私有文件权限。接入的面板、账号和订阅归安装者本人管理。[MCP 接入说明](skills/manage-3x-ui/references/mcp.md)

项目使用标准 `SKILL.md` 结构。[Codex 技能文档](https://developers.openai.com/codex/skills/) · [Claude Code 技能文档](https://code.claude.com/docs/en/skills) · [Skills CLI](https://github.com/vercel-labs/skills)
