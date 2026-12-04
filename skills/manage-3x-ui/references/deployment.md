# 通过 SSH 部署面板

使用[技能首页](../SKILL.md)的 `skill.cjs --host <宿主>` 入口，从同一个项目目录运行。用 `form 3x-ui`（可省略类型）、`form s-ui` 或 `form hiddify` 打开同一个加密表单模板，标题、底部按钮和配置项按面板调整。HTTPS 域名选填。填域名签域名证书，留空签公网 IPv4 / IPv6 证书。Codex 桌面可以内嵌卡片，终端提供 `visualPath` 指向的本地 HTML，填写后把两行加密指令发回聊天。

收到“部署 3X-UI · <id>”“部署 S-UI · <id>”或“部署 Hiddify Manager · <id>”及下一行 `XUI1.…` 时，将两行原文经标准输入交给 `submit`。回执由 `receiptPath` 指向，Hiddify 另返回适合聊天内嵌的 `visualPath`，其中只包含部署状态和本机打开操作。使用 `retry <id>` 重试原任务，`receipt <id>` 重新获取回执，`open <id>` 在用户要求时打开经过校验的面板入口。ID 取自原卡，是 32 位小写十六进制。

表单在本地采用 RSA-OAEP 和 AES-GCM 加密。私钥与任务记录存放于运行入口的私有工作目录；Windows 使用当前用户 DPAPI，POSIX 使用私有目录和文件权限。新装成功或确认已安装后清除本次 SSH 登录资料。含管理员信息的回执仅供用户本人打开。

三种面板共用同一套 SSH 登录流程。每次连接仅在当前 SSH 会话内使用目标提供的公钥，连接结束后不保留指纹，也不依赖先前的主机密钥记录。服务器重装或 IP 复用后，可直接重新部署。该方式依赖表单里填写的地址识别目标，请从服务商控制台核对公网 IP 和 SSH 端口。

## 3X-UI 安装与验收

首次安装并行申请证书和下载、校验发行包。证书保存成功后才原子安装已校验的程序；同一任务重试会复用已经保存的证书。打开部署卡与接入卡只加载表单需要的本机依赖。

新卡默认勾选 HTTPS 通用 Sub 和 Clash。新装时在首次启动前绑定同一张证书，保留面板生成的订阅路径。订阅优先用 TCP 2096，冲突时自动避开已占用的端口，回执显示实际值；只有勾选 UFW 选项才放行相应的本机端口。已有面板或旧部署卡沿用原设置。

部署卡默认勾选“部署后自动添加到当前客户端的 MCP”。本次新装成功且 HTTPS 通过公网验证时，使用该面板的管理员签发专用 Token 并注册连接。用户可以取消勾选，之后在结果卡点“添加 MCP”。遇到已有安装时，使用该面板原管理员填写专用接入卡。参见 [MCP 接入与按名调用](mcp.md)。

- 支持带 systemd 的 Debian / Ubuntu，amd64、arm64。SSH 支持密码、本机私钥、默认密钥或 SSH agent。需要 root 或免密 sudo。首次卡片可在七天内提交。
- 表单展示固定的官方版本。按架构检查 [3X-UI 正式发行包](https://github.com/MHSanaei/3x-ui/releases/tag/v3.12.0) 的 SHA-256，初次启动前写入用户的端口、管理员、随机入口路径和证书路径。默认 SSH 22、面板 8443，管理员留空自动生成。遇到现有安装只读检查。新装保留同一任务的断点，不覆盖其他任务。
- 证书使用独立的 Certbot 配置。填写域名会检查解析并用该域名执行 HTTP-01；不填域名时按所填的公网 IPv4 / IPv6 签发短期 IP 证书。每四小时检查续期，成功续期后重启 x-ui。云安全组需允许公网 TCP 80 及访问面板所需的端口。本机 UFW 可在表单里选择是否同步放行。证书申请失败会显示原因。参见 [Let’s Encrypt 的 IP 证书说明](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability/)。
- 验收读取真实服务、版本和 SQLite 配置，在 VPS 内和发起部署的电脑分别验证 HTTPS。公网受限时保留待验证标签。结果卡显示实际面板入口、可复制的管理员账号、默认遮挡的密码、证书及私钥文件路径。订阅端口有实际启用记录时再展示。

## S-UI 安装与验收

- 支持带 systemd 的 Debian / Ubuntu、amd64 / arm64。使用 [S-UI v1.6.9 官方发行包](https://github.com/alireza0/s-ui/releases/tag/v1.6.9)，按架构校验 SHA-256。已有原生安装只读检查，不重装。没有 3X-UI 的 MCP 和双订阅选项，S-UI 的订阅服务初始仅监听回环地址。
- 默认面板 TCP 8443，可修改。填写域名时预查 DNS，不填时申请短期公网 IP 证书。TCP 80 需从公网可达，才能签发并续期。证书目录、定时器及重启服务独立于 3X-UI。
- 管理员用户名或密码留空时自动生成，自定义密码至少 12 个字符且不超过 72 字节。服务启动前写入 bcrypt 哈希、随机入口及证书，随后验收服务、VPS 内 HTTPS 与公网访问状态。初始密码只随私密结果卡交付，默认遮挡。用户选择在当前私密 Codex 聊天查看时，展示同一张卡上的入口及账号密码，在用户点击打开面板时才启动浏览器。

## Hiddify Manager 安装与验收

- 使用干净的 Ubuntu 22.04 / 24.04 / 26.04 VPS，amd64 或 arm64。建议至少 1 GB 内存、1 CPU 核和 10 GB 存储。云安全组需允许公网 TCP 80 和 443。选填的域名须直连解析到 VPS。Hiddify v14.2.0 原生签发支持不超过 64 个 ASCII 字符的域名。技能检查端口和安装状态，已有面板只读检查。[Hiddify 官方安装条件](https://hiddify.com/manager/installation-and-setup/Installation-prerequisites/)
- 使用 [Hiddify Manager v14.2.0 官方安装器](https://github.com/hiddify/Hiddify-Manager/tree/v14.2.0/scripts/common) 的非交互模式，并校验启动脚本及辅助脚本的 SHA-256。安装后将所选域名或 IP 登记为 Hiddify 的直连入口，由 Hiddify 自己签发和续期。IP 证书使用 Let’s Encrypt 的 shortlived 配置。默认直连入口使用所选的一个公网地址。证书和 HAProxy 的实际握手一致后，才交付所选地址的官方管理入口。[Hiddify 签发与续期代码](https://github.com/hiddify/Hiddify-Panel/tree/9f811a25aeac8df9c9995983ff4d8d036cd0ace2/hiddifypanel/acme)
- 管理员链接含登录凭据，默认隐藏。校验通过时可从结果卡打开。打开官方管理员页面后，在引导里设置密码并核对已填好的直连入口。签发失败时先检查公网 TCP 80、域名解析（如填写）和 Hiddify 的证书状态，再重试原任务。
