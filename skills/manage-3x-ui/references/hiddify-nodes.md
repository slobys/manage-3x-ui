# Hiddify 节点方案

用 `hiddify-node-form <部署 ID> [方案]` 打开选择卡。支持同一 Codex 或 Claude Code 下其他项目的已验收 v14.2.0 部署回执。卡片读取原生管理 API 的首次设置、协议开关和域名模式。无法读取时，提交会重新核对方案与入口。

| 使用场景 | 预选参数 | 所需条件 |
| --- | --- | --- |
| 日常使用 | `vless` 或 `vless-auto` | 已启用至少一种受支持的直连 VLESS TLS 传输 |
| 移动网络或丢包较多 | `hysteria2` 或 `hy2` | 客户端和所在网络支持 UDP，放行面板实际发布的端口 |
| 明确选传输 | `vless-upgrade`、`vless-ws`、`vless-grpc`、`vless-tcp` | 对应传输与可用于直连的证书 |
| 已有 Trojan 客户端 | `trojan` 或 `trojan-tcp` | Trojan 与 TCP 开关、直连 TLS 入口 |
| 经 CDN 连接 | `cdn` 或 `vless-cdn-ws` | 面板已登记的 CDN 域名，且用户订阅导出该域名的 WebSocket 链接 |
| REALITY 直连 | `reality` 或 `vless-reality` | 已配置 REALITY 的直连入口，且客户端支持导出的 REALITY 组合 |

Hiddify 为用户生成订阅。技能在所选入口的原生导出中查找完全匹配的单节点，核对通用 Sub 与 Clash / Mihomo 包含该配置，再发起客户端实连。明确选择的传输或 TLS 形式按原选项匹配。若面板只创建了用户而未导出所选组合，结果卡会标明。面板仍可通过该用户的订阅分发其他协议。客户端、CDN 优选地址、REALITY 握手能力和加密参数可能影响导出匹配或实测。

日常使用优先选择已有 VLESS TLS 配置。有可用 CDN 或 REALITY 入口时，卡片列出它们；不同入口需要各自的面板设置。面板级协议与传输开关只在加密提交获得对应授权后写入。域名、证书、全局入口和其他用户由管理员在原生面板管理。更多原生协议可在 Hiddify 管理员的「设置 → 协议和传输」查看。 [Hiddify 基本概念](https://hiddify.com/manager/basic-concepts-and-troubleshooting/Basic-Concepts/) · [Hiddify REALITY 配置](https://hiddify.com/manager/configuration-and-advanced-settings/How-to-use-Reality-on-Hiddify/)
