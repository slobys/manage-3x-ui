# 节点和客户端

## 用一句话创建节点

登记过的面板和地区目录使用技能首页的 `panel.inChat`。按名确认会核对原卡、实时面板 GUID、账号及订阅身份；已选客户端与独立客户端走同一创建和交付入口。只在已选 REALITY 且目标面板没有模板时探测一个候选目标。用户明确需要自定义非目录服务器或当前宿主直接提供了本机登记中没有的原目录 MCP 时，可沿用适配器。

按名操作支持用户指定的两位地区码。默认回执使用青绿复制卡。重复提交同一选择会返回原回执；`verify` 可发起新的实测。若回执渲染失败，使用同一入口 `{mode:"receipt_text",id:结果.fallbackId}` 读取本次的三个链接，不重复测试。用户明确需要原始文本或宿主不能显示卡片时，也可以用 `deliver` 加 `format:"text"`。

```js
const loader = '$base = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path ([Environment]::GetFolderPath("UserProfile")) ".codex" }; & (Join-Path $base "skills/manage-3x-ui/scripts/load_nodes.ps1")';
const read = await tools.exec_command({cmd:loader,max_output_tokens:32000});
const boot=JSON.parse(read.output);
const load=src=>{const m={exports:{}}; Function("module",src)(m); return m.exports;};
const result=await load(boot.runner).execute(boot,tools,load(boot.panel).unpack,request);
if (result.receiptPath) text({receiptPath:result.receiptPath,verified:result.verified});
else text(result);
```

先按[技能首页](../SKILL.md)展示协议和客户端的双列选择卡。快速组合使用 `create`。自定义端口、地区或出口时使用 `custom_clients`，传入已定位的 `nodeId`（本机为 0）、`region` 与 `family`。可以用 `network`、`security` 限制组合。已给定完整或自定义组合时传 `profile`。已有账号的标签包含绑定数量和可用状态，包括绑定数为零的账号。账号按本次清单及目标面板匹配。

收到真实点选回执后调用 `confirm`。快速组合会继续创建和交付。自定义组合返回 `client_selected`，按其 `request.profile`、所选客户端及用户的定制参数继续。选已有账号时，记下其数字 ID、原入站列表、订阅身份和配额，创建带本次请求标识的停用空入站，向这一个入站追加这个账号。按 ID 提交异步绑定的面板需等任务完成，回读两侧的绑定，再启用新入站。SS 2022 与原账号密码不兼容时，卡片保留协议，请用户另选账号。Vision 仅在需要时设置新绑定的 flow。用户选择新建时才生成独立账号和订阅标识。

1. 从自然语言提取服务器、协议、传输、安全层、端口、域名、客户端数及可选配额。例如“香港新建 VLESS + WS + TLS，给手机用，30 天 50 GiB”对应一个香港入站和一个客户端。按技能默认命名规则确定短名并写入新入站的 `remark`。客户端 `email`、认证标识和路由 tag 分别按其用途维护。端口、路径可以自动选择。证书身份、服务器归属和配额单位按实际证据确定。
2. 用本机状态、已登记节点的 ID/GUID 和入站的 `nodeId`、`originNodeGuid` 交叉定位。远程入站的读、写和状态验证都要落在同一目标。先读本版支持的节点作用域和请求字段。只有中央接口且无远端操作证据时，说明缺少哪台实例的连接。
3. 在目标机选取协议、传输和安全层相同的健康入站作为结构参考。先取 `list_inbounds(view="slim")`，需要完整字段再取 `get_inbound`。使用用户选定的客户端，独立生成该入站需要的传输密钥。端口检查包括目标机面板、订阅、现有监听及相应的 TCP/UDP。仅按需要检查拟用端口。反向代理终止 TLS 时还要确认公网入口、WS 转发路径和后端监听的归属。

香港和美国的五个协议家族优先使用[技能首页的快速入口](../SKILL.md)。远程新增传入已确认的数字 `nodeId`，本机新增省略该字段。TLS 模板取目标机上已证实匹配的证书和 SNI，REALITY 保留该机可用目标并生成新的密钥对与 short ID。SS 2022 为入站独立生成服务端 PSK，复用账号时沿用兼容的客户端 PSK。AES-128 需要 16 字节，AES-256 需要 32 字节。UDP 选端口排除固定监听及整段跳端口，中央服务器的 TCP 候选端口另做回环拨测。Windows 可复用 v2rayN 随附的 Xray 和 Hysteria 2，或设置 `XRAY_BIN`、`HYSTERIA2_BIN`。最终链接的转发与双订阅分别校验。

| 组合 | 创建和验证要点 |
| --- | --- |
| VLESS + WS + TLS | 核对所选客户端的 UUID，以及 WS 路径、Host、SNI、公网端口与导入链接的一致性。普通 WS 使用空 flow。直接终止 TLS 时核对证书、私钥路径和域名。用严格证书校验完成握手，再经 VLESS 发起实际请求。 |
| VLESS + REALITY | 按用户指定的传输核对本版可用的 flow。用 `generate_credentials(kind="x25519")` 生成新入站的密钥对。核对服务端与客户端的公钥配对、short ID、serverName 及目标。只交付客户端需要的材料。 |
| Trojan、Shadowsocks、Hysteria 2 | 先确认当前面板和内核提供该组合，按对应结构创建密码或密钥。SS 按加密方法检查密钥格式。Hysteria 2 验证 UDP/QUIC、公网端口及证书。使用对应客户端做连接测试。 |

对于 Certbot，优先采用目标实例正在使用且可验证的 `live` 证书和私钥路径。不要从编号归档文件名猜测可用路径。本机可在当前规范中查 `/server/getWebCertFiles`，远程可查 `/nodes/webCert/{id}`。需要时用 `/server/getCertHash` 读取**公有证书**的叶证书指纹，并与严格校验的 TLS 握手对照。按客户端配置的 SNI 验证域名，IP 与域名可以分开。私钥始终保留在目标机。对已有自签或钉扎方案验证其预期信任方式，保留证书校验。

4. 新建使用 `save_inbound`，省略 `inbound_id`。选 0 时填入新的客户端，选已有客户端时按上面的空入站追加流程执行。已有入站的参数变更先 `get_inbound` 再保留完整对象，按 ID 写回。入站开关走 `set_inbound_enabled`。核对保存响应记录的服务器、ID 和 tag。
5. 新建后 `get_inbound` 回读协议组合、监听位置、路径、归属和客户端身份。`get_client_links(email=...)` 取面板实际生成的节点链接。一个客户端可关联多个入站，按归属、端点、端口和身份筛选。反代场景使用公网映射。用[导出工具](../scripts/export_links.py)的 `--compact` 生成短名，回读后用同一条链接实测。按[回执格式](results.md)同时交付该客户端的通用订阅和 Clash 订阅。
6. 从预期使用位置导入链接，通过真实客户端或等效协议握手把请求转发到已知测试端点。如果只能在服务器调用 `test_outbounds(mode="real")`，注明测点，正确构建对应客户端出站及链式依赖。TCP 可达、TLS 成功、WS 101 和目标 HTTP 响应分别记录能确认的层次。服务无法访问时区分监听、域名解析、证书、反代转发及端口放行。先检查这次创建的对象。扩大到防火墙或 DNS 变更时以用户授权为准。

## 已有客户端

- 加设备时用稳定的客户备注和独立凭据，并绑定用户选定的入站。先用 `get_client` 或 `list_clients` 查重。明确是另建客户端时创建新的身份。共享账户的多入站关系以实际需求为准。
- 追加时长或流量用 `adjust_clients(add_days=..., add_bytes=...)`。固定截止时间或绝对总额需要读完整现值并按该版客户端字段写回。核对毫秒、字节、时区和“首次使用后计时”的负值语义。区分 GB（十进制）和 GiB（二进制）。写后回读生效值。多客户端分别报告结果。
- 对刚建对象的失败恢复，先查它是否已被使用、是否有他人编辑。能够修复时保留同一入站和同一份用户已收到的链接。删除有用户或流量记录的对象之前说明具体影响。

协议字段的版本差异以当前面板和内核为准。[3x-ui 项目](https://github.com/MHSanaei/3x-ui) · [Xray 传输配置](https://xtls.github.io/en/config/transport.html)
