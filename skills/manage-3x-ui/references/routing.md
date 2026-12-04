# 路由与分流

在已接入的 3X-UI 上，可以用节点管理入口的 `route_form` 打开表单，按网站或用户选择已有出口。加密回执 `route_submit` 会检查运行中节点、用户绑定和出站身份，再应用并回读。结果卡展示核心的选路测试。核心选路结果与客户端实连分别报告。

日常查看用技能首页的 `panel.inChat(nodeRepl,{mode:"routes",connection:名称})`。插入普通分流规则时同一个入口支持 `route_preview` 与 `route_apply`。预览只读取；用户明确要求添加时用 apply。传实际 `rules`、可选的一基插入位置 `before`（默认追加）和 `samples`，例如：

```js
{mode:"route_preview",connection:"实际连接名",before:3,
 rules:[{type:"field",domain:["domain:example.org"],inboundTag:["实际入口"],outboundTag:"实际出口"}],
 samples:[{form:{domain:"www.example.org",port:"443",network:"tcp",inboundTag:"实际入口"},expectedOutbound:"实际出口"},
          {form:{domain:"example.net",port:"443",network:"tcp",inboundTag:"实际入口"},control:true}]}
```

模板和运行态并行读取。同批样本与 Geo 数据校验并行。应用前检查模板漂移，应用后回读模板、运行规则、Xray 状态和样本。返回的 `persisted`、`runtimeMatched` 和每项 `passed` 分别代表持久化、运行态和选路模拟。空样本表示没有做命中验证。改序、删除、增加出口或均衡器使用下方按实际配置操作的流程。

## 将需求翻译成规则

先确定执行分流的 Xray、入口范围、匹配条件和目标出口。例如“香港的手机访问 example.org 走美国”，要确认“手机”对应哪个客户端或入站，并在**香港实例**验证美国出口的实际 tag。远程服务器名、客户端节点的入站 tag、路由的 `outboundTag` 是不同对象。若目标出口尚不存在，先核对用户是否已提供可用的上游、是否授权建立该出口。缺少关键参数时只询问缺失项。

| 需求 | 写入内容 |
| --- | --- |
| 某个域名及其子域走指定出口 | `domain:example.org`。仅精确域名用 `full:example.org`。范围限定在一个入口时加该入口的 `inboundTag`。 |
| 国内域名或国内目标 IP 直连 | 写两条分别带 `domain` 与 `ip` 的规则并保留相同的入口范围。Xray 对不同条件字段取交集。核查域名可见性、Geo 文件和现有 `domainStrategy`。 |
| 某个客户端走特定出口 | 用实际客户端标识设置 `user`。必要时叠加 `inboundTag`，验证样本中的 `email` 与该客户端一致。 |
| 仅指定入口的剩余流量走代理 | 在该入口的例外规则之后加入口范围的兜底。全局首个出站及其他入口的回退顺序原样保留。 |
| 多条出口按策略分摊 | 在 `routing.balancers` 中核对或建立目标组，逐个展开 selector 前缀命中的实际出站，检查策略所需的观测器及回退出口。规则写 `balancerTag`。固定出口写 `outboundTag`，两者择一。 |

普通规则按顺序判断，首个匹配项决定出口。无匹配且没有其他接管机制时使用第一个出站。若模板有 `routing.script`，先核对脚本的实际选路权。评估更宽的域名后缀、Geo 分类、IP 段、端口范围和入口兜底可能遮蔽的规则，保护现有管理 API、DNS、内网和例外规则的优先级。域名经 `IPIfNonMatch` 解析依赖首轮无匹配条件，显式全流量兜底可能改变这个结果。按需求验证域名样本和直接 IP 样本。[Xray 路由规范](https://xtls.github.io/en/config/routing.html)

## 读、改、写

1. 对正确实例取 `get_xray_config(kind="template")`，保留原始响应以备比对。解出 `xraySetting`、`inboundTags`、`outboundTestUrl`。用 `kind="running"` 核对实际注册的标签、订阅生成的出站、现有选路等。默认模板和运行时生成的 inbounds 都不能充当持久化模板。中央工具没有远程选择器时，先找远程实例专用连接或已文档化的目标接口。
2. 写前用现有运行核心取得对照样本的原结果。使用 Geo 分类时查本版 `/xray/geodata/validate`，例如 `POST` 提交 `form: {tokens:"geosite:cn", kind:"domain"}`。IP 分类单独传 `kind:"ip"`。仅对实际使用的分类做检查。
3. 从最新模板保留所有未知字段、出站顺序、凭据引用、DNS、观测器、已有规则和原测试 URL。新增出站和对应规则应一起形成一份一致模板。检查出站 tag 的唯一性、链式出站依赖和回环。常规新增规则用下方工具检查相同条件、重复提交和并发编辑。改序、改出口、删除只修改明确定位的规则。如果规则是多个入口共用的，先计算拆分后的作用范围。
4. 写前再读完整可编辑模板和相关标签，与基线比对。有漂移就重算优先级及差异。调用 `update_xray_template({xray_setting: 修改后的完整模板, outbound_test_url: 原值})` 一次。该工具会应用配置，写完先查实际状态再判断是否还需要单独重载。对只看方案、预览、干跑的请求，输出差异与测试矩阵即完成。
5. 回读模板、运行中配置和 Xray 状态，并执行下节的命中及对照测试。写入超时先核对变更是否已生效。恢复有误变更时比较“当前、自己写入的版本、写前基线”。如果仍是本次版本，可恢复受影响内容及原顺序，否则在最新模板上只撤销可归属的修改。整份配置接口没有原子条件写时，两次读取之间仍可能发生并发覆盖。遇到持续漂移应报告具体冲突。恢复后也要复测。

### 内存中的普通规则插入工具

[panel.cjs](../scripts/panel.cjs) 是不访问网络和磁盘的 CommonJS 模块，可在 Node 中 require。在 Codex 的 MCP 执行环境中，可以读取本技能固定脚本的源码，用 `new Function("module", source)(moduleObject)` 加载到 `{exports:{}}`。只加载安装目录中的脚本，MCP 返回值作为 JSON 数据传入。模板和返回的 `payload` 留在执行环境里。

```js
// 示例数据中的位置和名称应换成目标实例的实际值。
const plan = panel.planInsert(firstRead, freshRead, {
  before: 3,
  rules: [{
    type: "field", inboundTag: ["hk-entry"],
    domain: ["domain:example.org"], outboundTag: "us-exit"
  }]
});
```

`before` 从 1 开始，规则数加 1 表示追加。可一次传入多条有序规则。模板以外的有效标签可从同一实例的运行态取得，分别放入 `runtimeOutboundTags`、`runtimeInboundTags`。仅 `ready` 带有可直接传给专用 MCP 写工具的 `payload`。结果 `unchanged` 表示已存在同等规则，随后核对实际命中。`stale` 表示需重新读取。`review` 给出需要重新定位的原因和相关行号。工具只对可确定的覆盖关系作判断，复杂重叠交给运行中核心及样本验证。

## 选路和实际连通性

- 在本版 OpenAPI 中查 `/xray/routeTest`。当前接口通过 `call_api({method:"POST",path:"/xray/routeTest",form:{domain:"www.example.org",port:"443",network:"tcp",inboundTag:"hk-entry"}})` 模拟选路。按实际规则传 `ip`、`protocol` 或 `email`。表单值用字符串。读取 `matched` 和 `outboundTag`。若返回无显式命中，结合该核心的实际回退配置说明。均衡器结果按可选成员、当前策略及需要时的 `/xray/balancerStatus` 验证。
- 至少选一条应命中样本，以及能检出本次误改的对照。例如同一入口下未列入的域名，或相同域名从另一入口访问。对照应与写前结果一致。按规则必要时加边界 IP、主域/子域或 UDP 样本。测试 API 不发业务流量。
- 单出口可用 `test_outbounds(mode="real")` 验证其连通性，链式出站按接口传入依赖。证明整条分流路径时从指定入口发送实际请求，通过可辨认的出口特征或这次会话的路由记录核对结果。阻断规则用命中证据加实际阻断现象。缺少出口归属证据时，分别标明已匹配和已连通的部分。

## S-UI 原生链接导入

用户提供单条节点链接并要求添加出站时，使用 `SuiSession.request("linkConvert", values={"link": link})` 走 S-UI「外部链接」的转换接口。转换只返回出站草稿。用户提供名称时覆盖 `tag`，留空沿用面板从链接生成的标签。回读同一面板的出站配置以复用相同出站，并为不同配置避开已占用的标签。确认要添加后用 `session.save("outbounds", outbound)` 新增，再按实际标签回读并测连通性。只有另行指定了分流规则才修改路由。链接和转换结果含凭据，回执和公开日志只带出站名、协议和验收状态。

在隔离的 S-UI v1.6.9 上验证了 Trojan + gRPC 链接的转换和保存。转换后出口列表保持原状，明确保存后回读到原协议、端口、标签和 gRPC 服务名。

公网 S-UI v1.6.9 已验证新增出站和按用户分流。应用后用原订阅的配置分别连接目标用户的入站和其他用户的对照入站。两边请求均返回 HTTP 204，目标出口显示 US，对照仍显示 HK。两种原订阅仍包含相应节点。面板出站测速与这组客户端对照分别报告。

正式卡只提交一次。后台以同一张表单和选项识别重复提交，仍检查面板现状并先测出站，再写入规则和回读。结果卡用日常语言说明谁使用规则、哪些节点适用、什么时候走哪个出口。面板里的规则位置和 HTTP 测试状态放进技术详情。流向默认循环播放，支持暂停和系统减少动态效果设置。客户端抽测标明实际发起的入站和实测出口。没有覆盖指定域名的实测样本时，结果只展示配置路径和出站测试，客户端路径标为待实测。
