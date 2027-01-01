# Bot 与 SubHub 对接说明（v2.0.0）

在各自项目中将依赖改为 `"subconverter-clash-core": "github:cc032191/subconverter-clash-core#v2.0.0"`，同步更新锁文件。

## 从 1.x 迁移到 2.0

1. 主备转换器都应输出顶层 `proxies` 列表，关闭 `provider=true`。只要顶层出现 `proxy-providers`，无论是 HTTP、文件、内联节点还是混合配置，整份配置均返回 `clash_structure_invalid`。策略组也不能通过非空 `use` 或 `include-all-providers: true` 引用节点提供者。ACL4SSR 的 `rule-providers` 分流规则不受影响。
2. 删除 `restoreInsecure` 参数。核心库不会主动打开跳过证书验证。官方已经开启时保留，但原始链接明确要求校验证书时依然强制校验。
3. 移除 `preserveClashAliases` 的导入和调用。新版使用普通对象处理 YAML，先解析合并键和长整数，再删除顶层 DNS。输出的注释、缩进、引号、锚点名称可能变化。循环引用、别名超限、未解析的引用及有歧义的字面量 `<<` 键会触发 `clash_yaml_invalid`。清理旧的 `clash_alias_error`、`clash_dns_strip_failed` 分支。
4. **Bot** 在 `services/clash-notice-groups.ts` 和 `services/accelerator-clash.ts` 去掉旧引用辅助函数。下发个人公告时按原有策略选组，创建新组和新成员数组，只替换目标组，保留其首选项。不要将个人到期信息写入共享缓存。预览改为读取顶层节点，更新提供者相关用例。
5. **SubHub** 继续使用 `transformSections` 插入提示。回调收到按条目复制的节点和策略组，需要返回改动的数组。纯提示订阅继续传空来源、`proxies: []` 和 `allowEmptyNodes: true`。保留对主备转换失败及已有缓存的处理。

升级时让渲染版本 19 进入缓存键。请用普通订阅、个人公告、部分缺失和主备切换分别验收。旧缓存的未知覆盖率仍可交给 `evaluateClashCoverageUpdate` 比较。

**升级依赖时一起改保存和转换两个入口。** 保存只检查分享链接的基本格式，Clash 转换单独判断哪些节点可以交付。用 `clashMarkers.entries` 构造数据库记录会漏存节点。两处都无需传入 `unverifiedBehavior`。

## 保存节点池或来源

```ts
import { parseNodeSourceForStorage } from 'subconverter-clash-core'

// 如果整份订阅使用 Base64 编码，先沿用项目现有的解码逻辑。
const rows = parseNodeSourceForStorage(decodedText)
const links = rows.map(row => row.data)
```

- 一行一条，忽略空白行和整行 `#` 注释。保留顺序和重复项。`data` 只去掉行首行尾空白，包含凭据，供保存和 Base64 分发使用。需要回显原始排版时另存原文。
- `type` 为规范化协议名，`name` 为分享名称，缺省时用“线路 N”。`lineIndex` 从 0 数物理行，`sourcePosition` 从 1 数节点。
- 空列表、无协议头、缺少连接内容、HTTP(S) 地址、本地控制类型或检测到一行多链时抛出 `SubconverterCoreError`，错误码为 `clash_source_node_invalid`。向管理员显示错误消息，保留上次保存的完整数据。空列表没有行号。
- 允许先保存暂时不支持的协议、缺少 TUIC 密码、证书指纹或跳端口有问题的链接。保存成功只表示格式通过。原始链接和含凭据的对象不要写入日志或预览响应。

## 生成 Clash

```ts
import { prepareClashConverterSource, processClashProfile } from 'subconverter-clash-core'

// 按实际交付顺序合并已保存的节点，保留所有原始位置。
const sourceText = links.join('\n')
const prepared = prepareClashConverterSource(sourceText)
const converted = await convertToClash(prepared.sourceText)
const result = processClashProfile(converted, {
  sourceText,
  clashMarkers: prepared.clashMarkers,
  preserveSourceOrder: true
})
```

`convertToClash` 由调用方提供。沿用各自已有的模板、提示节点、策略组和输出参数。只把临时副本发给转换器，传回核心库的 `sourceText` 必须保留全部原始节点。

| 场景 | 处理结果 |
| --- | --- |
| Hysteria2 查询参数写成 `ports=3000,` | 转换副本修成 `ports=3000`，原文不变 |
| 部分节点无法核对，或端口、有效指纹参数冲突 | 仅跳过相应节点，继续发送其他线路 |
| 全部无法核对 | 准备阶段抛出首个具体错误，停止请求转换器。纯提示订阅沿用原有空输入分支 |
| 转换器又漏掉了部分节点 | 与本地跳过项合并，按原始顺序记录在 `result.coverage.missing` |
| 转换器改错凭据、地址、端口或证书指纹，或返回损坏的配置 | 拒绝该转换结果，不覆盖正常成品 |

`prepared.clashMarkers?.skipped` 按从 0 起算的原始行号索引。每项含 `code`、`protocol`、`index`、`name` 和 `reason`。最终覆盖率的 `total` 含跳过项，`missing[].index` 是从 1 起算的原始节点序号。转换器遗漏的条目可能没有 `reason`。不要重复累加两个列表。使用 `CLASH_RENDERER_VERSION`（本次为 19）参与缓存键，保持同版本完整缓存和更好部分缓存的保护。

## 两个项目分别要改的地方

- **Bot** 在 `routes/proxy-nodes.ts` 用保存接口替代保存时的 Hysteria2 参数校验，保留节点池的数量、重复和并发编辑规则。`services/subscription-converter-output.ts` 删除 `unverifiedBehavior` 和旧的 `clash_source_all_unverified` 分支。按完整的节点位置表映射缺失项，保留原有覆盖率统计。
- **SubHub** 在 `server/parse-nodes.ts` 解码后调用保存接口。保留项目的记录 ID 生成和 `format: 'uri'`，把每一行的 `data` 写入快照。若原 ID 依赖完整连接身份，给无法提取身份的记录使用稳定的本地 ID，避免以身份核对作为保存门槛。`server/converter.ts` 只在生成 Clash 时准备副本。`server/converter-output.ts` 使用原始节点数组映射缺失项，需要展示原因时一并保留 `reason`。

联调时准备 100 条链接，在第 63 条放入缺少密码的 TUIC。应保存 100 条，Base64 仍有 100 条。若其余 99 条全部转换成功，Clash 有 99 条，覆盖率为 99/100，缺失序号为 63。再分别验证全异常输入、转换器遗漏以及凭据被改错的结果。
