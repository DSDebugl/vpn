# DSVPN (iOS 26+)

基于 Cloudflare WARP 与 Mihomo（Clash.Meta）内核的极简高速 iOS VPN 客户端（仅支持 iOS 26.0+），支持自动推荐协议（AmneziaWG / MASQUE / WireGuard）、首节点秒连、On-Demand 断线自动重连与前台断流无感热切换。

## 分流实现（v2.0.34 起）

分流不再把 JSON 规则交给扩展解码，而是主 App 编译、扩展只读映射：

| 阶段 | 位置 | 产物 |
|---|---|---|
| 下载解析 | `App/Services/SplitRuleFetcher.swift` | `sub-<id>.json`（按订阅单独保存，带行数/规则数/字节预算） |
| 优先级裁决与编译 | `SplitRuleStore.compileAndPublish` | `split-rules/policy-v1.idx`（固定路径单文件原子替换） |
| 只读查询 | `Shared/Models/SplitRuleIndex.swift` | `mmap` 打开，加载时校验 SHA-256 与所有表边界 |

关键约束：

- **索引不是 JSON。** 换个序列化格式但仍在扩展里全量解码，收益有限。扩展只做二分查找，不重建 `Set<String>`。
- **域名按订阅顺序匹配**，区分 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`；旧版把 DIRECT 精确域名并成后缀、并丢弃 PROXY 域名，属于错误行为，已修正。
- **`currentRevision()` 只读文件头，是变更提示而非校验。** 运行中的扩展继续使用已验证的旧映射；只有新加载或显式重载才做完整 SHA-256 校验，因此绝不允许就地改写索引文件。
- **编译失败保留上一版。** `compileAndPublish` 抛错时不写文件，App 显示“规则未发布”，扩展继续执行旧策略，不会出现“界面已更新、实际未生效”。
- **IP 压缩不填补空隙、不截断规则。** 超出系统路由预算时在安装阶段显式报错，而不是静默放宽或丢弃规则。
- **系统排除路由不参与规则真相。** 明文 DNS 解析出的地址不会被当作直连凭据（共享 IP 会放大影响）；`FINAL = DIRECT` 时若受保护的代理/拒绝路由无法在预算内表达，直接拒绝应用并提示改用代理兜底。
- **未覆盖的直连 TCP 首次仍走隧道。** 只有 UDP 有用户态直连分支（`Scheme B`），后续连接才可能因系统路由生效而直连。UI 日志会标注“直连未由系统旁路”。

### 真机验收要点

对比全局与分流模式，分别记录 **App 与 PacketTunnel** 的 `phys_footprint` 峰值；覆盖冷启动、热更新、连续切节点三种路径。切节点不应重新解码规则，反复热更新后稳定值不应持续增长。若进程被终止，请用同一时刻的 Jetsam 日志确认进程与原因，不要仅凭断线推断。

## 构建说明

### 1. 本地构建
```bash
bash Scripts/bootstrap.sh
open DSVPN.xcodeproj
```

### 2. GitHub Actions 无签名 IPA 打包
推送到 `main` 分支或手动触发 `.github/workflows/ios-ipa-build.yml` 即可在 `macos-26` 上自动构建并输出 `DSVPN-unsigned.ipa`。

### 3. 自签安装权限说明（重要）
无签名 IPA 不包含签名与权限描述，自签时请使用 **TrollStore（巨魔）**、**付费个人开发者证书** 或 **企业证书**（免费 Apple ID 无 Network Extension 权限），并确保保留/注入以下三项权限：
- `com.apple.developer.networking.networkextension`: `["packet-tunnel-provider"]`
- `com.apple.security.application-groups`: `["group.com.DSVPN.app"]`
- `keychain-access-groups`: `["$(AppIdentifierPrefix)com.DSVPN.app.shared"]`
