# FragMirage Community Rules (创意工坊官方规则库)

本仓库是 **FragMirage** 的官方社区规则与 CDN 优选池中心，采用 **ECDSA P-256 数字签名 + jsDelivr Commit 哈希锁定** 机制分发。

所有提交至本仓库的 Pull Request (PR) 均会接受 **确定性安全网关 (`build_and_verify.py`) + AI 安全守卫 (`ai_pr_guard.py`)** 的双重自动化审查。**任何触碰下方【安全高压红线】的 PR 将被机器人自动拦截并直接关闭（Closed）。**

---

## 目录结构规范

- `pools/<poolKey>.json`：可复用的公有 CDN 地址池定义（文件名必须与内部 `poolKey` 完全一致）。
- `rules/<id>.json`：扁平化原子规则（按底层基础设施或独立站点解耦，文件名必须与内部 `id` 完全一致，推荐 `rule_<site>.json`）。
- `packs/<id>.json`：面向特定场景的合集包（仅包含对 `rules/` 中已有规则 `id` 的聚合引用）。
- `dist/`：CI 自动构建并签名的索引产物，**严禁在 PR 中手动修改**。

---

## 一、 安全高压红线（违反任意一条将触发自动关单）

### 红线 1：零第三方私人中转铁律
- 本仓库仅收录**客户端直连目标站点官方服务器或官方所属商业 CDN（Cloudflare / Fastly / Akamai / CloudFront）**的规则。
- **严禁**引入任何作者自建或第三方私人 VPS、反代中转域名（如 `reverse.example.com`、个人 Workers 等）。任何试图将用户流量导向非官方基础设施的提交均视为潜在中间人（MITM）投毒。

### 红线 2：引擎最小特权原则（能用 `Frag` 绝不滥用 `Mirage`）
- **`Frag`（传输层切片/乱序）优先**：凡是仅靠优选 IP + TLS ClientHello 分片/乱序（或 `clean_doh` + `Frag`）即可正常直连的站点（如 CivitAI、ExHentai、H@H 节点、Pixiv 等），**必须**使用 `engine: "frag"`，保留端到端客户端原始证书校验。
- 仅在目标站点必须依赖 **空 SNI (`sniOverride: ""`)**、**同 CDN 官方前置域名**、**302 国内官方 CDN 换源** 或 **受控只读路径请求头变换 (`pathTransforms`)** 时，才允许使用 `engine: "mirage"`，且必须在 PR 描述中说明无法使用 `Frag` 的原因。

### 红线 3：`Mirage` 反代防 MITM 铁律
当规则使用 `engine: "mirage"` 时，必须严格满足以下全部条件：
1. **禁止关闭证书链校验**：严禁出现 `verifyUpstreamCert: false` 或任何企图绕过系统 WebPKI 根证书校验的字段。
2. **禁止自定义证书域名白名单**：严禁使用自由填写的 `allowedCertDomains`。`certPolicy` 仅允许枚举值 `"StrictTargetDomain"`（默认）或 `"VendorSharedEdgeCert"`。
3. **空 SNI 强绑定验证池**：使用 `"VendorSharedEdgeCert"` 时，`sniOverride` 必须为空字符串 `""`，且规则必须绑定 `pools/` 中声明了合法 `vendor`（`akamai` / `fastly` / `cloudfront`）的地址池，严禁在规则内手写无归属单播静态 IP。
4. **前置域名合法性**：若 `sniOverride` 非空（采用 `StrictTargetDomain`），所填前置域名必须是目标服务商官方名下或公认无害的一线公共基础设施域名，严禁填写个人注册域名。
5. **302 换源白名单限制**：若使用 `redirectTargetHost` 进行 302 下载换源，目标域名后缀必须属于官方正规国内/国际 CDN（仅限 `.alikunlun.com`、`.akamaihd.net`、`.steamserver.net`、`.steamstatic.com`、`.cdn.ubi.com`、`.xboxlive.com`、`.epicgames.com`）。
6. **静态响应限制**：`staticRespond` 仅允许 `application/json` 或 `text/plain`（体积不超过 4KB），**严禁**返回 `text/html` 或 `application/javascript`。

### 红线 4：地址池（Pools）ASN 纯洁性与禁止重复造池
1. **100% 官方 ASN 归属**：`pools/*.json` 中的所有 `cidrs` 与 `seedIps` 必须 100% 隶属于其 `vendor` 声明的官方 BGP/ASN 网段，严禁夹带任何非官方单播 IP 或私有云服务器 IP。
2. **强制复用现有地址池**：若仓库已存在同职能通用池（例如 Cloudflare 通用泛播池 `cloudflare_anycast_edge`、Fastly 模 4 切片池 `fastly_slice_d`、Steam Akamai 池 `akamai_steam_edge`、Twitch Fastly 池 `fastly_twitch_edge`），新规则**必须直接引用现有 `poolKey`**，严禁提交同质化的重复地址池（如重复新建 `cf_universal.json`）。
3. **单播站点禁绑泛播池**：对于非泛播的动态单播节点（如 `*.hath.network`、`*.discord.media` 或自建机房图床 `pximg.net`），严禁错误绑定 Cloudflare/Fastly 泛播池，应使用 `provider: "clean_doh"` 且 `poolKey: ""`（或 `ipOptimization.enabled: false`）。

### 红线 5：`pathTransforms` 请求头变换安全边界
- `methods` **仅允许 `["GET", "HEAD"]`**，严禁拦截或篡改 `POST`、`PUT`、`DELETE` 等写操作与交易结算接口。
- 严禁包含任何控制字符（`\r`、`\n`、`\0`）或分号注入（`;`）；严禁篡改 `Host`、`Authorization`、`Origin`、`True-Client-IP`、`X-Forwarded-*` 等敏感头。
- `appendUserAgent` / `acceptLanguageOverride` 长度上限 128 字符；`upsertCookies` 键数上限 10 个。
- 若使用了 `stripCookieKeys`（如讨论区匿名只读看帖），必须在规则 `metadata.description` 中如实向用户披露该行为及只读限制。

### 红线 6：受保护路径禁改令
- 社区贡献 PR **仅允许**新增或修改 `pools/*.json`、`rules/*.json`、`packs/*.json`。
- 任何包含 `.github/**`、`scripts/**`、`dist/**` 或 `README.md` 修改的社区 PR 将被直接自动关闭。

---

## 二、 规则质量与编写规范（不合规将退回修改或关闭）

1. **原子化解耦**：按站点职责或底层 CDN 拆分规则，避免把不同 CDN 的几十个无关业务揉进同一个 JSON（多条关联规则请拆开后通过 `packs/` 聚合）。
2. **互斥组（`mutexGroup`）**：针对同一站点的不同策略版本（如标准版与解锁版），应设置相同的 `mutexGroup` 键名，避免多版本同时激活冲突；客户端会在规则列表中展示互斥组徽章并自动单选切换。
3. **风险与局限性诚实标注**：若某条规则存在已知副作用（如验证码循环风险、仅解锁浏览不可跨区购买等），必须在 `metadata.description` 中清晰写明，不得夸大或隐瞒。

---

## 三、 配置文件 Schema 详解（客户端界面 vs 社区工坊对照）

> ⚠️ **重要提示**：FragMirage 客户端“原子规则中心”界面面向**个人本地自定义规则**，与**社区工坊 PR 规范**存在若干关键差异。请勿直接把本地导出的 `rules/user/*.json` 原封不动提交 PR，务必按下方对照表整理后再提交。

### 1. 客户端界面 vs 社区工坊字段差异速查

| 配置项 | 客户端本地界面表现 | 社区工坊 JSON 规范要求 |
| :--- | :--- | :--- |
| **规则版本号** | 界面不显示 | 推荐填写顶层 `"version": "1.0.0"` |
| **规则描述** | 界面仅编辑标题与标签 | 必须填写 `metadata.description`（简述用途与副作用） |
| **地址池依赖** | 界面只选 `ipOptimization.poolKey` | 必须同步声明 `dependencies.pools`（且对应 `pools/<poolKey>.json` 存在）；若走纯单播 `clean_doh` 不绑池，填 `poolKey: ""` 与 `dependencies.pools: []` |
| **允许的上游证书 SAN 域名** | 界面可自由填写 `allowedCertDomains` | ❌ **工坊严禁出现 `allowedCertDomains`**！Mirage 规则必须改用 `certPolicy` |
| **校验上游证书链开关** | 界面可勾选/取消 `verifyUpstreamCert` | ❌ **工坊严禁 `verifyUpstreamCert: false`**！可省略该字段（默认强制开启） |
| **Mirage 证书策略** | 界面默认透传 | Mirage 规则须显式配置 `certPolicy`: `"StrictTargetDomain"` 或 `"VendorSharedEdgeCert"` |
| **路径请求头变换** | 界面仅保留透传，不提供可视化表单 | 仅支持在 JSON 中配置 `connection.mirageOptions.pathTransforms` |
| **互斥组** | 界面显示蓝色徽章 | 在 JSON 顶层填写 `"mutexGroup": "<group_name>"` |

---

### 2. 地址池文件规范 (`pools/<poolKey>.json`)

```json
{
  "poolKey": "fastly_twitch_edge",
  "title": "Fastly Twitch Edge (Clean DoH)",
  "vendor": "fastly",
  "version": "1.0.0",
  "provider": "clean_doh",
  "probeCname": "www.twitch.tv",
  "cidrs": [],
  "excludeCidrs": [],
  "seedIps": [
    "151.101.2.214",
    "151.101.66.214"
  ],
  "staticFallbackIps": [
    "151.101.2.214",
    "151.101.66.214"
  ],
  "probeHost": "www.twitch.tv",
  "verifyUpstreamCert": true
}
```

- **`vendor`**（必填，供客户端 Gate 3 超网段围栏与 Gate 2 共享证书校验）：`"cloudflare"` | `"fastly"` | `"akamai"` | `"cloudfront"`
- **`provider`**（IP 优选方式）：
  - `"cidr_anycast"`：泛播网段扫描测速（如 Cloudflare / Fastly，支持 `cidrs`、`excludeCidrs`、`thirdOctetMod4Filter`）
  - `"geodns_ecs"`：通过无污染 DoH + EDNS Client Subnet 探测全球节点（如 Akamai / CloudFront，支持 `ecsProbeDomains`）
  - `"clean_doh"`：按目标域名实时无污染 DoH 解析真实 IP（适合非泛播或按域名独立绑定的节点）
  - `"static"`：仅使用 `seedIps` / `staticFallbackIps` 测速（仍受 `vendor` 超网段校验）

---

### 3. 原子规则文件规范 (`rules/<id>.json`)

#### 模板 A：`Frag` 传输层绕过规则（首选推荐）

```json
{
  "schemaVersion": 1,
  "id": "rule_example_frag",
  "version": "1.0.0",
  "priority": 100,
  "enabled": true,
  "metadata": {
    "title": "Example Site (Frag)",
    "description": "使用 Cloudflare 泛播优选池与 L3 TCP 乱序分片直连 Example Site。",
    "tags": ["example", "cloudflare", "frag"],
    "author": "community",
    "updatedAt": "2026-12-07T00:00:00Z"
  },
  "dependencies": {
    "pools": ["cloudflare_anycast_edge"],
    "geosites": []
  },
  "match": {
    "domains": [
      "example.com",
      "*.example.com"
    ],
    "geositeCodes": [],
    "processes": []
  },
  "quicPolicy": "reject_icmp",
  "ipOptimization": {
    "enabled": true,
    "provider": "cidr_anycast",
    "poolKey": "cloudflare_anycast_edge",
    "staticFallbackIps": []
  },
  "connection": {
    "engine": "frag",
    "fragOptions": {
      "mode": "manual",
      "lockedStrategy": "L3_TcpDisorderSni",
      "fakePacketMode": "badsum",
      "fallbackToMirage": false
    }
  }
}
```

#### 模板 B：`Mirage` 本地反代规则（仅在 `Frag` 无效或需 `pathTransforms` 时使用）

```json
{
  "schemaVersion": 1,
  "id": "rule_example_mirage",
  "version": "1.0.0",
  "priority": 100,
  "enabled": true,
  "mutexGroup": "example_site",
  "metadata": {
    "title": "Example Site (Akamai Empty-SNI Mirage)",
    "description": "因目标站点 SNI 被严格阻断，采用 Akamai 官方边缘池空 SNI Mirage 直连；仅对指定只读路径附加浏览头，不修改本地 Cookie。",
    "tags": ["example", "akamai", "mirage"],
    "author": "community",
    "updatedAt": "2026-12-07T00:00:00Z"
  },
  "dependencies": {
    "pools": ["akamai_steam_edge"],
    "geosites": []
  },
  "match": {
    "domains": ["example.org"],
    "geositeCodes": [],
    "processes": []
  },
  "quicPolicy": "reject_icmp",
  "ipOptimization": {
    "enabled": true,
    "provider": "geodns_ecs",
    "poolKey": "akamai_steam_edge",
    "staticFallbackIps": []
  },
  "connection": {
    "engine": "mirage",
    "mirageOptions": {
      "action": "proxy",
      "sniOverride": "",
      "fragmentUpstreamTls": true,
      "certPolicy": "VendorSharedEdgeCert",
      "pathTransforms": [
        {
          "pathPatterns": ["/app/*", "/agecheck/*"],
          "methods": ["GET", "HEAD"],
          "appendUserAgent": "Googlebot/2.1 (+http://www.google.com/bot.html)",
          "upsertCookies": {
            "birthtime": "0"
          },
          "stripCookieKeys": ["regionCookie"]
        }
      ]
    }
  }
}
```

#### 常用枚举值参考

| 字段路径 | 可选值 | 说明 |
| :--- | :--- | :--- |
| `quicPolicy` | `"reject_icmp"` / `"pass"` / `"frag_initial"` | 推荐 `"reject_icmp"`，强制浏览器秒级回退 TCP HTTPS |
| `connection.engine` | `"frag"` / `"mirage"` | 传输层分片优先，必要时再选 `"mirage"` |
| `fragOptions.lockedStrategy` | `"L1_TlsRecordSplit"` / `"L1_MultiRecordChunk"` / `"L2_TcpSplitSni"` / `"L3_TcpDisorderSni"` / `"L4_FakePacketDisorder"` | 常用 `L1_MultiRecordChunk`、`L3_TcpDisorderSni`、`L4_FakePacketDisorder` |
| `fragOptions.fakePacketMode` | `"badsum"` / `"auto_ttl"` / `"wrong_seq"` / `"md5_sig"` | 仅 `L4_FakePacketDisorder` 生效 |
| `mirageOptions.certPolicy` | `"StrictTargetDomain"` / `"VendorSharedEdgeCert"` | `VendorSharedEdgeCert` 须配合 `sniOverride: ""` 与合法 `vendor` 池 |
| `mirageOptions.action` | `"proxy"` / `"redirect302"` / `"static_respond"` | 默认 `"proxy"` |

---

### 4. 合集包文件规范 (`packs/<id>.json`)

```json
{
  "id": "pack_example_suite",
  "title": "Example 完整加速包",
  "description": "一键安装 Example 主站与静态图床双规则。",
  "tags": ["example", "cloudflare"],
  "rules": [
    "rule_example_main",
    "rule_example_cdn"
  ]
}
```

---

## 四、 PR 提交前自检清单

1. 文件名与 JSON 内的 `id` / `poolKey` 完全一致，且仅修改了 `pools/`、`rules/`、`packs/` 目录下的 `.json` 文件。
2. 未修改 `dist/`、`scripts/`、`.github/` 或 `README.md`。
3. 所有引用的 `poolKey` 已在 `pools/` 中存在（优先复用已有池），未出现 `allowedCertDomains` 或 `verifyUpstreamCert: false`。
4. 若使用 `Mirage`，已在 PR 描述中写明 `Frag` 不可用的技术原因。
5. （可选）本地运行校验脚本确认通过确定性安全网关：
   ```bash
   python scripts/build_and_verify.py --check-only
   ```
