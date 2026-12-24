# c2pa-verify：第二轮查重、参考实现与测试语料清单

- 作者：guangting0905
- 查重快照：2026-12-24，mooncakes.io 全量 4,734 个模块 / 42,638 个包
- 对应申报书：`c2pa-verify_申报书.md`

## 一、查重结论

### 1. 查重方法

1. 拉取 `https://mooncakes.io/api/v0/modules` 全量模块（名称、版本、描述、keywords、仓库地址、创建时间）。
2. 对名称、描述、keywords 做词边界匹配，再调用官方 `https://mooncakes.io/api/v0/search?kw=...&limit=20` 做全文复核；对最近邻读取详情与 GitHub README。
3. 对 0 命中的词，另用同义词与相邻词复扫，避免“换个说法就漏掉”。

### 2. 关键词命中（2026-12-24）

| 查询词 | 全量词边界命中 | search API | 说明 |
|---|---:|---:|---|
| `c2pa` | 0 | 0 | 无同名/同功能模块 |
| `content credentials` | 0 | 结果均为无关噪声 | 无 Content Credentials 实现 |
| `jumbf` | 0 | 2（`suica/jxl`、`superbigcup325/jumbit`） | `jxl` 是 JPEG XL 解码器（README 明确为 jxl-oxide 的 WIP 移植）；`jumbit` 是 zoxide 类目录跳转 CLI，与 JUMBF 无关 |
| `claim signature` / `hard binding` | 0 | 0 | 无 C2PA claim/绑定语义实现 |
| `cose` | 多个（`moonbitstack/mooncred`、`Hhsqoo/cose` 等） | 多个 | 通用 COSE 原语，不含 C2PA manifest/claim/asset 绑定 |
| `x509` / `cbor` | 多个（`mooncred`、`mooncrypt` 等） | 多个 | 通用证书/CBOR 原语，可作底座 |
| `watermark` | 多个（含 `yuzhiblue/moon-watermark`） | 多个 | 水印嵌入/提取，不是可验证的来源声明 |

### 3. 最近邻模块逐项核验

| 模块 | 版本 / 下载量（约） | README/描述实际能力 | 与本项目边界 |
|---|---|---|---|
| `moonbitstack/mooncred` | 0.10.0 / 2.53 万 | MoonBit 凭证格式：JWT/JWK/JWS/JWE/JOSE/COSE/CWT/CBOR/X.509/CSR/CRL/OCSP 等原语 | 仅原语，不解析 C2PA JUMBF、不实现 claim/assertion 结构与资产硬绑定；本项目首选底座 |
| `moonbitstack/mooncrypt` | 0.7.0 / — | 纯 MoonBit 密码学算法（哈希、ECDSA、RSA、AES 等） | 算法层；不涉及 C2PA 语义 |
| `yuzhiblue/moon-watermark` | 0.1.23 / 333 | 可见/不可见可追踪水印的嵌入与提取（仓库 README 返回 404，按包描述与关键词判断） | 水印是“我打标”，不是“任何人可验证的来源凭证”；无 manifest/签名/哈希绑定 |
| `suica/jxl` | 0.1.1 / 140 | 纯 MoonBit JPEG XL 解码器，README 标注 work in progress | 只在容器层接触盒子解析；不处理 C2PA claim、签名与信任 |
| `superbigcup325/jumbit` | 0.1.3 / — | zoxide 类目录跳转 CLI | 同名巧合，无关 |
| `mizchi/experimental_crypto` | 0.0.2 / — | 实验性 crypto/PKI/JOSE，README 自称非生产 | 原语层，无 C2PA |

**结论：查重风险低。** 截至快照，mooncakes.io 没有 C2PA 清单解析、签名校验、资产硬绑定或 Content Credentials 报告类模块。残余风险：评审若把“可验证凭证”泛化为同一类，需在 README 首段写清“C2PA ≠ 水印，也不是 JWT/SD-JWT”；另有 Rust/JS 的既有实现，但不在 MoonBit 生态内。

## 二、参考实现与规范（均只作规范/行为对照）

| 名称 | 链接 | 许可证 | 用途 | 备注（2026-12-24 核对） |
|---|---|---|---|---|
| C2PA Technical Specification 2.5 | https://c2pa.org/specifications/specifications/2.5/specs/C2PA_Specification.html | 规范文档；页面授权以官网为准 | 唯一规范基线（2.5，2026-10；前版 2.4 2026-04、2.3 2025-12） | 含 Validation 章节与 Appendix D 状态码 |
| C2PA Explainer / Implementation Guidance | https://spec.c2pa.org/specifications/ | 文档 | 理解信任模型与实现建议（非规范性） | Guidance 2.2 更新于 2025-12-11 |
| ISO/IEC 19566-5 (JUMBF) | ISO 标准（付费文本；公开说明见 C2PA 规范引用） | 标准 | JPEG Universal Metadata Box Format | 盒子结构、内容类型 UUID、superbox/description box |
| RFC 8949 CBOR / RFC 9052 + 9053 COSE / RFC 5280 X.509 | IETF RFC | 公开标准 | claim、COSE_Sign1、x5chain | 均由 `mooncred`/`mooncrypt` 提供或补齐 |
| `contentauth/c2pa-rs` | https://github.com/contentauth/c2pa-rs | **MIT + Apache-2.0**（仓库根有 LICENSE-MIT、LICENSE-APACHE；GitHub API 显示 NOASSERTION 是双许可导致） | 行为对照、结构参考、测试夹具 | 约 469 stars，2026-12-24 仍在更新；`sdk/src` 含 `claim/`、`cose_validator.rs`、`asset_handlers/` 等 |
| `contentauth/c2patool` | https://github.com/contentauth/c2patool | Apache-2.0 | 差分测试 oracle：读取 summary/low-level JSON、添加 manifest | 约 188 stars，2026-12-23 仍在更新 |
| `contentauth/c2pa-conformance-tool` | https://github.com/contentauth/c2pa-conformance-tool | 仓库有 LICENSE（具体条款以仓库为准） | 对照官方 Conformance Trust List / ITL / 测试证书与 conformance rubrics 的行为 | 浏览器端 WASM 验证器；不复制代码/资产 |
| `contentauth/c2pa-attacks` | https://github.com/contentauth/c2pa-attacks | Apache-2.0 + MIT | 生成带 C2PA manifest 的对抗样本，做安全负向测试 | README 说明用于安全测试 Content Credentials 应用，2026-12-22 更新 |
| `contentauth/c2pa-python` / `c2pa-js` / `c2pa-node` | 各自仓库 | Apache-2.0 / MIT / MIT | 生态参考，不作为依赖 | 均为 FFI/绑定路线，本项目不复用 |

### 规范要点（已读 C2PA 2.5 HTML 后摘录，供实现对照）

- 嵌入位置：JPEG 用 APP11 段；PNG 用 `caBX` chunk；WebP 属 RIFF 兼容文件，manifest store 写入标识为 `C2PA` 的 chunk，并应作为首个 RIFF 头 chunk 的最后一个子 chunk。
- PNG 排除区间需覆盖包含 JUMBF 的 chunk 的 Length 与 `'caBX'` 类型；JPEG APP11 可将 APP11 段列入排除区间。
- 标准 manifest 必须有且仅有一个内容硬绑定断言（`c2pa.hash.data`、`c2pa.hash.boxes`、`c2pa.hash.collection.data`、`c2pa.hash.segment`、`c2pa.hash.bmff.v3` 之一）；缺失应拒绝。
- claim 签名使用 COSE_Sign1，payload 为 claim 的 CBOR 序列化，detached 内容模式；可带 RFC 3161 时间戳（本项目首版不验时间戳，仅如实标注）。
- 规范区分“工具/validator 配置的信任列表”与“C2PA Trust List”；本项目只接受调用方传入的 PEM 信任锚，不内置官方列表。
- 2.5 新增：多部分资产（如 Motion Photo）、Update Manifest 中的时间戳与吊销信息、`c2pa-kp-claimSigning` EKU、新的 digitalSourceType 等。均列为首版“不支持/不宣称”。

## 三、测试语料与验证策略

### 1. 官方/社区测试资产

- `contentauth/c2pa-rs` 的 `sdk/tests/fixtures/`（约 116 个条目，含 `C.jpg`、`CA.jpg`、`CACA.jpg`、`CACAE-uri-CA.jpg`、`IMG_0003.jpg`、`MultiPage.tif` 等）；另有 `sdk/tests/known_good/` 与 `test_reader.rs`、`test_failures.rs`、`test_builder.rs`、`schema_validation.rs` 等测试入口。
- `contentauth/c2patool`：对本项目 3 种格式生成 signed 样本并导出 summary/low-level 报告，作为差分 oracle。
- `contentauth/c2pa-attacks`：生成对抗样本，覆盖错误声明/注入字段等负向场景。
- `c2pa-conformance-tool`：参考其“Test Certificate Mode / Conformance Rubrics”思路，理解测试根与官方信任列表的区分（只读对照，不复用代码）。

**使用边界**：c2pa-rs 与 c2pa-attacks 为 MIT/Apache-2.0；但具体图片资产可能各有来源与第三方权利。只把许可清晰的资产（或自造/用 `c2patool` 现场生成的文件）纳入仓库，来源与许可证逐项写入 `NOTICE`；其余在 CI 中拉取或本地生成，不进提交历史。

### 2. 自建测试矩阵

| 层次 | 样本/断言 | 预期 |
|---|---|---|
| 正向 | 自签根 + 测试叶证书签发的 JPEG/PNG/WebP（含 `c2pa.actions`、1 个 ingredient、`c2pa.hash.data`） | 签名有效、哈希匹配；若信任锚传入且匹配则 `trusted=true`，否则 `signature_valid=true, trusted=false` |
| 篡改 | 像素位翻转、尾部追加、删除/替换 C2PA chunk、修改 claim 内 actions、替换证书链、改变 x5chain 顺序、重复 manifest | 必须失败并给出具体状态码/位置；不静默通过 |
| 算法 | ES256/ES384/ES512 正样本；RSA/EdDSA、未知 alg | 已支持则通过；不支持则显式 `unsupported` |
| 结构 | JUMBF 长度越界、CBOR 非法、box 嵌套过深、截断 PNG chunk、WebP chunk 非末位 | 拒绝且不崩溃（资源上限：最大文件、最大 box 深度、最大 manifest 大小） |
| 差分 | 对同一语料比较本项目 JSON 与 `c2patool` 的验证结论/失败阶段 | 结论一致；差异逐条记录为已知限制 |
| 模糊 | 针对 JUMBF/CBOR 解析器的变异输入（低频、进 CI 慢测） | 无 panic、无越界、超时可控 |

### 3. CLI / API 最低验收线

- `c2pa-verify report <file>`：可读报告 + `--json`；无 manifest、解析失败、签名失败、哈希失败、证书不受信任分别有可区分退出码。
- `c2pa-verify verify <file> --trust <pem>`：严格模式（校验失败非零退出）。
- 库 API：返回不可变 `VerifyReport`（status、signer、claim_generator、actions、ingredients、errors、warnings、unsupported）；不打印、不读全局状态。
- 构建：`moon check`、`moon test`、`moon build --target wasm-gc`、`moon build --target native` 全绿；CI 附 `c2patool` 差分任务（可选、失败可见）。

## 四、风险与申报口径

1. **规范漂移**：基线写 C2PA 2.5（2026-10）；首版只做明确子集，未覆盖项写进 README “Unsupported / Not claimed”，不使用“C2PA 认证”“完全兼容 2.5”等措辞。
2. **信任语义**：报告区分 `signature_valid`（密码学有效）与 `trusted`（信任锚匹配）；不把“签名有效”说成“内容真实”。
3. **实现难度**：C2PA 校验链路比单个格式解析长；30 天策略是“3 格式 + 核心验证 + 报告 + 负样本”，用 `c2patool` oracle 控偏差；若时间不足，优先保证 JPEG+PNG，WebP 标注为实验性而不是虚报。
4. **依赖风险**：`mooncred`/`mooncrypt` 版本锁定；若其 COSE detached payload 或 x5chain 能力不足，在项目内补薄封装层，不阻塞主链路。
5. **署名/命名**：仓库名、包名、模块名、README 标题与申报名统一为 `c2pa-verify` / `guangting0905/c2pa-verify`；作者统一写 `guangting0905`。
