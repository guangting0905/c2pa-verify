# c2pa-verify 项目申报书

## 基本信息

- 项目名称：c2pa-verify —— 纯 MoonBit 的 C2PA 内容凭证只读验证器
- 参赛者：guangting0905
- 联系方式：2187647636@qq.com
- GitHub 仓库链接：https://github.com/guangting0905/c2pa-verify
- 项目方向：内容真实性 / 媒体取证（C2PA 内容凭证验证）
- 是否为移植项目：否（原创）

## 项目简介

AI 生成与深度编辑让「这张图哪来的、被谁改过」成为审核问题。C2PA 2.5（2026-10）用签名声明加内容哈希记录来源与修改历史，但 MoonBit 侧目前没有能读这份凭证的模块：`watermark` 只做水印，`mooncred` / `mooncrypt` 只有 X.509、CBOR、COSE 原语，`c2pa-rs` / `c2patool` 是绑定 Rust SDK 的外部工具。c2pa-verify 补的是缺失的**只读验真层**：纯 MoonBit 解析 JPEG / PNG / WebP 中的 JUMBF manifest，验证 COSE 签名、X.509 证书链和硬绑定哈希，输出可解释报告；零 FFI，可编到 wasm-gc / wasm / js，也可作 CLI 使用。

## 核心功能范围

- 容器：JPEG APP11 分片重组、PNG `caBX` chunk、WebP `C2PA` chunk；
- JUMBF 盒树：manifest store → manifest → assertion store / claim / signature；
- CBOR：claim（v1 `assertions` 与 v2 `created_assertions`、`claim_generator_info`）与 assertion 解码；
- 签名：COSE_Sign1，ES256 / ES384 / ES512，`x5chain` 取证书并重构 Sig_structure 验签；
- 证书链：逐级签名、有效期（`--now`）与调用方传入的信任锚比对；
- 硬绑定：`c2pa.hash.data` 按 `exclusions` 剔除 manifest 自身后校验整图哈希；
- 三层绑定：assertion 哈希对 claim、claim 对 COSE payload、硬绑定对图片字节；
- 报告与 CLI：valid / untrusted / invalid 三态判定、问题码、签发者与动作列表，文本 / JSON 输出，退出码可接 CI。

## 预期使用场景

1. 内容平台收稿：编辑上传图片后运行 `c2pa-verify verify`，核对签发者、修改动作与信任锚状态。
2. 浏览器上传前核验：wasm-gc 包嵌进上传页或 Worker，本地完成校验，原图不必先传到服务端。
3. 归档 / CI 批量审计：CLI 输出 JSON 报告，按策略返回非零退出码，把未通过验真的素材拦在流水线外。

## 预期验收产物

- mooncakes.io 模块 `guangting0905/c2pa-verify`，`moon add` 后调用 `@lib.verify(data, options)`；
- CLI（`cmd/main`）与可复现夹具：`testdata/` 及生成脚本 `scripts/gen_fixtures.py`；
- 测试覆盖正常验真、篡改图片、伪造签名、过期证书、截断与畸形输入、v2 claim；
- GitHub Actions（ubuntu / macos / windows）：`moon check --deny-warn`、格式检查、wasm-gc / wasm / js 测试；
- 与 `c2patool` 0.29.1 实签样本（PNG / JPEG / WebP）的对照记录，README 列明支持与不支持的子集。

## 原创与参考说明

- 原创，非移植，不基于已有开源项目改写；
- 规范依据：C2PA Technical Specification 2.5、ISO/IEC 19566-5（JUMBF）、RFC 9052（COSE）、RFC 8949（CBOR）、RFC 5280（X.509）；
- 仅作行为对照、不复制代码：`contentauth/c2pa-rs`（MIT / Apache-2.0）、`contentauth/c2patool`（Apache-2.0），用于生成对照夹具；来源与许可证记入仓库 `NOTICE`；
- 本项目采用 Apache-2.0。

## 明确不做

不做签名生成与水印；不支持远程 manifest、视频 / 音频 / PDF / AVIF / HEIC；不内置官方信任列表，不处理吊销与时间戳；不宣称 C2PA 认证或 2.5 的完整实现；不支持的算法与格式显式报错。
