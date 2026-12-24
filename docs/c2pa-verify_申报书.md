# c2pa-verify 项目申报书

申报人：guangting0905 ｜ 项目：c2pa-verify（模块 guangting0905/c2pa-verify）｜ 新生态项目建设（参与季度评选）· 工具库

## 简介
纯 MoonBit 的 C2PA 只读验证器：解析 JPEG/PNG/WebP 的 JUMBF Manifest，验证 COSE 签名、X.509 链与硬绑定哈希，输出可解释报告；支持 wasm-gc/wasm/js 与 CLI。

## 价值与生态位
AI 生成与深度编辑让来源与修改历史成为审核问题；C2PA 2.5（2026-10）以签名声明+内容哈希作答。mooncakes.io 无 C2PA 模块：watermark 是水印；mooncred/mooncrypt 仅有 X.509/COSE/CBOR 原语；jxl 只解 JPEG XL；c2pa-rs/c2patool 是绑定 FFI 的 Rust SDK。本项目补 MoonBit/Wasm 只读验真层，离线、依赖小；凡接收用户图片的 MoonBit 服务、桌面端、浏览器/Wasm 应用均可调用。

## 预期使用场景
1. 新闻/内容平台收稿：运行 `c2pa-verify report` 查看签发者、动作、证书链与哈希；改图或签发者不在信任锚内时给出失败码。
2. 浏览器上传前核验：wasm-gc 嵌入上传页/Worker，本地校验，不上传原图。
3. 归档/CI 批量审计：CLI 输出 JSONL，按策略（有效 manifest、签发者在信任锚内）返回非零退出码。

## 核心交付
JPEG APP11 / PNG `caBX` / WebP `C2PA` chunk → JUMBF/manifest store → CBOR claim/assertion → COSE_Sign1（ES256/384/512）+ `x5chain` → `c2pa.hash.data` 硬绑定/排除区间 → 分级报告；交付库 API、CLI、JSON/文本输出、公开仓库、mooncakes.io、README、测试与 CI。

## 原创与参考
原创，非移植；依据 C2PA Technical Specification 2.5 与 ISO/IEC 19566-5。行为对照 c2pa-rs（MIT/Apache-2.0）与 c2patool（Apache-2.0）夹具，不复用代码；来源与许可证写入 NOTICE。

## 明确不做
不做签名生成、水印/软绑定、远程 manifest、视频/音频/PDF/AVIF/HEIC；不内置或分发官方信任列表，不处理吊销与时间戳；不宣称 C2PA 认证或完整实现 2.5；不支持的算法/格式显式失败。

## 路线与判断
先容器+JUMBF 与黄金样本，再接 CBOR/COSE，最后做硬绑定与报告；密码学原语复用 mooncred/mooncrypt 并锁版本。难点是三层绑定：签名覆盖 claim、claim 覆盖 assertion 哈希、硬绑定覆盖移除 manifest 后的原始字节；验证器必须比生成器更保守。以 c2patool 做差分 oracle，配位翻转/截断/换证/错算法负样本与模糊测试。
