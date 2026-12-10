# v0.2.12 验证记录

## 本次功能与复用

- 增加 SPACE ID `.bnb`，默认 `bnb_rpc` 为 `https://bsc-dataseed.bnbchain.org`；新增 `record_priority.bnb`，默认 `["ContentHash"]`。旧配置省略新字段时继承默认值，空 RPC 或空记录数组禁用 BNB。
- 通过 BSC 主网链 ID 56 校验后，查询注册表 `0x08CEd32a7f3eeC915Ba84415e9C07a7286977956` 的 `resolver(namehash)`，读取该名称实际 resolver 的标准 contenthash。没有固定公共 resolver，没有调用 Ethereum Universal Resolver，也没有钱包地址、旧 content 或 text URL 回退。
- 复用已有生成式 EVM 合约绑定、标准 ABI、SDK ENSIP-15/namehash 与 ERC-3668 CCIP 实现。BNB/ENS 共用提取后的惰性成功初始化组件，失败/取消可重试，不引入后台初始化任务。
- 继续使用单一运行时拨号器和受保护的 CCIP HTTP 客户端，复用原有解析缓存、IPFS/IPNS/Arweave/Swarm 网关、HTTP/SOCKS5、HTTPS/h2、错误分类和失败封闭路由。
- CA 模块用同一后缀表生成新 CA 约束并限制签发。加载已有 CA 时使用标准 x509 验证实际约束，不能用于 .bnb 的旧 CA 给出 CONNECT 503 和初始化/信任新 CA 的提示，不覆盖文件、不修改信任库。README 包含使用新证书文件名升级 CA 的步骤。

## 自动检查

环境：Go 1.27.3，Linux amd64。

- `gofmt -l cmd internal`：无输出。
- `go test -race ./... -count=1 -timeout=120s`：完整测试通过，无数据竞争报告。
- `go vet ./...`：通过。
- `go build -buildvcs=false -o <临时输出> ./cmd/dwebproxy`：通过。工作快照缺少 VCS 元数据，仅验证命令关闭 stamping，项目构建配置未改动。
- `go.mod`、`go.sum` 与 v0.2.11 相同，没有新增 Go 依赖。
- README 默认 JSON 与 `config.example.json` 对照一致。

## 新增回归

| 范围 | 验证结果 |
| --- | --- |
| BNB 配置 | 默认 RPC/ContentHash、空 RPC/数组禁用、null/重复/错误记录拒绝、端点与自引用检查 |
| SDK 对照 | 独立使用 viem 2.57.13 和 @adraffy/ens-normalize 1.11.1，按官方 Web3 Name SDK 的算法生成 ASCII/大小写/Unicode namehash 对照向量；记录 SDK 来源及版本 |
| 注册表与 resolver | 真实 Go RPC/ABI 调用检查完整 namehash、注册表地址和 selector；内容请求指向注册表返回的 resolver，而非固定公共地址 |
| 内容协议 | IPFS、IPNS、Arweave、Swarm 均通过共享解码器 |
| 错误边界 | 无 resolver/空记录为 NotFound；畸形 ABI、畸形 contenthash、RPC revert 明确失败；未知协议为 Unsupported；不执行 legacy content 回退 |
| BSC 链校验 | 错误链 ID 不执行注册表查询；后续可重试；恢复后 16 个并发查询共用一次成功初始化 |
| 取消与禁用 | 非 BNB/非法 Unicode/取消输入与禁用解析器不联系 RPC；注册表查询受 context 截止时间约束 |
| CCIP Read | 实际 SDK OffchainLookup/回调成功；关闭开关和私网 URL 拒绝，未触达被禁止的 HTTP 目标 |
| 程序代理 | 远程 RPC 使用显式程序代理；本地 RPC 自动绕过代理 |
| 代理入口 | HTTP 与 SOCKS5 两种入口均访问 BNB HTTP 和 HTTPS；浏览器侧 h2 协商成功 |
| 路由 | 已匹配 BNB 的不存在、非法端口和 HTTPS 关闭均不转入 Fallback；上游失败沿用共享 502/504 规则 |
| 证书 | 新 CA 可验证 BNB/子域名证书；旧 CA 仍可签发原有后缀，拒绝不受允许的 BNB 叶证书且不缓存错误证书，不改变 CA 文件 |
| 原有功能 | ENS 懒加载/重试/CCIP、SNS V2、缓存关闭、网关、Swarm、代理链、自代理防护、Unicode、流式超时和半关闭等原有测试全部通过 |

## 实际编译产物

使用本地模拟 BNB RPC 和 Bee 内容网关，启用指向不可用端口的程序代理以检查本地绕过：

| 入口 | 内容请求 | 链 ID 探测 | 注册表调用 | contenthash 调用 | Bee 请求 |
| --- | --- | --- | --- | --- | --- |
| HTTP 代理 | BNB HTTP + 经验证的 HTTPS | 1 | 1 | 1 | 2 |
| SOCKS5 | BNB HTTP + 经验证的 HTTPS | 1 | 1 | 1 | 2 |

两种入口均保留路径、重复查询参数及转义，移除浏览器认证头，复用同一个名称解析缓存和链初始化，并在 SIGTERM 后正常退出。

另外使用升级前生成的真实旧 CA 运行二进制，BNB CONNECT 返回 503 及 `initialize and trust a new CA` 提示，未触发 BNB RPC、未替换 CA 或系统信任库。

## 公网只读检查及范围

本次通过用户指定的默认 RPC 读取链 ID，返回 `0x38`（56）；使用 SDK 对照向量查询 `spaceid.bnb` 的注册表 resolver，返回非零地址。随后对该 resolver 的 contenthash 查询发生合约回退，因此不能把该名称作为已配置可访问网站的示例。这些只读检查不是完整公网网站联调，也不保证任意 .bnb 都有有效内容记录。

注册表部署地址对照官方 `@siddomains/sidjs@0.1.29` 的 getSidAddress(56)；规范化/namehash 对照官方 Web3 Name SDK 源码提交 `45172ee9d24a618e2533c50bb0d02061556f7c64`。来源与向量记录在 `internal/resolve/testdata/bnb-sdk.json`。

源码压缩包不包含临时证书、RPC/网关服务、JavaScript 测试工具依赖或编译产物。没有链上写入，也没有自动安装证书。
