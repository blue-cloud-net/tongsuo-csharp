# 测试规范

本文档规定 `TongsuoCrypto.Tests/` 的测试组织、命名以及各类算法**必须覆盖**的用例。整体开发规范见 [development-guide.md](development-guide.md)，架构说明见 [architecture.md](architecture.md)。

---

## 测试文件命名与分类

每个算法模块须提供两类测试文件：

| 文件名模式 | 说明 | NUnit Category |
|-----------|------|----------------|
| `{ClassName}Tests.cs` | 单元测试：标准向量、往返、边界条件、BouncyCastle 交叉验证 | 无（默认运行） |
| `{ClassName}TongsuoCliTests.cs` | 铜锁 CLI 对比测试：调用铜锁 openssl 命令行，逐字节比对结果 | `[Category("TongsuoCli")]` |

- `{ClassName}` 与对应 Crypto 层类名一致，如 `SM3HashTests.cs`、`SM4CipherTests.cs`、`SM4GcmCipherTests.cs`
- 测试目录**镜像库目录**：`Core/` 对应 `TongsuoCrypto/Core/`，`Crypto/Digest/` 对应 `TongsuoCrypto/Crypto/Digest/`，依此类推；`Helpers/` 存放共享工具
- CLI 对比测试在**类级别**标注 `[Category("TongsuoCli")]`，依赖 `OpenSslCommandRunner`（`Helpers/OpenSslCommandRunner.cs`）
- 运行前提：系统安装铜锁并可访问 `/opt/tongsuo/bin/openssl`（或通过环境变量 `TONGSUO_OPENSSL_BIN` 覆盖）

## 哈希算法测试（`{Hash}Tests.cs`）

必须覆盖以下用例：

| 测试用例 | 描述 |
|---------|------|
| 输出位宽 | `HashSize` 等于算法定义位数（SM3 = 256） |
| 空字节数组 | 与 GM/T 国标或 RFC 附录的空输入向量比对 |
| 标准向量 × N | 每个 GM/T 附录向量独立一个 `[Test]`，命名含来源（如 `GBT32905_Vector_Abc`） |
| 相同输入幂等 | 两次 `HashData` 结果相同 |
| 不同输入唯一 | 两个不同输入的哈希值不同 |
| 实例 `ComputeHash` | 通过实例方法计算，结果与静态方法一致 |
| `Initialize` 重置 | `Initialize()` 后重新计算与首次一致 |
| `null` 输入 | 抛出 `ArgumentNullException` |
| `Dispose` 后使用 | 抛出 `ObjectDisposedException` |
| BouncyCastle 交叉 | 随机数据与 BouncyCastle 同算法结果逐字节比对 |

**哈希 CLI 对比测试（`{Hash}TongsuoCliTests.cs`）**：调用 `OpenSslCommandRunner.Hash{Alg}()` 方法，对随机数据及标准向量分别与 C# 实现比对。

## 对称加密测试（`{Cipher}Tests.cs`）

必须覆盖以下模式及用例（以 SM4 / AES 为例）：

| 测试用例 | 描述 |
|---------|------|
| 标准向量加密 | 使用 GM/T 或 NIST 附录的密钥+明文，断言密文与预期一致（`NoPadding`） |
| 标准向量解密 | 上述密文解密后还原为原始明文 |
| 往返（随机密钥） | `Encrypt → Decrypt` 还原原始明文，各模式独立测试 |
| 填充模式 PKCS7 | 非块对齐数据加密后长度正确，解密后还原 |
| 错误密钥解密 | 使用不同密钥解密，结果不等于原始明文 |
| 空数据 | `NoPadding` 下空输入不崩溃（或抛出预期异常） |
| 密钥长度非法 | 非法密钥长度抛出 `CryptographicException` 或 `OpenSSLCryptoException` |
| 多块数据 | 至少 3 个完整块的数据正确加解密 |

每种模式（ECB / CBC / CTR / GCM）均须有独立的**加密 + 解密 + 往返**三个 `[Test]`。

**对称加密 CLI 对比测试（`{Cipher}TongsuoCliTests.cs`）**：对随机密钥/IV/明文分别调用 `OpenSslCommandRunner.Encrypt{Alg}{Mode}()` 和 `OpenSslCommandRunner.Decrypt{Alg}{Mode}()` 与 C# 实现比对，每种模式独立一个 `[Test]`。

## 非对称密钥测试（`{Alg}KeyTests.cs`）

必须覆盖以下用例：

| 区域 | 测试用例 |
|------|---------|
| **密钥生成** | 每次生成结果不同；密钥位宽正确 |
| **PEM/DER 导入导出** | 私钥 PEM 往返、公钥 PEM 往返、私钥 DER 往返、公钥 DER 往返 |
| **签名/验签** | 同密钥签名验签成功；篡改数据/签名/密钥均失败；自定义 userId（SM2）；空数据签名 |
| **加密/解密**（适用时） | 同密钥加密+解密；不同密钥解密抛异常；每次密文不同（SM2 随机点）；空明文行为 |
| **BouncyCastle 交叉** | TongsuoCrypto 签名 → BC 验签；BC 签名 → TongsuoCrypto 验签 |

**非对称 CLI 对比测试（`{Alg}KeyTongsuoCliTests.cs`）**：生成密钥，导出 PEM，调用 `openssl pkeyutl` / `openssl dgst` 进行签名或验签，与 C# 结果比对；使用 `[Category("TongsuoCli")]` 标注。

## OpenSslCommandRunner 扩展原则

向 `OpenSslCommandRunner` 添加新方法时：

- 方法名遵循 `{Operation}{Alg}{Mode}()` 模式（如 `HashSm3`、`EncryptSm4Ecb`、`SignSm2`）
- 参数顺序：`key → iv（可选）→ data`
- 内部统一调用私有 `RunWithStdin` / `RunCipherCommand` 工具方法，禁止直接 `Process.Start`
- 不得在 `OpenSslCommandRunner` 中放置任何断言逻辑
