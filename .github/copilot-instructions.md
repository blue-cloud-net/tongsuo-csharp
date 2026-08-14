# Copilot 指令

## 项目背景

TongsuoCrypto 是一个 C# (.NET 9.0) 封装库，通过 P/Invoke 调用铜锁 (Tongsuo) 原生加密库，为 .NET 提供国密算法支持。

**三层架构（严格分层，禁止跨层调用）：**

```
Crypto 层（TongsuoCrypto/Crypto/）       ← 对外 API，继承 BCL 抽象类
    ↓
Core 层（TongsuoCrypto/Core/）           ← 非托管句柄包装，管理生命周期
    ↓
Native 层（TongsuoCrypto/Native/）       ← LibraryImport P/Invoke 绑定
```

---

## 添加新算法的标准流程

以添加一个新的哈希算法 `SM3` 为例（其他算法类比）：

**Step 1 — Native 层**：在对应的 `partial class` 文件中添加 `LibraryImport` 声明：

```csharp
// TongsuoCryptoNative.MessageDigest.cs
internal static partial class TongsuoCryptoNative
{
    [LibraryImport(Libraries.CryptoLib)]
    internal static partial IntPtr EVP_sm3();
}
```

**Step 2 — Core 层**：在 `MessageDigest.cs` 中添加静态预定义实例（`takeOwnership: false`）：

```csharp
public static readonly MessageDigest SM3 =
    new(TongsuoCryptoNative.EVP_sm3(), takeOwnership: false);
```

**Step 3 — Crypto 层**：新建继承 BCL 抽象类的高层 API 文件：

```csharp
// TongsuoCrypto/Crypto/Digest/SM3Hash.cs
public sealed class SM3Hash : HashAlgorithm { ... }
```

**Step 4 — 测试**：在 `TongsuoCrypto.Tests/` 中新建两个测试文件：

| 文件 | 说明 |
|------|------|
| `{Algorithm}Tests.cs` | 单元测试：标准向量、往返、边界条件、BouncyCastle 交叉验证 |
| `{Algorithm}TongsuoCliTests.cs` | CLI 对比测试：调用铜锁 openssl 命令行，逐字节比对结果 |

CLI 对比测试文件须标注 `[Category("TongsuoCli")]`，使用 `OpenSslCommandRunner` 封装命令调用。

---

## 测试规范

### 测试文件命名与分类

每个算法模块须提供两类测试文件：

| 文件名模式 | 说明 | NUnit Category |
|-----------|------|----------------|
| `{Algorithm}Tests.cs` | 单元测试 | 无（默认运行） |
| `{Algorithm}TongsuoCliTests.cs` | 铜锁 CLI 对比测试 | `[Category("TongsuoCli")]` |

CLI 对比测试须在类级别标注 `[Category("TongsuoCli")]`，且依赖 `OpenSslCommandRunner`（`TongsuoCrypto.Tests/Helpers/OpenSslCommandRunner.cs`）。运行前提：系统安装铜锁并可访问 `/opt/tongsuo/bin/openssl`（或通过环境变量 `TONGSUO_OPENSSL_BIN` 覆盖）。

### 哈希算法测试（`{Hash}Tests.cs`）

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

### 对称加密测试（`{Cipher}Tests.cs`）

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

每种模式（ECB / CBC / CTR / GCM）均须有独立的加密+解密+往返三个 `[Test]`。

**对称加密 CLI 对比测试（`{Cipher}TongsuoCliTests.cs`）**：对随机密钥/IV/明文分别调用 `OpenSslCommandRunner.Encrypt{Alg}{Mode}()` 和 `OpenSslCommandRunner.Decrypt{Alg}{Mode}()` 与 C# 实现比对，每种模式独立一个 `[Test]`。

### 非对称密钥测试（`{Alg}KeyTests.cs`）

必须覆盖以下用例：

| 区域 | 测试用例 |
|------|---------|
| **密钥生成** | 每次生成结果不同；密钥位宽正确 |
| **PEM/DER 导入导出** | 私钥 PEM 往返、公钥 PEM 往返、私钥 DER 往返、公钥 DER 往返 |
| **签名/验签** | 同密钥签名验签成功；篡改数据/签名/密钥均失败；自定义 userId（SM2）；空数据签名 |
| **加密/解密**（适用时） | 同密钥加密+解密；不同密钥解密抛异常；每次密文不同（SM2 随机点）；空明文行为 |
| **BouncyCastle 交叉** | TongsuoCrypto 签名 → BC 验签；BC 签名 → TongsuoCrypto 验签 |

非对称算法的 CLI 对比测试（`{Alg}KeyTongsuoCliTests.cs`）：
- 生成密钥，导出 PEM，调用 `openssl pkeyutl`/`openssl dgst` 进行签名或验签，与 C# 结果比对
- 使用 `[Category("TongsuoCli")]` 标注

### OpenSslCommandRunner 扩展原则

向 `OpenSslCommandRunner` 添加新方法时：
- 方法名遵循 `{Operation}{Alg}{Mode}()` 模式（如 `HashSm3`、`EncryptSm4Ecb`、`SignSm2`）
- 参数顺序：`key → iv（可选）→ data`
- 内部统一调用私有 `RunWithStdin` / `RunCipherCommand` 工具方法，禁止直接 `Process.Start`
- 不得在 `OpenSslCommandRunner` 中放置任何断言逻辑

---

## 代码约定

- P/Invoke 使用 `LibraryImport`，**不使用** `DllImport`
- 所有 Core 层包装类**必须继承** `BaseWapper`
- 非托管句柄**不得**在 Core 层之外直接操作
- 静态预定义算法实例（如 `MessageDigest.SM3`）必须使用 `takeOwnership: false`
- 哈希算法继承 `HashAlgorithm`，对称加密继承 `SymmetricAlgorithm`
- 异常统一使用 `OpenSSLCryptoException`，携带 `ERR_get_error()` 返回的错误码
- 启用 `Nullable=enable`，所有可空类型必须显式标注
- 测试向量优先使用 GM/T 国标附录中的向量

---

## 禁止模式

- ❌ 在 Native 层编写业务逻辑或条件分支
- ❌ 在 Crypto 层直接调用 `TongsuoCryptoNative` 的任何方法
- ❌ 在 Core 层之外持有或操作 `IntPtr` 句柄
- ❌ 对静态预定义实例（如 `MessageDigest.SM3`）使用 `takeOwnership: true`
- ❌ 使用 `DllImport` 替代 `LibraryImport`
- ❌ 在 `BaseWapper` 子类中重复实现 `IDisposable`（基类已处理）
- ❌ 忽略 Native 函数返回的错误码（`IntPtr.Zero` 或 `0` 均需检查并抛出异常）

## 内存安全要求

- 所有 `IntPtr` 必须通过继承 `BaseWapper` 的对象管理，不得裸露
- `unsafe` 块仅限 Native 层内使用，且作用域尽量小
- 使用 `fixed` 固定托管内存，不使用 `GCHandle`
- `CipherContext` / `MessageDigestContext` 等上下文对象使用后**必须** `Dispose`

---

## 项目文件结构参考

```
Native/TongsuoCryptoNative.cs                  # 库路径常量
Native/TongsuoCryptoNative.{Domain}.cs         # 按功能域拆分的 P/Invoke 绑定
Core/BaseWapper.cs                             # 句柄基类
Core/Crypto/MessageDigest.cs                   # EVP_MD 包装
Core/Crypto/MessageDigestContext.cs            # EVP_MD_CTX 包装
Core/Crypto/Cipher.cs                          # EVP_CIPHER 包装
Core/Crypto/CipherContext.cs                   # EVP_CIPHER_CTX 包装
Crypto/Digest/SM3Hash.cs                       # 高层哈希 API
Crypto/Cipher/SM4Cipher.cs                     # 高层对称加密 API
Exceptions/OpenSSLCryptoException.cs           # 统一异常
```
