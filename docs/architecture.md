# 项目架构

## 三层架构概览

TongsuoCrypto 严格遵循三层架构，每层有明确边界，**不得跨层调用**。

```
Crypto 层（TongsuoCrypto/Crypto/）       ← 对外 API，继承 BCL 抽象类
    ↓ 调用
Core 层（TongsuoCrypto/Core/）           ← 非托管句柄包装，管理生命周期
    ↓ 调用
Native 层（TongsuoCrypto/Native/）       ← LibraryImport P/Invoke 绑定
```

---

## 各层职责

### Native 层（P/Invoke 绑定）

- **只做** C 函数的 `LibraryImport` 声明，不包含任何业务逻辑
- 所有绑定集中在 `partial class TongsuoCryptoNative`，按功能域拆分为独立文件
- 函数名与原始 OpenSSL C 函数名完全一致
- SSL/TLS 相关绑定放在单独的 `partial class TongsuoSSLNative`

### Core 层（句柄包装）

- 负责将 `IntPtr` 非托管句柄封装为托管对象，管理生命周期
- 所有包装类**必须继承** `BaseWapper`
- 不对外暴露 `IntPtr`；如需与 Native 层交互，通过 `Handle` 属性或 `internal` 方法进行
- 静态预定义算法实例（如 `MessageDigest.SM3`）使用 `takeOwnership: false`

### Crypto 层（高层 API）

- 对外暴露给业务代码使用的 API
- 哈希算法类**必须继承** `System.Security.Cryptography.HashAlgorithm`
- 对称加密类**必须继承** `System.Security.Cryptography.SymmetricAlgorithm`
- AEAD 算法（如 SM4-GCM）使用独立类，不继承 `SymmetricAlgorithm`
- 非对称加密类**必须继承**对应的 BCL 抽象类（如 `ECDsa`、`ECDiffieHellman`）
- 不直接调用 Native 层，只通过 Core 层包装对象操作

---

## 文件结构

```
TongsuoCrypto/
├── Native/                                    # LibraryImport P/Invoke 绑定（partial class TongsuoCryptoNative）
│   ├── TongsuoCryptoNative.cs                 # 库路径常量、基础函数
│   ├── TongsuoCryptoNative.Cipher.cs          # EVP_CIPHER 系列
│   ├── TongsuoCryptoNative.MessageDigest.cs   # EVP_MD 系列
│   ├── TongsuoCryptoNative.EvpPkey.cs         # EVP_PKEY 系列
│   ├── TongsuoCryptoNative.Bio.cs             # BIO 系列
│   ├── TongsuoCryptoNative.Pem.cs             # PEM 系列
│   ├── TongsuoCryptoNative.Object.cs          # OBJ 系列
│   ├── TongsuoCryptoNative.Version.cs         # 版本查询
│   ├── TongsuoCryptoNative.X509.cs            # X.509 系列
│   └── TongsuoSSLNative.cs                    # SSL/TLS 绑定（partial class TongsuoSSLNative，含 Context/Ntls/Ssl 拆分）
├── Core/                                      # 非托管句柄包装（继承 BaseWapper，管理生命周期）
│   ├── BaseWapper.cs                          # 非托管句柄基类（IDisposable + IsOwner 所有权模型）
│   ├── Version.cs、ObjectNameCollection.cs、ObjectNameType.cs …
│   ├── Crypto/
│   │   ├── MessageDigest.cs / MessageDigestContext.cs   # EVP_MD 系列（含 SM3 等静态实例）
│   │   ├── Cipher.cs / CipherContext.cs                 # EVP_CIPHER 系列（含各算法静态实例）
│   │   ├── EvpPkey.cs / EvpPkeyContext.cs               # EVP_PKEY 系列
│   │   └── Bio.cs、CipherMode.cs、CipherPaddingMode.cs
│   ├── Ssl/
│   │   └── SslContext.cs、SslConnection.cs
│   └── X509/
│       └── X509Cert.cs、X509Name.cs、X509Req.cs、X509Store.cs、X509Crl.cs
├── Crypto/                                    # 高层 API（继承 BCL 抽象类）
│   ├── Digest/SM3Hash.cs                      # SM3 哈希（继承 HashAlgorithm）
│   ├── Cipher/
│   │   ├── SM4Cipher.cs                       # SM4-ECB/CBC/CTR（继承 SymmetricAlgorithm）
│   │   ├── SM4GcmCipher.cs                    # SM4-GCM AEAD（独立类）
│   │   └── AesCipher.cs                       # AES 高层 API
│   ├── Asymmetric/
│   │   └── Sm2Key.cs、EcKey.cs、RsaKey.cs
│   ├── Ssl/
│   │   └── TlsClient.cs、TlsServer.cs、NtlsClient.cs、NtlsServer.cs、TlsStream.cs
│   └── X509/
│       └── Certificate.cs、CertificateRequest.cs、CertificateRevocationList.cs、X509NameBuilder.cs
├── Exceptions/
│   └── OpenSSLCryptoException.cs              # 统一异常（携带 ERR_get_error 错误码）
└── Utils/
    └── StringUtils.cs
```

---

## 添加新算法的标准流程

以添加哈希算法 `SM3` 为例：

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

**Step 4 — 测试**：在 `TongsuoCrypto.Tests/` 中新建对应测试文件，包含：
- GM/T 标准测试向量验证
- BouncyCastle 交叉验证
- 边界条件测试（空输入、流式计算）

各类算法的完整测试用例清单与 CLI 对比规范见 [testing-guide.md](testing-guide.md)。

---

## 禁止模式

| 禁止行为 | 原因 |
|----------|------|
| Native 层编写业务逻辑或条件分支 | 违反单一职责，Native 层只做 P/Invoke 绑定 |
| Crypto 层直接调用 `TongsuoCryptoNative` 的任何方法 | 跨层调用，破坏架构边界 |
| 在 Core 层之外持有或操作 `IntPtr` 句柄 | 裸露非托管指针，导致内存安全问题 |
| 对静态预定义实例使用 `takeOwnership: true` | 导致静态对象被错误释放 |
| 在 `BaseWapper` 子类中重复实现 `IDisposable` | 基类已处理，重复实现会导致双重释放 |
| 忽略 Native 函数返回的错误码 | 隐藏底层错误，难以排查问题 |
