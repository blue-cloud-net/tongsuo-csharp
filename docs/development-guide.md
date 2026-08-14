# 开发规范

本文档面向项目内部开发者，规定注释、命名、P/Invoke、内存安全和测试等方面的约定。项目架构说明见 [architecture.md](architecture.md)。

---

## 1. XML 文档注释规范

**所有公共 API 必须包含 XML doc 注释**，私有方法应酌情添加。

### 必填标签

```csharp
/// <summary>
/// 一句话描述方法的用途。说明做什么，而不是怎么做。
/// </summary>
/// <param name="key">参数说明：类型约束（如：必须为 16 字节）、含义、不能为 null 等</param>
/// <param name="iv">初始化向量，ECB 模式传 null</param>
/// <returns>返回值说明</returns>
/// <exception cref="ArgumentNullException"><paramref name="key"/> 为 null 时抛出</exception>
/// <exception cref="OpenSSLCryptoException">底层 OpenSSL 操作失败时抛出，含错误码</exception>
public byte[] Encrypt(byte[] key, byte[]? iv, byte[] plaintext) { ... }
```

### 各层注释侧重点

**Native 层**——注释 C 函数语义和参数约束（通常来自 OpenSSL man page）：

```csharp
/// <summary>
/// 初始化加密/解密上下文（EVP_CipherInit_ex）
/// </summary>
/// <param name="ctx">已分配的 EVP_CIPHER_CTX 指针</param>
/// <param name="cipher">算法指针，传 IntPtr.Zero 表示复用上次设置的算法</param>
/// <param name="key">密钥，传 IntPtr.Zero 表示暂不设置（用于 GCM 两步初始化）</param>
/// <param name="iv">初始化向量，传 IntPtr.Zero 表示暂不设置</param>
/// <param name="enc">1=加密，0=解密，-1=保持当前方向</param>
/// <returns>成功返回 1，失败返回 0 或负数</returns>
[LibraryImport(LibraryName)]
internal static partial int EVP_CipherInit_ex(...);
```

**Core 层**——注释托管语义、所有权规则、生命周期约束：

```csharp
/// <summary>
/// 初始化 GCM 模式加密/解密上下文（两步初始化：先设置算法，再设置密钥和 Nonce）
/// </summary>
/// <param name="key">SM4 密钥，必须为 16 字节</param>
/// <param name="nonce">GCM Nonce，必须为 12 字节（96 位，GCM 推荐长度）</param>
/// <param name="forEncryption">true 为加密，false 为解密</param>
/// <remarks>
/// GCM 模式要求：必须先调用 <see cref="InitGcm"/> 完成初始化，
/// 再调用 <see cref="SetAad"/> 设置 AAD（可选），最后调用 <see cref="Update"/> 处理数据。
/// </remarks>
public void InitGcm(byte[] key, byte[] nonce, bool forEncryption) { ... }
```

**Crypto 层**——注释算法规范、使用示例、安全注意事项：

```csharp
/// <summary>
/// SM4-GCM 认证加密（AEAD）。
/// SM4-GCM 同时提供机密性和完整性保护，输出包含密文和 128 位认证标签。
/// </summary>
/// <param name="key">SM4 密钥，必须为 <see cref="KeySize"/>（16）字节</param>
/// <param name="nonce">
/// GCM Nonce（初始化向量），必须为 <see cref="NonceSize"/>（12）字节。
/// <b>同一密钥下，Nonce 绝对不能重复使用</b>，否则破坏 GCM 的安全性。
/// </param>
/// <param name="plaintext">待加密的明文数据</param>
/// <param name="ciphertext">密文输出缓冲区，长度必须等于 <paramref name="plaintext"/> 长度</param>
/// <param name="tag">认证标签输出缓冲区，长度必须等于 <see cref="TagSize"/>（16）字节</param>
/// <param name="associatedData">
/// 附加认证数据（AAD），仅参与认证不参与加密，可为空。
/// 解密时必须传入与加密时完全相同的 AAD。
/// </param>
/// <exception cref="ArgumentException">参数长度不符合要求时抛出</exception>
/// <example>
/// <code>
/// var sm4gcm = new SM4GcmCipher();
/// byte[] key = RandomNumberGenerator.GetBytes(SM4GcmCipher.KeySize);
/// byte[] nonce = RandomNumberGenerator.GetBytes(SM4GcmCipher.NonceSize);
/// byte[] ciphertext = new byte[plaintext.Length];
/// byte[] tag = new byte[SM4GcmCipher.TagSize];
/// sm4gcm.Encrypt(key, nonce, plaintext, ciphertext, tag);
/// </code>
/// </example>
public void Encrypt(...) { ... }
```

### 注释禁止模式

```csharp
// ❌ 无意义注释（重复代码内容）
/// <summary>获取哈希大小</summary>
public int HashSize => ...

// ❌ 缺少参数/异常注释的公共方法
public byte[] Encrypt(byte[] key, byte[] data) { ... }

// ❌ 中英文混杂（项目规定使用中文）
/// <summary>SM3 hash algorithm implementation</summary>
```

---

## 2. P/Invoke 规范

### 使用 `LibraryImport` 而非 `DllImport`

```csharp
// ✅ 正确
[LibraryImport(Libraries.CryptoLib)]
internal static partial IntPtr EVP_MD_CTX_new();

// ❌ 错误
[DllImport(Libraries.CryptoLib)]
internal static extern IntPtr EVP_MD_CTX_new();
```

### 库路径常量

库路径定义在 `TongsuoCryptoNative.cs` 的内部类 `Libraries` 中，通过编译条件宏区分平台：

```csharp
internal static class Libraries
{
    internal const string CryptoLib =
#if LINUX
        "/opt/tongsuo/lib64/libcrypto.so.3";
#elif WINDOWS
        "libcrypto-3.dll";
#else
        "libcrypto.dylib";
#endif
}
```

### 参数传递规范

- 传入字节数组优先使用 `ReadOnlySpan<byte>`
- 返回字符串使用 `[return: MarshalAs(UnmanagedType.LPStr)]` 或手动 `Marshal.PtrToStringAnsi`
- 需要写入输出的缓冲区使用 `Span<byte>` 配合 `unsafe` 固定指针
- 需要传 `NULL` 指针时，添加重载使用 `IntPtr` 参数

### 错误处理

- 返回 `IntPtr.Zero` 或 `0` 表示失败时，调用 `ERR_get_error()` 获取错误码
- 统一抛出 `OpenSSLCryptoException`，携带错误码

```csharp
var ctx = TongsuoCryptoNative.EVP_MD_CTX_new();
if (ctx == IntPtr.Zero)
    throw new OpenSSLCryptoException(TongsuoCryptoNative.ERR_get_error());
```

---

## 3. 内存安全规则

### BaseWapper 所有权模型

`BaseWapper` 通过 `IsOwner` 控制谁负责释放底层指针，防止双重释放：

- 由当前对象通过 Native 层**创建**的句柄：`IsOwner = true`（默认）
- **外部传入**的句柄或静态预定义实例：`IsOwner = false`

```csharp
// 静态预定义实例不拥有所有权
public static readonly MessageDigest SM3 = new(TongsuoCryptoNative.EVP_sm3(), takeOwnership: false);
```

### Dispose 规范

- 所有继承 `BaseWapper` 的类**不需要**重复实现 `Dispose` 模式，基类已处理
- Crypto 层的类（如 `SM3Hash`）持有 Core 层对象，需在 `Dispose(bool disposing)` 中释放

### unsafe 代码

- `unsafe` 块仅在 Native 层或 Core 层使用，且作用域尽量小
- 使用 `fixed` 语句固定托管内存，不使用 `GCHandle`

---

## 4. 命名约定

| 元素 | 约定 | 示例 |
|------|------|------|
| Native 层函数 | 与 OpenSSL C 函数名完全一致 | `EVP_MD_CTX_new` |
| Core 层类 | Pascal Case，去掉 `EVP_` 前缀，上下文类加 `Context` 后缀 | `MessageDigest`、`MessageDigestContext` |
| Crypto 层类 | 算法名 + 类型，继承 BCL 抽象类 | `SM3Hash`、`SM4Cipher`、`SM4GcmCipher` |
| 文件名 | 与类名一致，Native 层按功能域命名 | `TongsuoCryptoNative.Cipher.cs` |
| 异常类 | 以 `Exception` 结尾 | `OpenSSLCryptoException` |
| 私有静态字段 | `s_` 前缀 | `s_legalKeySizes` |

---

## 5. 测试要求

### 测试框架

- 测试框架：**NUnit 3**
- 参考实现：**BouncyCastle**（用于哈希、对称加密交叉验证）
- CLI 对比：**OpenSslCommandRunner**（封装铜锁 openssl 命令行，用于加密结果对比）
- 覆盖工具：coverlet
- 各类算法的完整测试用例清单与 CLI 对比规范见 [testing-guide.md](testing-guide.md)

### 必须覆盖的场景

每个 Crypto 层公共 API 必须包含：

1. **标准测试向量**：使用 GM/T 国标文档或 NIST 标准中的已知输入/输出对
2. **边界条件**：空输入、最大长度输入、多次 Update 调用、不同填充模式
3. **BouncyCastle 或 CLI 交叉验证**：与参考实现对相同输入的输出进行逐字节对比
4. **错误处理**：无效密钥长度、无效 IV 长度、标签验证失败（GCM）

### 测试文件组织

测试目录**镜像库目录**，文件命名与对应类名一致：

```
TongsuoCrypto.Tests/
├── Core/VersionTests.cs                     # 对应 Core/Version.cs
├── Core/Crypto/MessageDigestTests.cs        # 对应 Core/Crypto/MessageDigest.cs
├── Crypto/Digest/SM3HashTests.cs            # 对应 Crypto/Digest/SM3Hash.cs
├── Crypto/Digest/SM3HashTongsuoCliTests.cs  # CLI 对比验证
├── Crypto/Cipher/SM4CipherTests.cs          # 对应 Crypto/Cipher/SM4Cipher.cs
├── Crypto/Cipher/SM4CipherTongsuoCliTests.cs# CLI 对比验证
└── Helpers/OpenSslCommandRunner.cs          # CLI 命令封装
```

### 测试向量来源

- SM3：GB/T 32905-2016 附录 A
- SM4：GB/T 32907-2016 附录 A
- SM2：GB/T 32918 系列
- AES：NIST FIPS 197 附录 B/C

---

## 6. 代码风格

- 启用 `Nullable=enable`，所有可空引用类型必须显式标注
- 使用 `ImplicitUsings=enable`，公共命名空间在 `GlobalUsings.cs` 中统一声明
- 不在 `GlobalUsings.cs` 中添加特定算法的命名空间（保持全局引用最小化）
- 优先使用表达式体成员简化单行方法

```csharp
// ✅ 优先
protected override void HashCore(ReadOnlySpan<byte> source)
    => _ctx.Update(source);

// ❌ 避免
protected override void HashCore(ReadOnlySpan<byte> source)
{
    _ctx.Update(source);
}
```
