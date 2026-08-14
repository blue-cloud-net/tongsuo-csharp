# TongsuoCrypto

基于 [铜锁 (Tongsuo)](https://www.tongsuo.net/) 的 .NET 国密算法封装库，通过 P/Invoke 直接调用铜锁原生库，为 .NET 开发者提供符合 BCL 规范的国密算法接口。

## 特性

| 功能 | 状态 |
|------|------|
| SM3 哈希算法 | ✅ 已实现 |
| SM4 对称加密（ECB / CBC / CTR） | ✅ 已实现 |
| SM4-GCM 认证加密（AEAD） | ✅ 已实现 |
| AES 高层 API（ECB / CBC / CTR，128 / 256） | ✅ 已实现 |
| SM2 加密 / 解密 / 签名 / 验签 | ✅ 已实现 |
| EC（P256 / P384）与 RSA 密钥 | ✅ 已实现 |
| X.509 证书 / CSR / CRL 管理 | ✅ 已实现 |
| TLS / NTLS（国密 TLS） | ✅ 已实现 |
| 铜锁版本查询 | ✅ 已实现 |
| SM4-OFB / CFB 模式 | 📋 规划中 |
| AES-GCM 高层 API | 📋 规划中 |
| 更多哈希算法（SHA 系列 / MD5） | 📋 规划中 |
| HMAC 消息认证码 | 📋 规划中 |
| 随机数生成（RNG） | 📋 规划中 |
| 编码工具（Base64 / Hex） | 📋 规划中 |
| Ed25519 / X25519 | 📋 规划中 |
| 数字信封 / CMS | 📋 规划中 |

## 环境要求

- .NET 9.0 SDK 或更高版本
- 铜锁 (Tongsuo) 8.4.0 或更高版本，安装路径 `/opt/tongsuo`
- Linux（当前主要支持平台）

### 安装铜锁

```bash
git clone https://github.com/Tongsuo-Project/Tongsuo.git
cd Tongsuo

./config --prefix=/opt/tongsuo enable-ntls
make -j$(nproc)
sudo make install

# 配置动态库路径
echo "/opt/tongsuo/lib64" | sudo tee /etc/ld.so.conf.d/tongsuo.conf
sudo ldconfig
```

## 快速开始

### 构建

```bash
git clone <本仓库地址>
cd openssl-csharp
dotnet build
```

### SM3 哈希

```csharp
using TongsuoCrypto.Crypto.Digest;

// 一次性计算
byte[] data = Encoding.UTF8.GetBytes("hello world");
byte[] hash = SM3Hash.HashData(data);
Console.WriteLine(Convert.ToHexString(hash));

// 流式计算
using var sm3 = new SM3Hash();
sm3.TransformBlock(data, 0, data.Length, null, 0);
sm3.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
byte[] result = sm3.Hash!;
```

### SM4 对称加密

```csharp
using System.Security.Cryptography;
using TongsuoCrypto.Crypto.Cipher;

byte[] key = RandomNumberGenerator.GetBytes(16); // 128-bit
byte[] iv  = RandomNumberGenerator.GetBytes(16);
byte[] plaintext = Encoding.UTF8.GetBytes("Hello, SM4!");

// 加密
using var sm4 = new SM4Cipher();
using var encryptor = sm4.CreateEncryptor(key, iv);
using var msEncrypt = new MemoryStream();
using (var cs = new CryptoStream(msEncrypt, encryptor, CryptoStreamMode.Write))
    cs.Write(plaintext);
byte[] ciphertext = msEncrypt.ToArray();

// 解密
using var decryptor = sm4.CreateDecryptor(key, iv);
using var msDecrypt = new MemoryStream(ciphertext);
using var csDecrypt = new CryptoStream(msDecrypt, decryptor, CryptoStreamMode.Read);
using var result = new MemoryStream();
csDecrypt.CopyTo(result);
byte[] decrypted = result.ToArray();
```

## 项目结构

```
openssl-csharp/
├── TongsuoCrypto/                          # 核心库
│   ├── Native/                             # P/Invoke 绑定层
│   │   ├── TongsuoCryptoNative.cs          # 库路径常量、基础函数
│   │   ├── TongsuoCryptoNative.Cipher.cs   # EVP_CIPHER 系列绑定
│   │   ├── TongsuoCryptoNative.MessageDigest.cs  # EVP_MD 系列绑定
│   │   ├── TongsuoCryptoNative.EvpPkey.cs  # EVP_PKEY 系列绑定
│   │   ├── TongsuoCryptoNative.X509.cs     # X.509 系列绑定
│   │   ├── TongsuoCryptoNative.Pem.cs      # PEM 系列绑定
│   │   ├── TongsuoCryptoNative.Bio.cs      # BIO 系列绑定
│   │   ├── TongsuoCryptoNative.Object.cs   # OBJ 系列绑定
│   │   ├── TongsuoCryptoNative.Version.cs  # 版本函数绑定
│   │   └── TongsuoSSLNative.cs             # SSL/TLS 绑定
│   ├── Core/                               # 句柄包装层
│   │   ├── BaseWapper.cs                   # 非托管句柄基类（IDisposable）
│   │   └── Crypto/
│   │       ├── Cipher.cs / CipherContext.cs           # EVP_CIPHER 包装（含静态预定义实例）
│   │       ├── MessageDigest.cs / MessageDigestContext.cs # EVP_MD 包装（含静态预定义实例）
│   │       ├── EvpPkey.cs / EvpPkeyContext.cs         # EVP_PKEY 包装
│   │       └── Bio.cs                                  # BIO 包装
│   ├── Crypto/                             # 高层 API 层
│   │   ├── Digest/SM3Hash.cs               # 继承 HashAlgorithm
│   │   ├── Cipher/                         # SM4Cipher / SM4GcmCipher / AesCipher
│   │   ├── Asymmetric/                     # Sm2Key / EcKey / RsaKey
│   │   ├── Ssl/                            # TlsClient / TlsServer / NtlsClient / NtlsServer
│   │   └── X509/                           # Certificate / CertificateRequest / …
│   ├── Exceptions/
│   │   └── OpenSSLCryptoException.cs       # 含 ErrorCode 的自定义异常
│   └── lib/
│       ├── libcrypto.so.3                  # 铜锁加密库
│       └── libssl.so.3                     # 铜锁 SSL 库
├── TongsuoCrypto.Demo/                     # 演示程序
├── TongsuoCrypto.Tests/                    # 单元测试（NUnit，目录镜像库结构）
└── tongsuo-csharp.slnx                     # 解决方案
```

## 架构说明

本库采用三层架构：

```
Crypto 层（高层 API）
    继承 BCL 抽象类（HashAlgorithm / SymmetricAlgorithm），对外暴露接口
       ↓
Core 层（句柄包装）
    将 OpenSSL 非托管句柄（IntPtr）封装为托管对象，管理生命周期
       ↓
Native 层（P/Invoke 绑定）
    使用 LibraryImport 直接映射 OpenSSL C 函数
```

## 相关链接

- [铜锁官网](https://www.tongsuo.net/)
- [铜锁 GitHub](https://github.com/Tongsuo-Project/Tongsuo)
- [项目路线图](docs/roadmap.md)
- [架构说明](docs/architecture.md)
- [开发规范](docs/development-guide.md)
- [测试规范](docs/testing-guide.md)

## 许可证

本项目基于 [Apache License 2.0](LICENSE) 开源，详见 [LICENSE](LICENSE) 文件。

底层通过 P/Invoke 调用铜锁 (Tongsuo) 原生库，其本身同样采用 [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) 许可。
