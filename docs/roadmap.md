# 路线图

当前所有规划功能均属于 **v0.1.0**，内部按开发阶段拆分实施。

---

## v0.1.0

### Phase 1 — 基础框架与核心国密算法（已完成）

**框架基础**
- [x] 三层架构搭建（Native / Core / Crypto），严格禁止跨层调用
- [x] `BaseWapper` 非托管句柄基类（IDisposable + 析构器双重保护，IsOwner 所有权模型）
- [x] `LibraryImport` P/Invoke 绑定框架（`partial class TongsuoCryptoNative`，按功能域拆分文件）
- [x] 跨平台库路径常量（Linux / Windows / macOS 条件编译）
- [x] 统一异常类 `OpenSSLCryptoException`（携带 `ERR_get_error()` 错误码）
- [x] 铜锁版本查询（`TongsuoCrypto.Core.Version`，解析 Major / Minor / Fix / Patch / Status）

**SM3 哈希算法**
- [x] Native 层：`EVP_MD` / `EVP_MD_CTX` 系列函数 P/Invoke 绑定
- [x] Core 层：`MessageDigest`（EVP_MD 包装，静态预定义实例）、`MessageDigestContext`（EVP_MD_CTX 包装）
- [x] Crypto 层：`SM3Hash`（继承 `HashAlgorithm`，支持流式 Update 与静态 `HashData`）
- [x] 测试：GB/T 32905 标准测试向量、BouncyCastle 交叉验证、边界条件

**SM4 对称加密（ECB / CBC）**
- [x] Native 层：`EVP_CIPHER` / `EVP_CIPHER_CTX` 系列函数 P/Invoke 绑定
- [x] Core 层：`Cipher`（EVP_CIPHER 包装，含 SM4_ECB / SM4_CBC / SM4_CTR / SM4_GCM 等预定义实例）、`CipherContext`（EVP_CIPHER_CTX 包装）
- [x] Crypto 层：`SM4Cipher`（继承 `SymmetricAlgorithm`，`SM4CryptoTransform` 实现 `ICryptoTransform`）
- [x] 支持填充模式：PKCS7 / NoPadding / Zero / ANSIX923 / ISO10126
- [x] 测试：GB/T 32907 标准测试向量、openssl CLI 对比验证

---

### Phase 2 — 完善对称加密与 AES 支持（开发中）

**SM4 流密码模式**
- [x] SM4-CTR 模式高层 API（`SM4Cipher.CreateCtrTransform`）
- [ ] SM4-OFB 模式高层 API
- [ ] SM4-CFB 模式高层 API

**SM4-GCM（AEAD 认证加密）**
- [x] Native 层：`EVP_CIPHER_CTX_ctrl` 绑定（GCM tag 获取/设置）
- [x] Core 层：`CipherContext` 扩展 GCM 专用方法（`InitGcm` / `SetAad` / `GetGcmTag` / `SetGcmTag`）
- [x] Crypto 层：`SM4GcmCipher`（独立 AEAD 类，支持 AAD、128-bit tag、96-bit nonce）
- [x] SM4-GCM 测试（独立 `SM4GcmCipherTests`：往返 / AAD / 篡改检测 / 非法参数 / BouncyCastle 交叉验证）

**AES 高层 API**
- [x] `AesCipher`（继承 `SymmetricAlgorithm`，支持 128 / 256 位密钥，ECB / CBC 模式）
- [x] AES-CTR 模式（`AesCipher.CreateCtrTransform`）
- [ ] AES-GCM（规划为 `AesGcmCipher`）
- [x] AES 测试（NIST 标准向量、openssl CLI 对比）

**测试基础设施**
- [x] `OpenSslCommandRunner` — 封装铜锁 openssl CLI 调用，用于 SM3 / SM4 / AES 对比测试
- [ ] Demo 程序（`TongsuoCrypto.Demo`）完善示例代码

---

### Phase 3 — SM2 非对称算法（核心已完成）

**SM2 密钥管理**
- [x] SM2 密钥对生成（基于 `EVP_PKEY`）
- [x] SM2 密钥序列化（PEM / DER 格式）

**SM2 加密 / 解密**
- [x] SM2 加密（C1C3C2 格式，GM/T 0003）
- [x] SM2 解密

**SM2 数字签名**
- [x] SM2 签名（ECDSA + SM3 摘要）
- [x] SM2 验签
- [x] SM2 自定义 userId 支持
- [ ] SM2withSM3 组合算法（`SM2Signature` 继承 `ECDsa`，规划中）

**SM2 密钥交换**
- [ ] SM2 ECDH 密钥协商（继承 `ECDiffieHellman`，规划中）

**SM2 测试**
- [x] SM2 单元测试（含 GM/T 0003 标准测试向量、BouncyCastle 交叉验证）
- [x] openssl CLI 对比验证

**其他非对称算法**
- [x] EC 密钥（P256 / P384：生成、PEM / DER 序列化、签名验签、ECDH 共享密钥）
- [x] RSA 密钥（2048 / 3072：生成、PEM / DER 序列化、签名验签、OAEP 加解密）
- [x] EC / RSA 单元测试与 openssl CLI 对比验证

---

### Phase 4 — TLS 与证书管理（核心已完成，发布待办）

**NTLS（国密 TLS）**
- [x] NTLS 客户端支持（双证书：加密证书 + 签名证书）
- [x] NTLS 服务端支持
- [x] 国密套件协商（ECC_SM4_CBC_SM3 等，由铜锁底层处理）

**X.509 证书管理**
- [x] X.509 证书解析（读取 Subject / Issuer / 有效期 / 公钥）
- [x] X.509 证书创建与自签名（SM2 / RSA / EC）
- [x] CSR（证书签名请求）生成与 CA 签发
- [x] CRL（证书吊销列表）解析与吊销查询
- [x] `X509NameBuilder` 证书主题构建

**发布**
- [ ] NuGet 包打包与发布
- [ ] CI/CD 流水线（GitHub Actions：编译、测试、发布）
- [ ] 完整 API 文档（XML doc → GitHub Pages）

---

### Phase 5 — 通用密码学工具与算法补齐（规划中）

**更多哈希算法**
- [ ] SHA-1 / SHA-224 / SHA-256 / SHA-384 / SHA-512 / SHA3 系列 / MD5
- [ ] Core 层：`MessageDigest` 增加静态预定义实例（`EVP_sha256` 等，现有 `MD5`/`SHA1`/`SHA224`/`SHA256`/`SHA384`/`SHA512` 已完成）
- [ ] Crypto 层：新增对应 `HashAlgorithm` 子类（如 `SHA256Hash`）
- [ ] 测试：标准测试向量 + BouncyCastle 交叉验证

**HMAC 消息认证码**
- [ ] Native 层：`HMAC_CTX` 系列 P/Invoke 绑定
- [ ] Core 层：`HmacContext`（EVP_MAC 包装）
- [ ] Crypto 层：HMAC-SM3 / HMAC-SHA256，继承 BCL `KeyedHashAlgorithm`
- [ ] 测试：标准向量 + CLI 对比验证

**随机数生成（RNG）**
- [ ] Native 层：`RAND_bytes` 系列 P/Invoke 绑定
- [ ] Crypto 层：`TongsuoRandom` 提供 BCL `RandomNumberGenerator` 替代实现
- [ ] 测试：长度正确性、随机性、BCL 兼容

**编码工具**
- [ ] Base64 / Hex 编解码辅助类（当前 `Utils` 仅有字符串封送）
- [ ] 测试：往返、边界条件

**Ed25519 / X25519**
- [ ] Native 层：`EVP_PKEY` EdDSA 系列绑定
- [ ] Core 层：`EvpPkey` 扩展 Ed25519 生成 / 签名验签
- [ ] Crypto 层：Ed25519 签名（继承 `ECDsa`）、X25519 密钥协商（继承 `ECDiffieHellman`）
- [ ] 测试：标准向量 + CLI 对比验证

**数字信封 / CMS（PKCS#7）**
- [ ] Native 层：`PKCS7` / CMS 系列 P/Invoke 绑定
- [ ] Core 层：`Pkcs7`（`PKCS7` 包装）
- [ ] Crypto 层：`CmsEnvelope` / `CmsSignature` 封装（加密、解密、签名、验签）
- [ ] 测试：信封往返 + CLI 对比验证

---

## 说明

- ✅ Phase 1 已完成
- 🚧 Phase 2 开发中：SM4-CTR / SM4-GCM / AES 已完成，SM4-OFB / CFB / AES-GCM 规划中
- ✅ Phase 3 核心已完成（SM2withSM3、SM2 ECDH 规划中）
- ✅ Phase 4 核心已完成（NuGet 发布、CI/CD、API 文档待办）
- 📋 Phase 5 为新增规划项（常用功能补齐），顺序可根据实际需求调整
- 如需提出新功能需求，请提交 Issue
