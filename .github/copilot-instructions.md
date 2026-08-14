# Copilot 指令

## 项目背景

TongsuoCrypto 是一个 C# (.NET 9.0) 封装库，通过 P/Invoke 调用铜锁 (Tongsuo) 原生加密库，为 .NET 提供国密算法支持。完整架构与开发规范见 `docs/` 目录。

## 三层架构（严格分层，禁止跨层调用）

```
Crypto 层（TongsuoCrypto/Crypto/）       ← 对外 API，继承 BCL 抽象类
    ↓ 调用
Core 层（TongsuoCrypto/Core/）           ← 非托管句柄包装，管理生命周期
    ↓ 调用
Native 层（TongsuoCrypto/Native/）       ← LibraryImport P/Invoke 绑定
```

## 硬性约定

- P/Invoke 使用 `LibraryImport`，**不使用** `DllImport`
- 所有 Core 层包装类**必须继承** `BaseWapper`；非托管句柄**不得**在 Core 层之外持有或操作
- 静态预定义算法实例（如 `MessageDigest.SM3`）使用 `takeOwnership: false`
- 哈希算法继承 `HashAlgorithm`，对称加密继承 `SymmetricAlgorithm`，非对称继承对应 BCL 抽象类
- 异常统一使用 `OpenSSLCryptoException`，携带 `ERR_get_error()` 返回的错误码
- 启用 `Nullable=enable`，所有可空类型必须显式标注
- 测试向量优先使用 GM/T 国标附录中的向量

## 添加新算法的标准流程

1. **Native 层**：在对应 `partial class` 中添加 `LibraryImport` 声明
2. **Core 层**：添加静态预定义实例（`takeOwnership: false`）
3. **Crypto 层**：新建继承 BCL 抽象类的高层 API
4. **测试**：在 `TongsuoCrypto.Tests/` 新建单元测试与 CLI 对比测试

以 `SM3` 为例的完整代码见 [architecture.md](docs/architecture.md)「添加新算法的标准流程」，测试用例清单见 [testing-guide.md](docs/testing-guide.md)。

## 禁止模式

- ❌ Native 层编写业务逻辑或条件分支
- ❌ Crypto 层直接调用 `TongsuoCryptoNative` 的任何方法
- ❌ 在 Core 层之外持有或操作 `IntPtr` 句柄
- ❌ 对静态预定义实例使用 `takeOwnership: true`
- ❌ 使用 `DllImport` 替代 `LibraryImport`
- ❌ 在 `BaseWapper` 子类中重复实现 `IDisposable`（基类已处理）
- ❌ 忽略 Native 函数返回的错误码（`IntPtr.Zero` / `0` 均需检查并抛出异常）

## 内存安全要求

- 所有 `IntPtr` 必须通过继承 `BaseWapper` 的对象管理，不得裸露
- `unsafe` 块仅限 Native 层内使用，且作用域尽量小
- 使用 `fixed` 固定托管内存，不使用 `GCHandle`
- `CipherContext` / `MessageDigestContext` 等上下文对象使用后**必须** `Dispose`

## 文档导航

| 文档 | 内容 |
|------|------|
| `docs/architecture.md` | 三层架构、各层职责、文件结构、添加算法流程、禁止模式 |
| `docs/development-guide.md` | 注释、P/Invoke、内存安全、命名、代码风格规范 |
| `docs/testing-guide.md` | 测试文件命名、各类算法测试用例清单、CLI 对比、`OpenSslCommandRunner` 扩展原则 |
| `docs/roadmap.md` | 功能路线图（各 Phase 状态） |
