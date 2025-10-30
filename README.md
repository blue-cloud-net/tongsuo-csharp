# TongsuoCrypto - 铜锁加密算法C#库

## 📖 项目概述

TongsuoCrypto 是一个基于 [铜锁(Tongsuo)](https://www.tongsuo.net/) 加密算法库的 C# 封装项目，为 .NET 开发者提供了简单易用的国产密码算法和国际标准密码算法接口。

### 主要特性

- ✅ **国密算法支持**：完整支持 SM2、SM3、SM4 等国产密码算法
- ✅ **国际标准算法**：支持 RSA、AES、ECC、SHA 等传统加密算法
- ✅ **SSL/TLS 支持**：提供完整的 SSL/TLS 通信能力
- ✅ **证书管理**：支持 X.509 证书、CSR、CRL 的创建和管理
- ✅ **跨平台**：支持 Linux、Windows、macOS
- ✅ **高性能**：基于 P/Invoke 直接调用本地库，性能优异
- ✅ **易于使用**：提供高层封装 API，简化开发难度

## 🏗️ 项目结构

```
openssl-csharp/
├── TongsuoCrypto/                   # 核心库项目
│   ├── Native/                      # P/Invoke 本地调用接口层
│   │   ├── TongsuoCryptoNative.cs   # 主入口文件（常量定义）
│   │   ├── TongsuoCryptoNative.*.cs # 加密算法接口（libcrypto.so）
│   │   │   ├── ASN1.cs              # ASN.1 编解码
│   │   │   ├── Base.cs              # 基础函数（初始化、版本等）
│   │   │   ├── BigNum.cs            # 大数运算
│   │   │   ├── Cipher.cs            # 对称加密算法
│   │       └── ...                  # 其他 加密 相关接口
│   │   └── TongsuoSSLNative.*.cs    # SSL/TLS 接口（libssl.so）
│   │       ├── BIO.cs               # BIO 抽象 I/O
│   │       ├── Context.cs           # SSL 上下文
│   │       ├── Session.cs           # SSL 会话
│   │       └── ...                  # 其他 SSL 相关接口
│   ├── lib/                         # 本地库文件
│   │   ├── libcrypto.so            # Tongsuo 加密算法库
│   │   └── libssl.so               # Tongsuo SSL/TLS 库
│   └── TongsuoCrypto.csproj        # 项目文件
├── TongsuoCrypto.Demo/              # 演示控制台程序
│   ├── Program.cs                   # 主演示程序
│   └── TongsuoCrypto.Demo.csproj   # 项目文件
├── TongsuoCrypto.Tests/             # 单元测试项目
│   └── TongsuoCrypto.Tests.csproj  # 测试项目文件
├── openssl-csharp.sln               # 解决方案文件
└── README.md                        # 本文档
```

## 🚀 快速开始

### 环境要求

- .NET 9.0 SDK 或更高版本
- 铜锁(Tongsuo) 8.4.0 或更高版本
- 支持的操作系统：Linux、Windows、macOS

### 安装铜锁

#### Linux (推荐安装到 /opt/tongsuo)

```bash
# 下载铜锁源代码
git clone https://github.com/Tongsuo-Project/Tongsuo.git
cd Tongsuo

# 编译安装
./config --prefix=/opt/tongsuo enable-ntls
make -j$(nproc)
sudo make install

# 配置动态库路径
echo "/opt/tongsuo/lib64" | sudo tee /etc/ld.so.conf.d/tongsuo.conf
sudo ldconfig
```

## 🤝 贡献指南

欢迎提交 Issue 和 Pull Request！

1. Fork 本仓库
2. 创建特性分支 (`git checkout -b feature/AmazingFeature`)
3. 提交更改 (`git commit -m 'Add some AmazingFeature'`)
4. 推送到分支 (`git push origin feature/AmazingFeature`)
5. 提交 Pull Request

## 📄 许可证

本项目采用 MIT 许可证。详见 [LICENSE](LICENSE) 文件。

## 🔗 相关链接

- [铜锁官网](https://www.tongsuo.net/)
- [铜锁 GitHub](https://github.com/Tongsuo-Project/Tongsuo)
- [国密算法标准](http://www.gmbz.org.cn/)
- [.NET 官方文档](https://docs.microsoft.com/dotnet/)

## 📮 联系方式

如有问题或建议，请通过以下方式联系：

- 提交 Issue

## 🙏 致谢

- 感谢 [铜锁项目](https://github.com/Tongsuo-Project/Tongsuo) 提供优秀的密码学库
- 感谢所有贡献者的支持
