using System.Security.Cryptography;
using NUnit.Framework;
using TongsuoCrypto.Crypto.Cipher;
using TongsuoCrypto.Tests.Helpers;

namespace TongsuoCrypto.Tests.Crypto.Cipher;

/// <summary>
/// SM4 算法铜锁（Tongsuo）openssl CLI 对比测试。
/// 调用 <see cref="OpenSslCommandRunner"/> 封装的铜锁命令行工具，
/// 将 TongsuoCrypto C# 实现的加解密结果与 openssl CLI 输出逐字节比对，
/// 验证两者一致性。
/// </summary>
/// <remarks>
/// 运行前提：系统已安装铜锁并可执行 <c>/opt/tongsuo/bin/openssl</c>（或通过
/// 环境变量 <c>TONGSUO_OPENSSL_BIN</c> 指定路径）。
/// </remarks>
[TestFixture]
[Category("TongsuoCli")]
public class SM4CipherTongsuoCliTests
{
    /// <summary>GB/T 32907 标准密钥（用于 CLI 交叉验证的固定参考值）</summary>
    private static readonly byte[] StdKey = Convert.FromHexString("0123456789ABCDEFFEDCBA9876543210");

    // =========================================================================
    // SM4-ECB CLI 对比
    // =========================================================================

    /// <summary>
    /// SM4-ECB 加密：C# 实现与铜锁 openssl CLI 对比（随机密钥，块对齐无填充）。
    /// </summary>
    [Test]
    public void EncryptEcb_CompareWithTongsuoCli()
    {
        // Arrange（CLI 使用 -no-pad，需块对齐数据）
        byte[] key       = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(32); // 2 个完整块

        // Act
        using var sm4 = new SM4Cipher();
        sm4.Mode    = CipherMode.ECB;
        sm4.Padding = PaddingMode.None;
        sm4.Key     = key;
        byte[] csharpResult = sm4.CreateEncryptor().TransformFinalBlock(plaintext, 0, plaintext.Length);
        byte[] cliResult    = OpenSslCommandRunner.EncryptSm4Ecb(key, plaintext);

        // Assert
        Assert.That(csharpResult, Is.EqualTo(cliResult),
            $"SM4-ECB 加密：C# 与 openssl CLI 结果不一致。\n  C#：{Convert.ToHexString(csharpResult)}\n CLI：{Convert.ToHexString(cliResult)}");
    }

    /// <summary>
    /// SM4-ECB 解密：C# 实现与铜锁 openssl CLI 对比（标准密文，无填充）。
    /// </summary>
    [Test]
    public void DecryptEcb_CompareWithTongsuoCli()
    {
        // Arrange（使用 GB/T 32907 标准密文）
        byte[] key        = StdKey;
        byte[] ciphertext = Convert.FromHexString("681EDF34D206965E86B3E94F536E4246");

        // Act
        using var sm4 = new SM4Cipher();
        sm4.Mode    = CipherMode.ECB;
        sm4.Padding = PaddingMode.None;
        sm4.Key     = key;
        byte[] csharpResult = sm4.CreateDecryptor().TransformFinalBlock(ciphertext, 0, ciphertext.Length);
        byte[] cliResult    = OpenSslCommandRunner.DecryptSm4Ecb(key, ciphertext);

        // Assert
        Assert.That(csharpResult, Is.EqualTo(cliResult),
            $"SM4-ECB 解密：C# 与 openssl CLI 结果不一致。\n  C#：{Convert.ToHexString(csharpResult)}\n CLI：{Convert.ToHexString(cliResult)}");
    }

    // =========================================================================
    // SM4-CBC CLI 对比
    // =========================================================================

    /// <summary>
    /// SM4-CBC 加密：C# 实现与铜锁 openssl CLI 对比（随机密钥/IV，块对齐无填充）。
    /// </summary>
    [Test]
    public void EncryptCbc_CompareWithTongsuoCli()
    {
        // Arrange
        byte[] key       = RandomNumberGenerator.GetBytes(16);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(32); // 2 个块，无需填充

        // Act
        using var sm4 = new SM4Cipher();
        sm4.Mode    = CipherMode.CBC;
        sm4.Padding = PaddingMode.None;
        sm4.Key     = key;
        sm4.IV      = iv;
        byte[] csharpResult = sm4.CreateEncryptor().TransformFinalBlock(plaintext, 0, plaintext.Length);
        byte[] cliResult    = OpenSslCommandRunner.EncryptSm4Cbc(key, iv, plaintext);

        // Assert
        Assert.That(csharpResult, Is.EqualTo(cliResult),
            $"SM4-CBC 加密：C# 与 openssl CLI 输出不一致。\n  C#：{Convert.ToHexString(csharpResult)}\n CLI：{Convert.ToHexString(cliResult)}");
    }

    /// <summary>
    /// SM4-CBC 解密：C# 实现与铜锁 openssl CLI 对比（随机密钥/IV，块对齐无填充）。
    /// </summary>
    [Test]
    public void DecryptCbc_CompareWithTongsuoCli()
    {
        // Arrange（先用 C# 加密生成密文）
        byte[] key       = RandomNumberGenerator.GetBytes(16);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(48); // 3 个块

        using var sm4 = new SM4Cipher();
        sm4.Mode    = CipherMode.CBC;
        sm4.Padding = PaddingMode.None;
        sm4.Key     = key;
        sm4.IV      = iv;
        byte[] ciphertext = sm4.CreateEncryptor().TransformFinalBlock(plaintext, 0, plaintext.Length);

        // Act
        byte[] csharpResult = sm4.CreateDecryptor().TransformFinalBlock(ciphertext, 0, ciphertext.Length);
        byte[] cliResult    = OpenSslCommandRunner.DecryptSm4Cbc(key, iv, ciphertext);

        // Assert
        Assert.That(csharpResult, Is.EqualTo(cliResult),
            $"SM4-CBC 解密：C# 与 openssl CLI 输出不一致。\n  C#：{Convert.ToHexString(csharpResult)}\n CLI：{Convert.ToHexString(cliResult)}");
    }

    // =========================================================================
    // SM4-CTR CLI 对比
    // =========================================================================

    /// <summary>
    /// SM4-CTR 加密：C# 实现与铜锁 openssl CLI 对比（随机密钥/IV，非块对齐长度）。
    /// CTR 为流式模式，密文长度等于明文长度，无需填充。
    /// </summary>
    [Test]
    public void EncryptCtr_CompareWithTongsuoCli()
    {
        // Arrange（非块对齐，验证流式处理正确性）
        byte[] key       = RandomNumberGenerator.GetBytes(16);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(37);

        // Act
        byte[] csharpResult = SM4Cipher.TransformCtr(plaintext, key, iv);
        byte[] cliResult    = OpenSslCommandRunner.EncryptSm4Ctr(key, iv, plaintext);

        // Assert
        Assert.That(csharpResult, Is.EqualTo(cliResult),
            $"SM4-CTR 加密：C# 与 openssl CLI 输出不一致。\n  C#：{Convert.ToHexString(csharpResult)}\n CLI：{Convert.ToHexString(cliResult)}");
    }
}
