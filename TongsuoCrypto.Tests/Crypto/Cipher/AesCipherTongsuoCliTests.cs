using System.Security.Cryptography;
using NUnit.Framework;
using TongsuoCrypto.Crypto.Cipher;
using TongsuoCrypto.Tests.Helpers;

namespace TongsuoCrypto.Tests.Crypto.Cipher;

/// <summary>
/// AES 算法铜锁（Tongsuo）openssl CLI 对比测试。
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
public class AesCipherTongsuoCliTests
{
    // =========================================================================
    // AES-ECB CLI 对比
    // =========================================================================

    /// <summary>
    /// AES-128-ECB 加密：C# 实现与铜锁 openssl CLI 对比（随机密钥，块对齐无填充）。
    /// </summary>
    [Test]
    public void EncryptEcb_Aes128_CompareWithTongsuoCli()
    {
        // Arrange
        byte[] key       = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(32);

        // Act
        using var aes = new AesCipher();
        aes.KeySize = 128;
        aes.Mode    = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        byte[] csharpResult = aes.CreateEncryptor(key, null).TransformFinalBlock(plaintext, 0, plaintext.Length);
        byte[] cliResult    = OpenSslCommandRunner.EncryptAes128Ecb(key, plaintext);

        // Assert
        Assert.That(csharpResult, Is.EqualTo(cliResult),
            $"AES-128-ECB 加密：C# 与 openssl CLI 输出不一致。\n  C#：{Convert.ToHexString(csharpResult)}\n CLI：{Convert.ToHexString(cliResult)}");
    }

    /// <summary>
    /// AES-256-ECB 加密：C# 实现与铜锁 openssl CLI 对比（随机密钥，块对齐无填充）。
    /// </summary>
    [Test]
    public void EncryptEcb_Aes256_CompareWithTongsuoCli()
    {
        // Arrange
        byte[] key       = RandomNumberGenerator.GetBytes(32);
        byte[] plaintext = RandomNumberGenerator.GetBytes(16);

        // Act
        using var aes = new AesCipher();
        aes.KeySize = 256;
        aes.Mode    = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        byte[] csharpResult = aes.CreateEncryptor(key, null).TransformFinalBlock(plaintext, 0, plaintext.Length);
        byte[] cliResult    = OpenSslCommandRunner.EncryptAes256Ecb(key, plaintext);

        // Assert
        Assert.That(csharpResult, Is.EqualTo(cliResult),
            $"AES-256-ECB 加密：C# 与 openssl CLI 输出不一致。\n  C#：{Convert.ToHexString(csharpResult)}\n CLI：{Convert.ToHexString(cliResult)}");
    }

    // =========================================================================
    // AES-CBC CLI 对比
    // =========================================================================

    /// <summary>
    /// AES-128-CBC 加密：C# 实现与铜锁 openssl CLI 对比（随机密钥/IV，块对齐无填充）。
    /// </summary>
    [Test]
    public void EncryptCbc_Aes128_CompareWithTongsuoCli()
    {
        // Arrange
        byte[] key       = RandomNumberGenerator.GetBytes(16);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(32);

        // Act
        using var aes = new AesCipher();
        aes.KeySize = 128;
        aes.Mode    = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        byte[] csharpResult = aes.CreateEncryptor(key, iv).TransformFinalBlock(plaintext, 0, plaintext.Length);
        byte[] cliResult    = OpenSslCommandRunner.EncryptAes128Cbc(key, iv, plaintext);

        // Assert
        Assert.That(csharpResult, Is.EqualTo(cliResult),
            $"AES-128-CBC 加密：C# 与 openssl CLI 输出不一致。\n  C#：{Convert.ToHexString(csharpResult)}\n CLI：{Convert.ToHexString(cliResult)}");
    }

    /// <summary>
    /// AES-256-CBC 加密：C# 实现与铜锁 openssl CLI 对比（随机密钥/IV，块对齐无填充）。
    /// </summary>
    [Test]
    public void EncryptCbc_Aes256_CompareWithTongsuoCli()
    {
        // Arrange
        byte[] key       = RandomNumberGenerator.GetBytes(32);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(48);

        // Act
        using var aes = new AesCipher();
        aes.KeySize = 256;
        aes.Mode    = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        byte[] csharpResult = aes.CreateEncryptor(key, iv).TransformFinalBlock(plaintext, 0, plaintext.Length);
        byte[] cliResult    = OpenSslCommandRunner.EncryptAes256Cbc(key, iv, plaintext);

        // Assert
        Assert.That(csharpResult, Is.EqualTo(cliResult),
            $"AES-256-CBC 加密：C# 与 openssl CLI 输出不一致。\n  C#：{Convert.ToHexString(csharpResult)}\n CLI：{Convert.ToHexString(cliResult)}");
    }

    /// <summary>
    /// AES-128-CBC 解密：C# 实现与铜锁 openssl CLI 对比（随机密钥/IV，块对齐无填充）。
    /// </summary>
    [Test]
    public void DecryptCbc_Aes128_CompareWithTongsuoCli()
    {
        // Arrange（先用 C# 加密生成密文）
        byte[] key       = RandomNumberGenerator.GetBytes(16);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(32);

        using var aes = new AesCipher();
        aes.KeySize = 128;
        aes.Mode    = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        byte[] ciphertext = aes.CreateEncryptor(key, iv).TransformFinalBlock(plaintext, 0, plaintext.Length);

        // Act
        byte[] csharpResult = aes.CreateDecryptor(key, iv).TransformFinalBlock(ciphertext, 0, ciphertext.Length);
        byte[] cliResult    = OpenSslCommandRunner.DecryptAes128Cbc(key, iv, ciphertext);

        // Assert
        Assert.That(csharpResult, Is.EqualTo(cliResult),
            $"AES-128-CBC 解密：C# 与 openssl CLI 输出不一致。\n  C#：{Convert.ToHexString(csharpResult)}\n CLI：{Convert.ToHexString(cliResult)}");
    }

    /// <summary>
    /// AES-256-CBC 解密：C# 实现与铜锁 openssl CLI 对比（随机密钥/IV，块对齐无填充）。
    /// </summary>
    [Test]
    public void DecryptCbc_Aes256_CompareWithTongsuoCli()
    {
        // Arrange（先用 C# 加密生成密文）
        byte[] key       = RandomNumberGenerator.GetBytes(32);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(48);

        using var aes = new AesCipher();
        aes.KeySize = 256;
        aes.Mode    = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        byte[] ciphertext = aes.CreateEncryptor(key, iv).TransformFinalBlock(plaintext, 0, plaintext.Length);

        // Act
        byte[] csharpResult = aes.CreateDecryptor(key, iv).TransformFinalBlock(ciphertext, 0, ciphertext.Length);
        byte[] cliResult    = OpenSslCommandRunner.DecryptAes256Cbc(key, iv, ciphertext);

        // Assert
        Assert.That(csharpResult, Is.EqualTo(cliResult),
            $"AES-256-CBC 解密：C# 与 openssl CLI 输出不一致。\n  C#：{Convert.ToHexString(csharpResult)}\n CLI：{Convert.ToHexString(cliResult)}");
    }

    // =========================================================================
    // AES-CTR CLI 对比
    // =========================================================================

    /// <summary>
    /// AES-128-CTR 加密：C# 实现与铜锁 openssl CLI 对比（随机密钥/IV，非块对齐长度）。
    /// CTR 为流式模式，密文长度等于明文长度，无需填充。
    /// </summary>
    [Test]
    public void EncryptCtr_Aes128_CompareWithTongsuoCli()
    {
        // Arrange（非块对齐，验证流式处理正确性）
        byte[] key       = RandomNumberGenerator.GetBytes(16);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(41);

        // Act
        byte[] csharpResult = AesCipher.TransformCtr(plaintext, key, iv);
        byte[] cliResult    = OpenSslCommandRunner.EncryptAes128Ctr(key, iv, plaintext);

        // Assert
        Assert.That(csharpResult, Is.EqualTo(cliResult),
            $"AES-128-CTR 加密：C# 与 openssl CLI 输出不一致。\n  C#：{Convert.ToHexString(csharpResult)}\n CLI：{Convert.ToHexString(cliResult)}");
    }

    /// <summary>
    /// AES-256-CTR 加密：C# 实现与铜锁 openssl CLI 对比（随机密钥/IV，块对齐长度）。
    /// </summary>
    [Test]
    public void EncryptCtr_Aes256_CompareWithTongsuoCli()
    {
        // Arrange
        byte[] key       = RandomNumberGenerator.GetBytes(32);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(64);

        // Act
        byte[] csharpResult = AesCipher.TransformCtr(plaintext, key, iv);
        byte[] cliResult    = OpenSslCommandRunner.EncryptAes256Ctr(key, iv, plaintext);

        // Assert
        Assert.That(csharpResult, Is.EqualTo(cliResult),
            $"AES-256-CTR 加密：C# 与 openssl CLI 输出不一致。\n  C#：{Convert.ToHexString(csharpResult)}\n CLI：{Convert.ToHexString(cliResult)}");
    }
}
