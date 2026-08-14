using System.Security.Cryptography;
using System.Text;
using NUnit.Framework;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Tests.Helpers;

namespace TongsuoCrypto.Tests.Crypto.Asymmetric;

/// <summary>
/// RSA 密钥对铜锁（Tongsuo）openssl CLI 对比测试。
/// 将 TongsuoCrypto C# 实现的签名/验签及 OAEP 加解密与 openssl CLI 输出交叉比对，
/// 验证互操作性。
/// </summary>
/// <remarks>
/// 运行前提：系统已安装铜锁并可执行 <c>/opt/tongsuo/bin/openssl</c>（或通过
/// 环境变量 <c>TONGSUO_OPENSSL_BIN</c> 指定路径）。
/// </remarks>
[TestFixture]
[Category("TongsuoCli")]
public class RsaKeyTongsuoCliTests
{
    private static readonly byte[] TestMessage = Encoding.UTF8.GetBytes("Hello, RSA CLI Cross-Validation!");

    // =========================================================================
    // 签名 / 验签：TongsuoCrypto ↔ openssl CLI
    // =========================================================================

    /// <summary>
    /// TongsuoCrypto RSA-2048 签名，铜锁 openssl CLI 验签（SHA256withRSA）。
    /// </summary>
    [Test]
    public void SignRsa2048_TongsuoCrypto_Verify_TongsuoCli()
    {
        // Arrange
        using var key = RsaKey.GenerateKeyPair(2048);
        var pubPem = key.ExportPublicKeyPem();

        // Act
        byte[] sig = key.Sign(TestMessage);
        bool cliVerified = OpenSslCommandRunner.VerifyRsa(pubPem, TestMessage, sig);

        // Assert
        Assert.That(cliVerified, Is.True,
            "RSA-2048 签名（TongsuoCrypto）铜锁 CLI 验签失败。");
    }

    /// <summary>
    /// 铜锁 openssl CLI RSA-2048 签名，TongsuoCrypto 验签（SHA256withRSA）。
    /// </summary>
    [Test]
    public void SignRsa2048_TongsuoCli_Verify_TongsuoCrypto()
    {
        // Arrange
        using var key = RsaKey.GenerateKeyPair(2048);
        var privPem = key.ExportPrivateKeyPem();
        var pubPem  = key.ExportPublicKeyPem();

        // Act
        byte[] sig = OpenSslCommandRunner.SignRsa(privPem, TestMessage);
        using var pubKey = RsaKey.ImportFromPublicKeyPem(pubPem);
        bool csVerified = pubKey.Verify(TestMessage, sig);

        // Assert
        Assert.That(csVerified, Is.True,
            "RSA-2048 签名（铜锁 CLI）TongsuoCrypto 验签失败。");
    }

    /// <summary>
    /// 篡改数据后，铜锁 CLI 验签应返回 false。
    /// </summary>
    [Test]
    public void SignRsa2048_TongsuoCrypto_Verify_TongsuoCli_TamperedData_Fails()
    {
        // Arrange
        using var key = RsaKey.GenerateKeyPair(2048);
        var pubPem = key.ExportPublicKeyPem();
        byte[] sig = key.Sign(TestMessage);

        // Act
        var tampered = (byte[])TestMessage.Clone();
        tampered[0] ^= 0xFF;
        bool cliVerified = OpenSslCommandRunner.VerifyRsa(pubPem, tampered, sig);

        // Assert
        Assert.That(cliVerified, Is.False,
            "RSA-2048 验签（CLI）：篡改数据后不应通过验签。");
    }

    /// <summary>
    /// 随机大数据签名交叉验证（RSA-2048）。
    /// </summary>
    [Test]
    public void SignRsa2048_RandomData_TongsuoCrypto_Verify_TongsuoCli()
    {
        // Arrange
        using var key = RsaKey.GenerateKeyPair(2048);
        var pubPem = key.ExportPublicKeyPem();
        byte[] data = RandomNumberGenerator.GetBytes(512);

        // Act
        byte[] sig = key.Sign(data);
        bool cliVerified = OpenSslCommandRunner.VerifyRsa(pubPem, data, sig);

        // Assert
        Assert.That(cliVerified, Is.True,
            "RSA-2048 随机数据签名（TongsuoCrypto）铜锁 CLI 验签失败。");
    }

    // =========================================================================
    // 加密 / 解密（OAEP）：TongsuoCrypto ↔ openssl CLI
    // =========================================================================

    /// <summary>
    /// TongsuoCrypto OAEP 加密，铜锁 openssl CLI OAEP 解密（SHA-1）。
    /// </summary>
    [Test]
    public void EncryptOaep_TongsuoCrypto_Decrypt_TongsuoCli()
    {
        // Arrange
        using var key = RsaKey.GenerateKeyPair(2048);
        var privPem = key.ExportPrivateKeyPem();

        // Act
        byte[] ciphertext   = key.Encrypt(TestMessage);
        byte[] cliPlaintext = OpenSslCommandRunner.DecryptRsa(privPem, ciphertext);

        // Assert
        Assert.That(cliPlaintext, Is.EqualTo(TestMessage),
            $"RSA OAEP 加密（TongsuoCrypto）铜锁 CLI 解密结果不匹配。\n  期望：{Convert.ToHexString(TestMessage)}\n  实际：{Convert.ToHexString(cliPlaintext)}");
    }

    /// <summary>
    /// 铜锁 openssl CLI OAEP 加密，TongsuoCrypto OAEP 解密（SHA-1）。
    /// </summary>
    [Test]
    public void EncryptOaep_TongsuoCli_Decrypt_TongsuoCrypto()
    {
        // Arrange
        using var key = RsaKey.GenerateKeyPair(2048);
        var pubPem = key.ExportPublicKeyPem();

        // Act
        byte[] ciphertext  = OpenSslCommandRunner.EncryptRsa(pubPem, TestMessage);
        byte[] csPlaintext = key.Decrypt(ciphertext);

        // Assert
        Assert.That(csPlaintext, Is.EqualTo(TestMessage),
            $"RSA OAEP 加密（铜锁 CLI）TongsuoCrypto 解密结果不匹配。\n  期望：{Convert.ToHexString(TestMessage)}\n  实际：{Convert.ToHexString(csPlaintext)}");
    }
}
