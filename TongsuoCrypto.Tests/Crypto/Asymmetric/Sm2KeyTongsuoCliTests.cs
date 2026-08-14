using System.Security.Cryptography;
using System.Text;
using NUnit.Framework;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Tests.Helpers;

namespace TongsuoCrypto.Tests.Crypto.Asymmetric;

/// <summary>
/// SM2 密钥对铜锁（Tongsuo）openssl CLI 对比测试。
/// 调用 <see cref="OpenSslCommandRunner"/> 封装的铜锁命令行工具，将 TongsuoCrypto C#
/// 实现的签名/验签及加密/解密结果与 openssl CLI 输出交叉比对，验证互操作性。
/// </summary>
/// <remarks>
/// 运行前提：系统已安装铜锁并可执行 <c>/opt/tongsuo/bin/openssl</c>（或通过
/// 环境变量 <c>TONGSUO_OPENSSL_BIN</c> 指定路径）。
/// </remarks>
[TestFixture]
[Category("TongsuoCli")]
public class Sm2KeyTongsuoCliTests
{
    private static readonly byte[] TestMessage = Encoding.UTF8.GetBytes("Hello, SM2 CLI Cross-Validation!");

    // =========================================================================
    // 签名 / 验签：TongsuoCrypto ↔ openssl CLI
    // =========================================================================

    /// <summary>
    /// TongsuoCrypto 签名，铜锁 openssl CLI 验签（SM2withSM3，默认 userId）。
    /// </summary>
    [Test]
    public void Sign_TongsuoCrypto_Verify_TongsuoCli()
    {
        // Arrange
        using var key = Sm2Key.GenerateKeyPair();
        var pubPem = key.ExportPublicKeyPem();

        // Act
        byte[] sig = key.Sign(TestMessage);
        bool cliVerified = OpenSslCommandRunner.VerifySm2(pubPem, TestMessage, sig);

        // Assert
        Assert.That(cliVerified, Is.True,
            "SM2 签名（TongsuoCrypto）铜锁 CLI 验签失败。");
    }

    /// <summary>
    /// 铜锁 openssl CLI 签名，TongsuoCrypto 验签（SM2withSM3，默认 userId）。
    /// </summary>
    [Test]
    public void Sign_TongsuoCli_Verify_TongsuoCrypto()
    {
        // Arrange
        using var key = Sm2Key.GenerateKeyPair();
        var privPem = key.ExportPrivateKeyPem();
        var pubPem  = key.ExportPublicKeyPem();

        // Act
        byte[] sig = OpenSslCommandRunner.SignSm2(privPem, TestMessage);

        // Import public key and verify
        using var pubKey = Sm2Key.ImportFromPublicKeyPem(pubPem);
        bool csVerified = pubKey.Verify(TestMessage, sig);

        // Assert
        Assert.That(csVerified, Is.True,
            "SM2 签名（铜锁 CLI）TongsuoCrypto 验签失败。");
    }

    /// <summary>
    /// 篡改数据后，铜锁 CLI 验签应返回 false。
    /// </summary>
    [Test]
    public void Sign_TongsuoCrypto_Verify_TongsuoCli_TamperedData_Fails()
    {
        // Arrange
        using var key = Sm2Key.GenerateKeyPair();
        var pubPem = key.ExportPublicKeyPem();
        byte[] sig = key.Sign(TestMessage);

        // Act
        var tampered = (byte[])TestMessage.Clone();
        tampered[0] ^= 0xFF;
        bool cliVerified = OpenSslCommandRunner.VerifySm2(pubPem, tampered, sig);

        // Assert
        Assert.That(cliVerified, Is.False,
            "SM2 验签（CLI）：篡改数据后不应通过验签。");
    }

    /// <summary>
    /// 随机大数据签名交叉验证。
    /// </summary>
    [Test]
    public void Sign_TongsuoCrypto_Verify_TongsuoCli_RandomData()
    {
        // Arrange
        using var key = Sm2Key.GenerateKeyPair();
        var pubPem = key.ExportPublicKeyPem();
        byte[] data = RandomNumberGenerator.GetBytes(1024);

        // Act
        byte[] sig = key.Sign(data);
        bool cliVerified = OpenSslCommandRunner.VerifySm2(pubPem, data, sig);

        // Assert
        Assert.That(cliVerified, Is.True,
            "SM2 随机数据签名（TongsuoCrypto）铜锁 CLI 验签失败。");
    }

    // =========================================================================
    // 加密 / 解密：TongsuoCrypto ↔ openssl CLI
    // =========================================================================

    /// <summary>
    /// TongsuoCrypto 加密，铜锁 openssl CLI 解密（C1C3C2 格式）。
    /// </summary>
    [Test]
    public void Encrypt_TongsuoCrypto_Decrypt_TongsuoCli()
    {
        // Arrange
        using var key = Sm2Key.GenerateKeyPair();
        var privPem = key.ExportPrivateKeyPem();

        // Act
        byte[] ciphertext = key.Encrypt(TestMessage);
        byte[] cliPlaintext = OpenSslCommandRunner.DecryptSm2(privPem, ciphertext);

        // Assert
        Assert.That(cliPlaintext, Is.EqualTo(TestMessage),
            $"SM2 加密（TongsuoCrypto）铜锁 CLI 解密结果不匹配。\n  期望：{Convert.ToHexString(TestMessage)}\n  实际：{Convert.ToHexString(cliPlaintext)}");
    }

    /// <summary>
    /// 铜锁 openssl CLI 加密，TongsuoCrypto 解密（C1C3C2 格式）。
    /// </summary>
    [Test]
    public void Encrypt_TongsuoCli_Decrypt_TongsuoCrypto()
    {
        // Arrange
        using var key = Sm2Key.GenerateKeyPair();
        var pubPem = key.ExportPublicKeyPem();

        // Act
        byte[] ciphertext = OpenSslCommandRunner.EncryptSm2(pubPem, TestMessage);
        byte[] csPlaintext = key.Decrypt(ciphertext);

        // Assert
        Assert.That(csPlaintext, Is.EqualTo(TestMessage),
            $"SM2 加密（铜锁 CLI）TongsuoCrypto 解密结果不匹配。\n  期望：{Convert.ToHexString(TestMessage)}\n  实际：{Convert.ToHexString(csPlaintext)}");
    }

    /// <summary>
    /// 随机数据：TongsuoCrypto 加密，铜锁 CLI 解密。
    /// </summary>
    [Test]
    public void Encrypt_TongsuoCrypto_Decrypt_TongsuoCli_RandomData()
    {
        // Arrange
        using var key = Sm2Key.GenerateKeyPair();
        var privPem = key.ExportPrivateKeyPem();
        byte[] data = RandomNumberGenerator.GetBytes(64);

        // Act
        byte[] ciphertext  = key.Encrypt(data);
        byte[] cliPlaintext = OpenSslCommandRunner.DecryptSm2(privPem, ciphertext);

        // Assert
        Assert.That(cliPlaintext, Is.EqualTo(data),
            "SM2 随机数据加密（TongsuoCrypto）铜锁 CLI 解密结果不匹配。");
    }
}
