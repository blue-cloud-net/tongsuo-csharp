using System.Security.Cryptography;
using System.Text;
using NUnit.Framework;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Tests.Helpers;

namespace TongsuoCrypto.Tests.Crypto.Asymmetric;

/// <summary>
/// EC 密钥对铜锁（Tongsuo）openssl CLI 对比测试。
/// 将 TongsuoCrypto C# 实现的 ECDSA 签名/验签结果与 openssl CLI 输出交叉比对，
/// 验证互操作性。
/// </summary>
/// <remarks>
/// 运行前提：系统已安装铜锁并可执行 <c>/opt/tongsuo/bin/openssl</c>（或通过
/// 环境变量 <c>TONGSUO_OPENSSL_BIN</c> 指定路径）。
/// </remarks>
[TestFixture]
[Category("TongsuoCli")]
public class EcKeyTongsuoCliTests
{
    private static readonly byte[] TestMessage = Encoding.UTF8.GetBytes("Hello, ECDSA CLI Cross-Validation!");

    // =========================================================================
    // P-256 签名 / 验签：TongsuoCrypto ↔ openssl CLI
    // =========================================================================

    /// <summary>
    /// TongsuoCrypto P-256 签名，铜锁 openssl CLI 验签（SHA256withECDSA）。
    /// </summary>
    [Test]
    public void SignP256_TongsuoCrypto_Verify_TongsuoCli()
    {
        // Arrange
        using var key = EcKey.GenerateP256();
        var pubPem = key.ExportPublicKeyPem();

        // Act
        byte[] sig = key.Sign(TestMessage);
        bool cliVerified = OpenSslCommandRunner.VerifyEcdsa(pubPem, TestMessage, sig);

        // Assert
        Assert.That(cliVerified, Is.True,
            "ECDSA P-256 签名（TongsuoCrypto）铜锁 CLI 验签失败。");
    }

    /// <summary>
    /// 铜锁 openssl CLI P-256 签名，TongsuoCrypto 验签（SHA256withECDSA）。
    /// </summary>
    [Test]
    public void SignP256_TongsuoCli_Verify_TongsuoCrypto()
    {
        // Arrange
        using var key = EcKey.GenerateP256();
        var privPem = key.ExportPrivateKeyPem();
        var pubPem  = key.ExportPublicKeyPem();

        // Act
        byte[] sig = OpenSslCommandRunner.SignEcdsa(privPem, TestMessage);
        using var pubKey = EcKey.ImportFromPublicKeyPem(pubPem);
        bool csVerified = pubKey.Verify(TestMessage, sig);

        // Assert
        Assert.That(csVerified, Is.True,
            "ECDSA P-256 签名（铜锁 CLI）TongsuoCrypto 验签失败。");
    }

    /// <summary>
    /// 篡改数据后，铜锁 CLI 验签应返回 false（P-256）。
    /// </summary>
    [Test]
    public void SignP256_TongsuoCrypto_Verify_TongsuoCli_TamperedData_Fails()
    {
        // Arrange
        using var key = EcKey.GenerateP256();
        var pubPem = key.ExportPublicKeyPem();
        byte[] sig = key.Sign(TestMessage);

        // Act
        var tampered = (byte[])TestMessage.Clone();
        tampered[0] ^= 0xFF;
        bool cliVerified = OpenSslCommandRunner.VerifyEcdsa(pubPem, tampered, sig);

        // Assert
        Assert.That(cliVerified, Is.False,
            "ECDSA P-256 验签（CLI）：篡改数据后不应通过验签。");
    }

    // =========================================================================
    // P-384 签名 / 验签：TongsuoCrypto ↔ openssl CLI
    // =========================================================================

    /// <summary>
    /// TongsuoCrypto P-384 签名，铜锁 openssl CLI 验签（SHA256withECDSA）。
    /// </summary>
    [Test]
    public void SignP384_TongsuoCrypto_Verify_TongsuoCli()
    {
        // Arrange
        using var key = EcKey.GenerateP384();
        var pubPem = key.ExportPublicKeyPem();

        // Act
        byte[] sig = key.Sign(TestMessage);
        bool cliVerified = OpenSslCommandRunner.VerifyEcdsa(pubPem, TestMessage, sig);

        // Assert
        Assert.That(cliVerified, Is.True,
            "ECDSA P-384 签名（TongsuoCrypto）铜锁 CLI 验签失败。");
    }

    /// <summary>
    /// 铜锁 openssl CLI P-384 签名，TongsuoCrypto 验签（SHA256withECDSA）。
    /// </summary>
    [Test]
    public void SignP384_TongsuoCli_Verify_TongsuoCrypto()
    {
        // Arrange
        using var key = EcKey.GenerateP384();
        var privPem = key.ExportPrivateKeyPem();
        var pubPem  = key.ExportPublicKeyPem();

        // Act
        byte[] sig = OpenSslCommandRunner.SignEcdsa(privPem, TestMessage);
        using var pubKey = EcKey.ImportFromPublicKeyPem(pubPem);
        bool csVerified = pubKey.Verify(TestMessage, sig);

        // Assert
        Assert.That(csVerified, Is.True,
            "ECDSA P-384 签名（铜锁 CLI）TongsuoCrypto 验签失败。");
    }

    /// <summary>
    /// 随机大数据 P-256 签名交叉验证。
    /// </summary>
    [Test]
    public void SignP256_RandomData_TongsuoCrypto_Verify_TongsuoCli()
    {
        // Arrange
        using var key = EcKey.GenerateP256();
        var pubPem = key.ExportPublicKeyPem();
        byte[] data = RandomNumberGenerator.GetBytes(1024);

        // Act
        byte[] sig = key.Sign(data);
        bool cliVerified = OpenSslCommandRunner.VerifyEcdsa(pubPem, data, sig);

        // Assert
        Assert.That(cliVerified, Is.True,
            "ECDSA P-256 随机数据签名（TongsuoCrypto）铜锁 CLI 验签失败。");
    }
}
