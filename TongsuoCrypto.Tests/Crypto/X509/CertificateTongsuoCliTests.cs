using System.Security.Cryptography;
using System.Text;
using NUnit.Framework;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Crypto.X509;
using TongsuoCrypto.Tests.Helpers;

namespace TongsuoCrypto.Tests.Crypto.X509;

/// <summary>
/// X.509 证书及 CSR 铜锁（Tongsuo）openssl CLI 对比测试。
/// 将 TongsuoCrypto C# 生成的证书/CSR 交由 openssl CLI 验证，及反向验证，
/// 覆盖 SM2 / RSA / EC 三种密钥类型。
/// </summary>
/// <remarks>
/// 运行前提：系统已安装铜锁并可执行 <c>/opt/tongsuo/bin/openssl</c>（或通过
/// 环境变量 <c>TONGSUO_OPENSSL_BIN</c> 指定路径）。
/// </remarks>
[TestFixture]
[Category("TongsuoCli")]
public class CertificateTongsuoCliTests
{
    // =========================================================================
    // 自签名证书：铜锁 CLI 验证 TongsuoCrypto 生成的证书
    // =========================================================================

    /// <summary>
    /// TongsuoCrypto 生成 SM2 自签名证书，铜锁 CLI <c>openssl verify</c> 验证通过。
    /// </summary>
    [Test]
    public void SelfSigned_Sm2_TongsuoCrypto_Verify_TongsuoCli()
    {
        // Arrange
        using var key = Sm2Key.GenerateKeyPair();
        using var cert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("SM2 CLI Test CA").Country("CN"),
            key, days: 365, serial: 1);

        var certPem = cert.ToPem();

        // Act
        bool cliVerified = OpenSslCommandRunner.VerifyCertificate(certPem, certPem);

        // Assert
        Assert.That(cliVerified, Is.True,
            "SM2 自签名证书（TongsuoCrypto）铜锁 CLI 验证失败。");
    }

    /// <summary>
    /// TongsuoCrypto 生成 RSA 自签名证书，铜锁 CLI 验证通过。
    /// </summary>
    [Test]
    public void SelfSigned_Rsa_TongsuoCrypto_Verify_TongsuoCli()
    {
        // Arrange
        using var key = RsaKey.GenerateKeyPair(2048);
        using var cert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("RSA CLI Test CA").Country("CN"),
            key, days: 365, serial: 1);

        var certPem = cert.ToPem();

        // Act
        bool cliVerified = OpenSslCommandRunner.VerifyCertificate(certPem, certPem);

        // Assert
        Assert.That(cliVerified, Is.True,
            "RSA 自签名证书（TongsuoCrypto）铜锁 CLI 验证失败。");
    }

    /// <summary>
    /// TongsuoCrypto 生成 EC P-256 自签名证书，铜锁 CLI 验证通过。
    /// </summary>
    [Test]
    public void SelfSigned_EcP256_TongsuoCrypto_Verify_TongsuoCli()
    {
        // Arrange
        using var key = EcKey.GenerateP256();
        using var cert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("EC P-256 CLI Test CA").Country("CN"),
            key, days: 365, serial: 1);

        var certPem = cert.ToPem();

        // Act
        bool cliVerified = OpenSslCommandRunner.VerifyCertificate(certPem, certPem);

        // Assert
        Assert.That(cliVerified, Is.True,
            "EC P-256 自签名证书（TongsuoCrypto）铜锁 CLI 验证失败。");
    }

    // =========================================================================
    // 证书链交叉验证：CLI 生成（含 CA:TRUE 扩展） → TongsuoCrypto 验证
    //
    // 注意：TongsuoCrypto 的 GenerateSelfSigned 目前不添加 basicConstraints CA:TRUE
    // 扩展，因此 openssl verify 无法将其用作 CA 进行链验证（error 79: invalid CA
    // certificate）。此处反向测试：由铜锁 CLI 生成含 CA:TRUE 扩展的证书链，
    // 再由 TongsuoCrypto 加载并验签，确保跨实现互操作性。
    // =========================================================================

    /// <summary>
    /// 铜锁 CLI 生成 SM2 证书链（含 CA:TRUE 扩展），TongsuoCrypto 加载并验证签名。
    /// </summary>
    [Test]
    public void CliGeneratedSm2Chain_TongsuoCrypto_Verify()
    {
        // 1. TongsuoCrypto 生成 SM2 CA 密钥，CLI 生成含 CA:TRUE 的 CA 证书
        using var caKey = Sm2Key.GenerateKeyPair();
        string caKeyPem  = caKey.ExportPrivateKeyPem();
        string caCertPem = OpenSslCommandRunner.CreateSm2SelfSignedCaCert(caKeyPem, "/CN=SM2 CLI CA/C=CN");

        // 2. TongsuoCrypto 生成 SM2 EE 密钥 + CSR，CLI 用 CA 签发 EE 证书
        using var eeKey = Sm2Key.GenerateKeyPair();
        using var csr   = CertificateRequest.Create(
            new X509NameBuilder().CommonName("SM2 End Entity").Country("CN"), eeKey);
        string eeCertPem = OpenSslCommandRunner.SignSm2Csr(caCertPem, caKeyPem, csr.ToPem());

        // 3. 加载到 TongsuoCrypto 并验证签名
        using var caCert = Certificate.LoadFromPem(caCertPem);
        using var eeCert = Certificate.LoadFromPem(eeCertPem);

        bool result = eeCert.Verify(caCert);
        Assert.That(result, Is.True,
            "铜锁 CLI 签发的 SM2 EE 证书，TongsuoCrypto 链验签失败。");
    }

    /// <summary>
    /// 铜锁 CLI 生成 SM2 证书链，铜锁 CLI 再次验证该链（确认 CLI 链正确性）。
    /// TongsuoCrypto 导出密钥，CLI 全程签发，CLI 全程验证。
    /// </summary>
    [Test]
    public void CliGeneratedSm2Chain_TongsuoCli_Verify()
    {
        // TongsuoCrypto 生成 SM2 CA 密钥，CLI 创建 CA 证书 + EE 证书
        using var caKey = Sm2Key.GenerateKeyPair();
        string caKeyPem  = caKey.ExportPrivateKeyPem();
        string caCertPem = OpenSslCommandRunner.CreateSm2SelfSignedCaCert(caKeyPem, "/CN=SM2 CLI CA/C=CN");

        using var eeKey = Sm2Key.GenerateKeyPair();
        using var csr   = CertificateRequest.Create(
            new X509NameBuilder().CommonName("SM2 End Entity").Country("CN"), eeKey);
        string eeCertPem = OpenSslCommandRunner.SignSm2Csr(caCertPem, caKeyPem, csr.ToPem());

        // 铜锁 CLI 验证签发链
        bool cliVerified = OpenSslCommandRunner.VerifyCertificate(eeCertPem, caCertPem);
        Assert.That(cliVerified, Is.True,
            "铜锁 CLI 签发的 SM2 证书链，铜锁 CLI verify 验证失败。");
    }

    // =========================================================================
    // CSR：铜锁 CLI 验证 TongsuoCrypto 生成的 CSR 自签名
    // =========================================================================

    /// <summary>
    /// TongsuoCrypto 生成 SM2 CSR，铜锁 CLI <c>openssl req -verify</c> 验证自签名通过。
    /// </summary>
    [Test]
    public void Csr_Sm2_TongsuoCrypto_Verify_TongsuoCli()
    {
        // Arrange
        using var key = Sm2Key.GenerateKeyPair();
        using var csr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("SM2 CSR CLI Test").Country("CN"), key);

        // Act
        bool cliVerified = OpenSslCommandRunner.VerifyCsr(csr.ToPem());

        // Assert
        Assert.That(cliVerified, Is.True,
            "SM2 CSR（TongsuoCrypto）铜锁 CLI req -verify 验证失败。");
    }

    /// <summary>
    /// TongsuoCrypto 生成 RSA CSR，铜锁 CLI 验证自签名通过。
    /// </summary>
    [Test]
    public void Csr_Rsa_TongsuoCrypto_Verify_TongsuoCli()
    {
        // Arrange
        using var key = RsaKey.GenerateKeyPair(2048);
        using var csr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("RSA CSR CLI Test").Country("CN"), key);

        // Act
        bool cliVerified = OpenSslCommandRunner.VerifyCsr(csr.ToPem());

        // Assert
        Assert.That(cliVerified, Is.True,
            "RSA CSR（TongsuoCrypto）铜锁 CLI req -verify 验证失败。");
    }

    /// <summary>
    /// TongsuoCrypto 生成 EC P-256 CSR，铜锁 CLI 验证自签名通过。
    /// </summary>
    [Test]
    public void Csr_EcP256_TongsuoCrypto_Verify_TongsuoCli()
    {
        // Arrange
        using var key = EcKey.GenerateP256();
        using var csr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("EC CSR CLI Test").Country("CN"), key);

        // Act
        bool cliVerified = OpenSslCommandRunner.VerifyCsr(csr.ToPem());

        // Assert
        Assert.That(cliVerified, Is.True,
            "EC P-256 CSR（TongsuoCrypto）铜锁 CLI req -verify 验证失败。");
    }
}
