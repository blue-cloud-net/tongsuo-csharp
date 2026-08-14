using NUnit.Framework;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Crypto.X509;
using TongsuoCrypto.Tests.Helpers;

namespace TongsuoCrypto.Tests.Crypto.X509;

/// <summary>
/// CRL 测试：导入导出、吊销状态查询、不同密钥类型验签。
/// （注：CRL 创建需要私钥签名，此处通过 OpenSSL CLI 提供测试数据）
/// </summary>
[TestFixture]
public class CertificateRevocationListTests
{
    private string _crlPem = null!;
    private Sm2Key _caKey = null!;
    private Certificate _caCert = null!;

    [SetUp]
    public void SetUp()
    {
        _caKey = Sm2Key.GenerateKeyPair();
        _caCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("CRL Test CA").Country("CN"),
            _caKey, days: 3650, serial: 1);

        // 用 tongsuo CLI 生成空 CRL，避免在 C# 中实现 CRL 签名逻辑
        _crlPem = OpenSslCommandRunner.GenerateCrl(_caCert, _caKey);
    }

    [TearDown]
    public void TearDown()
    {
        _caKey.Dispose();
        _caCert.Dispose();
    }

    [Test]
    public void LoadFromPem_ValidCrl_Succeeds()
    {
        using var crl = CertificateRevocationList.LoadFromPem(_crlPem);
        Assert.That(crl.Issuer, Does.Contain("CRL Test CA"));
    }

    [Test]
    public void ToPem_RoundTrip()
    {
        using var original = CertificateRevocationList.LoadFromPem(_crlPem);
        var pem2 = original.ToPem();
        using var restored = CertificateRevocationList.LoadFromPem(pem2);

        Assert.That(restored.Issuer, Is.EqualTo(original.Issuer));
    }

    [Test]
    public void LoadFromDer_RoundTrip()
    {
        using var original = CertificateRevocationList.LoadFromPem(_crlPem);
        var der = original.ToDer();
        using var restored = CertificateRevocationList.LoadFromDer(der);

        Assert.That(restored.ToDer(), Is.EqualTo(der));
    }

    [Test]
    public void Verify_WithCaKey_Succeeds()
    {
        using var crl = CertificateRevocationList.LoadFromPem(_crlPem);
        Assert.That(crl.Verify(_caKey), Is.True);
    }

    [Test]
    public void Verify_WithRsaKey_Succeeds()
    {
        // 用不同算法密钥验证：应失败（SM2 签名的 CRL 无法用 RSA 公钥验证）
        using var rsaKey = RsaKey.GenerateKeyPair(2048);

        using var crl = CertificateRevocationList.LoadFromPem(_crlPem);
        Assert.That(crl.Verify(rsaKey), Is.False);
    }

    [Test]
    public void Verify_WithEcKey_Succeeds()
    {
        // 用不同算法密钥验证：应失败（SM2 签名的 CRL 无法用 EC 公钥验证）
        using var ecKey = EcKey.GenerateP256();

        using var crl = CertificateRevocationList.LoadFromPem(_crlPem);
        Assert.That(crl.Verify(ecKey), Is.False);
    }

    [Test]
    public void IsRevoked_NonRevokedCert_ReturnsFalse()
    {
        using var eeKey = Sm2Key.GenerateKeyPair();
        using var eeCsr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("Not Revoked").Country("CN"), eeKey);
        using var eeCert = eeCsr.IssueCertificate(_caCert, _caKey, days: 365, serial: 99);

        using var crl = CertificateRevocationList.LoadFromPem(_crlPem);
        Assert.That(crl.IsRevoked(eeCert), Is.False);
    }

    [Test]
    public void IsRevoked_RevokedCert_ReturnsTrue()
    {
        // 生成含一条吊销记录的 CRL（吊销序列号为 1234 的证书）
        using var eeKey = Sm2Key.GenerateKeyPair();
        using var eeCsr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("Revoked EE").Country("CN"), eeKey);
        using var eeCert = eeCsr.IssueCertificate(_caCert, _caKey, days: 365, serial: 1234);

        var revokedCrlPem = OpenSslCommandRunner.GenerateCrl(_caCert, _caKey, revokedSerial: 1234);
        using var crl = CertificateRevocationList.LoadFromPem(revokedCrlPem);
        Assert.That(crl.IsRevoked(eeCert), Is.True);
    }

    [Test]
    public void Verify_WithWrongKey_Fails()
    {
        using var wrongKey = Sm2Key.GenerateKeyPair();

        using var crl = CertificateRevocationList.LoadFromPem(_crlPem);
        Assert.That(crl.Verify(wrongKey), Is.False);
    }

    [Test]
    public void Issuer_MatchesCaCertSubject()
    {
        using var crl = CertificateRevocationList.LoadFromPem(_crlPem);
        Assert.That(crl.Issuer, Is.EqualTo(_caCert.Subject));
    }
}
