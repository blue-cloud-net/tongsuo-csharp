using NUnit.Framework;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Crypto.X509;

namespace TongsuoCrypto.Tests.Crypto.X509;

/// <summary>
/// CSR（PKCS#10）测试：创建、导入导出、自签名验证、CA 签发。
/// </summary>
[TestFixture]
public class CertificateRequestTests
{
    #region 创建与属性

    [Test]
    public void Create_Sm2_Subject_MatchesInput()
    {
        using var key = Sm2Key.GenerateKeyPair();
        using var csr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("Test CN").Organization("Test Org").Country("CN"),
            key);

        Assert.That(csr.Subject, Does.Contain("Test CN"));
    }

    [Test]
    public void Create_Sm2_Verify_Succeeds()
    {
        using var key = Sm2Key.GenerateKeyPair();
        using var csr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("SM2 CSR").Country("CN"), key);

        Assert.That(csr.Verify(), Is.True);
    }

    [Test]
    public void Create_Rsa_Verify_Succeeds()
    {
        using var key = RsaKey.GenerateKeyPair();
        using var csr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("RSA CSR").Country("CN"),
            key);

        Assert.That(csr.Verify(), Is.True);
    }

    [Test]
    public void Create_Ec_Verify_Succeeds()
    {
        using var key = EcKey.GenerateP256();
        using var csr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("EC CSR").Country("CN"),
            key);

        Assert.That(csr.Verify(), Is.True);
    }

    #endregion

    #region PEM / DER 导入导出

    [Test]
    public void ToPem_StartsWithPemHeader()
    {
        using var key = Sm2Key.GenerateKeyPair();
        using var csr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("CSR").Country("CN"), key);

        var pem = csr.ToPem();
        Assert.That(pem, Does.StartWith("-----BEGIN CERTIFICATE REQUEST-----"));
    }

    [Test]
    public void LoadFromPem_RoundTrip()
    {
        using var key = Sm2Key.GenerateKeyPair();
        using var original = CertificateRequest.Create(
            new X509NameBuilder().CommonName("PEM CSR").Country("CN"), key);

        var pem = original.ToPem();
        using var restored = CertificateRequest.LoadFromPem(pem);

        Assert.That(restored.Subject, Is.EqualTo(original.Subject));
        Assert.That(restored.Verify(), Is.True);
    }

    [Test]
    public void LoadFromDer_RoundTrip()
    {
        using var key = RsaKey.GenerateKeyPair();
        using var original = CertificateRequest.Create(
            new X509NameBuilder().CommonName("DER CSR").Country("CN"), key);

        var der = original.ToDer();
        using var restored = CertificateRequest.LoadFromDer(der);

        Assert.That(restored.Subject, Is.EqualTo(original.Subject));
        Assert.That(restored.ToDer(), Is.EqualTo(der));
    }

    [Test]
    public void LoadFromDer_Sm2_RoundTrip()
    {
        using var key = Sm2Key.GenerateKeyPair();
        using var original = CertificateRequest.Create(
            new X509NameBuilder().CommonName("SM2 DER CSR").Country("CN"), key);

        var der = original.ToDer();
        using var restored = CertificateRequest.LoadFromDer(der);

        Assert.That(restored.Subject, Is.EqualTo(original.Subject));
        Assert.That(restored.Verify(), Is.True);
    }

    [Test]
    public void LoadFromPem_Rsa_RoundTrip()
    {
        using var key = RsaKey.GenerateKeyPair(2048);
        using var original = CertificateRequest.Create(
            new X509NameBuilder().CommonName("RSA PEM CSR").Country("CN"), key);

        var pem = original.ToPem();
        using var restored = CertificateRequest.LoadFromPem(pem);

        Assert.That(restored.Subject, Is.EqualTo(original.Subject));
        Assert.That(restored.Verify(), Is.True);
    }

    #endregion

    #region CA 签发

    [Test]
    public void IssueCertificate_RsaCa_Sm2Csr_Succeeds()
    {
        using var caKey  = RsaKey.GenerateKeyPair(2048);
        using var caCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("RSA CA").Country("CN"), caKey, days: 3650);
        using var eeKey  = Sm2Key.GenerateKeyPair();
        using var csr    = CertificateRequest.Create(
            new X509NameBuilder().CommonName("SM2 EE via RSA CA").Country("CN"), eeKey);
        using var eeCert = csr.IssueCertificate(caCert, caKey, days: 365, serial: 2);

        Assert.That(eeCert.Verify(caCert), Is.True);
        Assert.That(eeCert.Issuer, Is.EqualTo(caCert.Subject));
    }

    [Test]
    public void IssueCertificate_EcCa_Sm2Csr_Succeeds()
    {
        using var caKey  = EcKey.GenerateP256();
        using var caCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("EC CA").Country("CN"), caKey, days: 3650);
        using var eeKey  = Sm2Key.GenerateKeyPair();
        using var csr    = CertificateRequest.Create(
            new X509NameBuilder().CommonName("SM2 EE via EC CA").Country("CN"), eeKey);
        using var eeCert = csr.IssueCertificate(caCert, caKey, days: 365, serial: 2);

        Assert.That(eeCert.Verify(caCert), Is.True);
        Assert.That(eeCert.Issuer, Is.EqualTo(caCert.Subject));
    }

    #endregion
}
