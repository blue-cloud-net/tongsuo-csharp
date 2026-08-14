using NUnit.Framework;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Crypto.X509;

namespace TongsuoCrypto.Tests.Crypto.X509;

/// <summary>
/// X.509 证书测试。
/// 覆盖：PEM/DER 导入导出、自签名证书生成、CA 签发、证书验证。
/// </summary>
[TestFixture]
public class CertificateTests
{
    // ---- 共享夹具：SM2 CA + 终端实体 ----
    private Sm2Key _caKey = null!;
    private Certificate _caCert = null!;
    private Sm2Key _eeKey = null!;

    [SetUp]
    public void SetUp()
    {
        _caKey = Sm2Key.GenerateKeyPair();
        _caCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("Test CA").Organization("Test Org").Country("CN"),
            _caKey, days: 3650, serial: 1);

        _eeKey = Sm2Key.GenerateKeyPair();
    }

    [TearDown]
    public void TearDown()
    {
        _caKey.Dispose();
        _caCert.Dispose();
        _eeKey.Dispose();
    }

    #region 自签名证书

    [Test]
    public void SelfSigned_Subject_MatchesInput()
    {
        Assert.That(_caCert.Subject, Does.Contain("Test CA"));
    }

    [Test]
    public void SelfSigned_Issuer_EqualsSubject()
    {
        Assert.That(_caCert.Issuer, Is.EqualTo(_caCert.Subject));
    }

    [Test]
    public void SelfSigned_Version_IsV3()
    {
        // X.509 V3 = version field value 2
        Assert.That(_caCert.Version, Is.EqualTo(2));
    }

    [Test]
    public void SelfSigned_Verify_WithOwnKey_Succeeds()
    {
        Assert.That(_caCert.Verify(_caCert), Is.True);
    }

    [Test]
    public void SelfSigned_MatchesPrivateKey_Succeeds()
    {
        Assert.That(_caCert.MatchesPrivateKey(_caKey), Is.True);
    }

    [Test]
    public void SelfSigned_NotBefore_IsBeforeNow()
    {
        Assert.That(_caCert.NotBefore, Is.LessThanOrEqualTo(DateTimeOffset.UtcNow));
    }

    [Test]
    public void SelfSigned_NotAfter_IsFutureDate()
    {
        Assert.That(_caCert.NotAfter, Is.GreaterThan(DateTimeOffset.UtcNow));
    }

    [Test]
    public void SelfSigned_RsaKey_Works()
    {
        using var rsaKey = RsaKey.GenerateKeyPair();
        using var cert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("RSA Cert").Country("CN"),
            rsaKey, days: 365);

        Assert.That(cert.Verify(cert), Is.True);
        Assert.That(cert.MatchesPrivateKey(rsaKey), Is.True);
    }

    [Test]
    public void SelfSigned_EcKey_Works()
    {
        using var ecKey = EcKey.GenerateP256();
        using var cert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("EC Cert").Country("CN"),
            ecKey, days: 365);

        Assert.That(cert.Verify(cert), Is.True);
        Assert.That(cert.MatchesPrivateKey(ecKey), Is.True);
    }

    #endregion

    #region PEM / DER 导入导出

    [Test]
    public void ToPem_StartsWithPemHeader()
    {
        var pem = _caCert.ToPem();
        Assert.That(pem, Does.StartWith("-----BEGIN CERTIFICATE-----"));
    }

    [Test]
    public void LoadFromPem_RoundTrip()
    {
        var pem = _caCert.ToPem();
        using var restored = Certificate.LoadFromPem(pem);

        Assert.That(restored.Subject, Is.EqualTo(_caCert.Subject));
        Assert.That(restored.Issuer, Is.EqualTo(_caCert.Issuer));
    }

    [Test]
    public void LoadFromDer_RoundTrip()
    {
        var der = _caCert.ToDer();
        using var restored = Certificate.LoadFromDer(der);

        Assert.That(restored.Subject, Is.EqualTo(_caCert.Subject));
        Assert.That(restored.ToDer(), Is.EqualTo(der));
    }

    #endregion

    #region CA 签发

    [Test]
    public void IssueCertificate_From_CSR_Succeeds()
    {
        var csr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("End Entity").Organization("Test").Country("CN"),
            _eeKey);

        using var eeCert = csr.IssueCertificate(_caCert, _caKey, days: 365, serial: 2);

        Assert.That(eeCert.Subject, Does.Contain("End Entity"));
        Assert.That(eeCert.Issuer, Is.EqualTo(_caCert.Subject));
    }

    [Test]
    public void IssuedCertificate_VerifiesAgainstCa()
    {
        var csr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("End Entity").Country("CN"),
            _eeKey);
        using var eeCert = csr.IssueCertificate(_caCert, _caKey, days: 365, serial: 2);

        Assert.That(eeCert.Verify(_caCert), Is.True);
    }

    [Test]
    public void IssuedCertificate_MatchesEeKey()
    {
        var csr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("EE").Country("CN"),
            _eeKey);
        using var eeCert = csr.IssueCertificate(_caCert, _caKey, days: 365, serial: 2);

        Assert.That(eeCert.MatchesPrivateKey(_eeKey), Is.True);
    }

    [Test]
    public void Verify_CrossKey_Fails()
    {
        using var wrongKey = Sm2Key.GenerateKeyPair();
        using var wrongCaCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("Wrong CA").Country("CN"),
            wrongKey, days: 365);

        var csr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("EE").Country("CN"),
            _eeKey);
        using var eeCert = csr.IssueCertificate(_caCert, _caKey, days: 365, serial: 2);

        Assert.That(eeCert.Verify(wrongCaCert), Is.False);
    }

    [Test]
    public void IssuedCertificate_RsaCa_VerifiesChain()
    {
        using var rsaCaKey = RsaKey.GenerateKeyPair(2048);
        using var rsaCaCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("RSA CA").Country("CN"), rsaCaKey, days: 3650);
        using var eeKey = RsaKey.GenerateKeyPair(2048);
        var csr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("RSA EE").Country("CN"), eeKey);
        using var eeCert = csr.IssueCertificate(rsaCaCert, rsaCaKey, days: 365, serial: 2);

        Assert.That(eeCert.Verify(rsaCaCert), Is.True);
        Assert.That(eeCert.MatchesPrivateKey(eeKey), Is.True);
    }

    [Test]
    public void IssuedCertificate_EcCa_VerifiesChain()
    {
        using var ecCaKey = EcKey.GenerateP256();
        using var ecCaCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("EC CA").Country("CN"), ecCaKey, days: 3650);
        using var eeKey = EcKey.GenerateP256();
        var csr = CertificateRequest.Create(
            new X509NameBuilder().CommonName("EC EE").Country("CN"), eeKey);
        using var eeCert = csr.IssueCertificate(ecCaCert, ecCaKey, days: 365, serial: 2);

        Assert.That(eeCert.Verify(ecCaCert), Is.True);
        Assert.That(eeCert.MatchesPrivateKey(eeKey), Is.True);
    }

    [Test]
    public void IssuedCertificate_DifferentSerials_AreDistinct()
    {
        var csr1 = CertificateRequest.Create(
            new X509NameBuilder().CommonName("EE1").Country("CN"), _eeKey);
        var csr2 = CertificateRequest.Create(
            new X509NameBuilder().CommonName("EE2").Country("CN"), _eeKey);
        using var cert1 = csr1.IssueCertificate(_caCert, _caKey, days: 365, serial: 10);
        using var cert2 = csr2.IssueCertificate(_caCert, _caKey, days: 365, serial: 11);

        Assert.That(cert1.ToDer(), Is.Not.EqualTo(cert2.ToDer()));
    }

    [Test]
    public void SelfSigned_MatchesPrivateKey_RsaKey()
    {
        using var rsaKey = RsaKey.GenerateKeyPair(2048);
        using var cert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("RSA Match").Country("CN"), rsaKey);

        Assert.That(cert.MatchesPrivateKey(rsaKey), Is.True);
    }

    [Test]
    public void SelfSigned_MatchesPrivateKey_EcKey()
    {
        using var ecKey = EcKey.GenerateP256();
        using var cert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("EC Match").Country("CN"), ecKey);

        Assert.That(cert.MatchesPrivateKey(ecKey), Is.True);
    }

    [Test]
    public void SelfSigned_Verify_WrongKey_Fails()
    {
        using var wrongKey = Sm2Key.GenerateKeyPair();
        using var wrongCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("Other CA").Country("CN"), wrongKey);

        // 用另一个自签名证书的公钥验证本证书，应失败
        Assert.That(_caCert.Verify(wrongCert), Is.False);
    }

    [Test]
    public void FullDistinguishedName_RoundTrip()
    {
        using var key = Sm2Key.GenerateKeyPair();
        using var cert = Certificate.GenerateSelfSigned(
            new X509NameBuilder()
                .CommonName("Full DN Test")
                .Organization("Org")
                .OrganizationalUnit("OU")
                .Country("CN")
                .StateOrProvince("Beijing")
                .Locality("Haidian"),
            key, days: 365);

        var pem = cert.ToPem();
        using var restored = Certificate.LoadFromPem(pem);
        Assert.That(restored.Subject, Is.EqualTo(cert.Subject));
        Assert.That(restored.Verify(restored), Is.True);
    }

    #endregion
}
