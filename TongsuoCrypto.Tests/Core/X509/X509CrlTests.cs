using NUnit.Framework;
using TongsuoCrypto.Core.Crypto;
using TongsuoCrypto.Core.X509;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Crypto.X509;
using TongsuoCrypto.Tests.Helpers;

namespace TongsuoCrypto.Tests.Core.X509;

/// <summary>
/// X509Crl（X509_CRL 包装）测试：PEM/DER 往返、验签、吊销查询。
/// （CRL 数据通过铜锁 CLI 生成，仅作为测试输入）
/// </summary>
[TestFixture]
public class X509CrlTests
{
    private string _crlPem = null!;
    private Sm2Key _caKey = null!;
    private Certificate _caCert = null!;

    [SetUp]
    public void SetUp()
    {
        _caKey = Sm2Key.GenerateKeyPair();
        _caCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("Core CRL CA").Country("CN"),
            _caKey, days: 3650, serial: 1);
        _crlPem = OpenSslCommandRunner.GenerateCrl(_caCert, _caKey);
    }

    [TearDown]
    public void TearDown()
    {
        _caKey.Dispose();
        _caCert.Dispose();
    }

    [Test]
    public void FromPem_LoadsCrl()
    {
        using var crl = X509Crl.FromPem(_crlPem);
        Assert.That(crl.IssuerName.ToOneLine(), Does.Contain("Core CRL CA"));
    }

    [Test]
    public void ToPem_RoundTrip()
    {
        using var original = X509Crl.FromPem(_crlPem);
        var pem = original.ToPem();
        using var restored = X509Crl.FromPem(pem);

        Assert.That(restored.ToDer(), Is.EqualTo(original.ToDer()));
    }

    [Test]
    public void ToDer_RoundTrip()
    {
        using var original = X509Crl.FromPem(_crlPem);
        var der = original.ToDer();
        using var restored = X509Crl.FromDer(der);

        Assert.That(restored.ToDer(), Is.EqualTo(der));
    }

    [Test]
    public void Verify_WithCaPublicKey_Succeeds()
    {
        using var crl = X509Crl.FromPem(_crlPem);
        using var caPub = EvpPkey.ImportFromPublicKeyPem(_caKey.ExportPublicKeyPem());

        Assert.That(crl.Verify(caPub), Is.True);
    }

    [Test]
    public void Verify_WithWrongKey_Fails()
    {
        using var crl = X509Crl.FromPem(_crlPem);
        using var wrongKey = EvpPkey.GenerateSm2();

        Assert.That(crl.Verify(wrongKey), Is.False);
    }

    [Test]
    public void IsCertRevoked_NonRevokedCert_False()
    {
        using var crl = X509Crl.FromPem(_crlPem);
        using var cert = new X509Cert();
        cert.SetSerialNumber(99);

        Assert.That(crl.IsCertRevoked(cert), Is.False);
    }

    [Test]
    public void IsCertRevoked_RevokedCert_True()
    {
        var revokedPem = OpenSslCommandRunner.GenerateCrl(_caCert, _caKey, revokedSerial: 1234);
        using var crl = X509Crl.FromPem(revokedPem);
        using var cert = new X509Cert();
        cert.SetSerialNumber(1234);

        Assert.That(crl.IsCertRevoked(cert), Is.True);
    }
}
