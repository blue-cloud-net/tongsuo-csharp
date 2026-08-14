using NUnit.Framework;
using TongsuoCrypto.Core.Crypto;
using TongsuoCrypto.Core.X509;

namespace TongsuoCrypto.Tests.Core.X509;

/// <summary>
/// X509Store（X509_STORE 包装）测试：添加受信 CA、证书验证。
/// </summary>
[TestFixture]
public class X509StoreTests
{
    private static X509Cert CreateSelfSigned(EvpPkey key, string cn)
    {
        using var subject = new X509Name();
        subject.AddEntry("CN", cn);

        var cert = new X509Cert();
        cert.SetVersion(2);
        cert.SetSerialNumber(1);
        cert.SetNotBeforeNow();
        cert.SetNotAfterDays(365);
        cert.SetSubjectName(subject);
        cert.SetIssuerName(subject);
        cert.SetPublicKey(key);
        cert.Sign(key, MessageDigest.SM3);
        return cert;
    }

    [Test]
    public void VerifyCert_TrustedCa_Succeeds()
    {
        using var caKey = EvpPkey.GenerateSm2();
        using var caCert = CreateSelfSigned(caKey, "Store CA");
        using var store = new X509Store();

        store.AddCert(caCert);
        Assert.That(store.VerifyCert(caCert), Is.True);
    }

    [Test]
    public void VerifyCert_UntrustedCert_Fails()
    {
        using var caKey = EvpPkey.GenerateSm2();
        using var caCert = CreateSelfSigned(caKey, "Store CA");
        using var otherKey = EvpPkey.GenerateSm2();
        using var otherCert = CreateSelfSigned(otherKey, "Other CA");
        using var store = new X509Store();

        store.AddCert(caCert);
        Assert.That(store.VerifyCert(otherCert), Is.False);
    }

    [Test]
    public void VerifyCert_EmptyStore_Fails()
    {
        using var key = EvpPkey.GenerateSm2();
        using var cert = CreateSelfSigned(key, "No Trust CA");
        using var store = new X509Store();

        Assert.That(store.VerifyCert(cert), Is.False);
    }
}
