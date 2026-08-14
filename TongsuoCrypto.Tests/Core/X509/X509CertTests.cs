using NUnit.Framework;
using TongsuoCrypto.Core.Crypto;
using TongsuoCrypto.Core.X509;

namespace TongsuoCrypto.Tests.Core.X509;

/// <summary>
/// X509Cert（X509 包装）测试：自签名全流程、属性、PEM/DER 往返、验签。
/// </summary>
[TestFixture]
public class X509CertTests
{
    private static X509Cert CreateSelfSigned(EvpPkey key)
    {
        using var subject = new X509Name();
        subject.AddEntry("CN", "Core Test CA");
        subject.AddEntry("C", "CN");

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
    public void SelfSigned_SignVerify_Works()
    {
        using var key = EvpPkey.GenerateSm2();
        using var cert = CreateSelfSigned(key);

        Assert.That(cert.Version, Is.EqualTo(2));
        Assert.That(cert.Verify(key), Is.True);
        Assert.That(cert.MatchesPrivateKey(key), Is.True);
    }

    [Test]
    public void Pem_Der_RoundTrip()
    {
        using var key = EvpPkey.GenerateSm2();
        using var cert = CreateSelfSigned(key);

        var pem = cert.ToPem();
        using var fromPem = X509Cert.FromPem(pem);
        Assert.That(fromPem.ToDer(), Is.EqualTo(cert.ToDer()));

        var der = cert.ToDer();
        using var fromDer = X509Cert.FromDer(der);
        Assert.That(fromDer.ToDer(), Is.EqualTo(der));
    }

    [Test]
    public void SubjectName_ContainsCn()
    {
        using var key = EvpPkey.GenerateSm2();
        using var cert = CreateSelfSigned(key);

        Assert.That(cert.SubjectName.ToOneLine(), Does.Contain("CN=Core Test CA"));
    }

    [Test]
    public void IssuerName_EqualsSubject()
    {
        using var key = EvpPkey.GenerateSm2();
        using var cert = CreateSelfSigned(key);

        Assert.That(cert.IssuerName.ToOneLine(), Is.EqualTo(cert.SubjectName.ToOneLine()));
    }

    [Test]
    public void NotBefore_NotAfter_AreSet()
    {
        using var key = EvpPkey.GenerateSm2();
        using var cert = CreateSelfSigned(key);

        Assert.That(cert.NotBefore, Is.LessThanOrEqualTo(DateTimeOffset.UtcNow));
        Assert.That(cert.NotAfter, Is.GreaterThan(cert.NotBefore));
        Assert.That(cert.NotAfter, Is.GreaterThan(DateTimeOffset.UtcNow));
    }

    [Test]
    public void Verify_WrongKey_Fails()
    {
        using var key = EvpPkey.GenerateSm2();
        using var cert = CreateSelfSigned(key);
        using var wrongKey = EvpPkey.GenerateSm2();

        Assert.That(cert.Verify(wrongKey), Is.False);
    }

    [Test]
    public void MatchesPrivateKey_WrongKey_Fails()
    {
        using var key = EvpPkey.GenerateSm2();
        using var cert = CreateSelfSigned(key);
        using var wrongKey = EvpPkey.GenerateSm2();

        Assert.That(cert.MatchesPrivateKey(wrongKey), Is.False);
    }

    [Test]
    public void GetPublicKeyBorrowed_ReturnsKeyType()
    {
        using var key = EvpPkey.GenerateSm2();
        using var cert = CreateSelfSigned(key);

        var pub = cert.GetPublicKeyBorrowed();
        Assert.That(pub.IsSm2, Is.True);
        Assert.That(pub.IsOwner, Is.False); // 借用，不拥有所有权
    }
}
