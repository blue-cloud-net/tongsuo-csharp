using NUnit.Framework;
using TongsuoCrypto.Core.Crypto;
using TongsuoCrypto.Core.X509;

namespace TongsuoCrypto.Tests.Core.X509;

/// <summary>
/// X509Req（X509_REQ / CSR 包装）测试：创建、验签、PEM/DER 往返、公钥提取。
/// </summary>
[TestFixture]
public class X509ReqTests
{
    private static X509Req CreateCsr(EvpPkey key)
    {
        using var subject = new X509Name();
        subject.AddEntry("CN", "Core CSR");
        subject.AddEntry("C", "CN");

        var req = new X509Req();
        req.SetVersion(0);
        req.SetSubjectName(subject);
        req.SetPublicKey(key);
        req.Sign(key, MessageDigest.SM3);
        return req;
    }

    [Test]
    public void Create_Verify_Succeeds()
    {
        using var key = EvpPkey.GenerateSm2();
        using var req = CreateCsr(key);

        Assert.That(req.Verify(key), Is.True);
    }

    [Test]
    public void SubjectName_ContainsCn()
    {
        using var key = EvpPkey.GenerateSm2();
        using var req = CreateCsr(key);

        Assert.That(req.SubjectName.ToOneLine(), Does.Contain("CN=Core CSR"));
    }

    [Test]
    public void Pem_RoundTrip()
    {
        using var key = EvpPkey.GenerateSm2();
        using var req = CreateCsr(key);

        var pem = req.ToPem();
        using var restored = X509Req.FromPem(pem);

        Assert.That(restored.ToDer(), Is.EqualTo(req.ToDer()));
        Assert.That(restored.Verify(key), Is.True);
    }

    [Test]
    public void Der_RoundTrip()
    {
        using var key = EvpPkey.GenerateSm2();
        using var req = CreateCsr(key);

        var der = req.ToDer();
        using var restored = X509Req.FromDer(der);

        Assert.That(restored.ToDer(), Is.EqualTo(der));
    }

    [Test]
    public void GetPublicKey_ReturnsKeyType()
    {
        using var key = EvpPkey.GenerateSm2();
        using var req = CreateCsr(key);

        using var pub = req.GetPublicKey();
        Assert.That(pub.IsSm2, Is.True);
    }

    [Test]
    public void Verify_WrongKey_Fails()
    {
        using var key = EvpPkey.GenerateSm2();
        using var req = CreateCsr(key);
        using var wrongKey = EvpPkey.GenerateSm2();

        Assert.That(req.Verify(wrongKey), Is.False);
    }
}
