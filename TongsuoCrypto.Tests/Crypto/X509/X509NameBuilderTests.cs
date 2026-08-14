using NUnit.Framework;
using TongsuoCrypto.Crypto.X509;

namespace TongsuoCrypto.Tests.Crypto.X509;

/// <summary>
/// X509NameBuilder（DN 构建器）测试：各字段方法、自定义字段、Build 结果。
/// </summary>
[TestFixture]
public class X509NameBuilderTests
{
    [Test]
    public void CommonName_Build_ContainsCn()
    {
        using var name = new X509NameBuilder().CommonName("example.com").Build();
        Assert.That(name.ToOneLine(), Does.Contain("CN=example.com"));
    }

    [Test]
    public void FullChain_ContainsAllFields()
    {
        using var name = new X509NameBuilder()
            .CommonName("Full Name")
            .Organization("Org")
            .OrganizationalUnit("OU")
            .Country("CN")
            .StateOrProvince("Beijing")
            .Locality("Haidian")
            .EmailAddress("admin@example.com")
            .Build();

        var line = name.ToOneLine();
        Assert.That(line, Does.Contain("CN=Full Name"));
        Assert.That(line, Does.Contain("O=Org"));
        Assert.That(line, Does.Contain("OU=OU"));
        Assert.That(line, Does.Contain("C=CN"));
        Assert.That(line, Does.Contain("ST=Beijing"));
        Assert.That(line, Does.Contain("L=Haidian"));
        Assert.That(line, Does.Contain("emailAddress=admin@example.com"));
    }

    [Test]
    public void Add_CustomField_Works()
    {
        using var name = new X509NameBuilder().Add("OU", "Custom OU").Build();
        Assert.That(name.ToOneLine(), Does.Contain("OU=Custom OU"));
    }

    [Test]
    public void MultipleFields_PreserveOrder()
    {
        using var name = new X509NameBuilder()
            .Country("CN")
            .Organization("ACME")
            .CommonName("server")
            .Build();

        var line = name.ToOneLine();
        var c = line.IndexOf("C=CN", StringComparison.Ordinal);
        var o = line.IndexOf("O=ACME", StringComparison.Ordinal);
        var cn = line.IndexOf("CN=server", StringComparison.Ordinal);

        Assert.That(c, Is.GreaterThanOrEqualTo(0));
        Assert.That(o, Is.GreaterThan(c));
        Assert.That(cn, Is.GreaterThan(o));
    }
}
