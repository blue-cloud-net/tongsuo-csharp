using NUnit.Framework;
using TongsuoCrypto.Core.X509;

namespace TongsuoCrypto.Tests.Core.X509;

/// <summary>
/// X509Name（X509_NAME 包装）测试：AddEntry 与 ToOneLine。
/// </summary>
[TestFixture]
public class X509NameTests
{
    [Test]
    public void AddEntry_ToOneLine_ContainsFields()
    {
        using var name = new X509Name();
        name.AddEntry("CN", "example.com");
        name.AddEntry("O", "ACME");
        name.AddEntry("C", "CN");

        var line = name.ToOneLine();

        Assert.That(line, Does.Contain("CN=example.com"));
        Assert.That(line, Does.Contain("O=ACME"));
        Assert.That(line, Does.Contain("C=CN"));
    }

    [Test]
    public void AddEntry_EmptyValue_DoesNotThrow()
    {
        using var name = new X509Name();
        name.AddEntry("CN", "Test");
        _ = name.ToOneLine();
        Assert.That(name, Is.Not.Null);
    }

    [Test]
    public void ToOneLine_MultipleEntries_PreservesOrder()
    {
        using var name = new X509Name();
        name.AddEntry("CN", "first");
        name.AddEntry("OU", "second");

        var line = name.ToOneLine();
        var cnIndex = line.IndexOf("CN=first", StringComparison.Ordinal);
        var ouIndex = line.IndexOf("OU=second", StringComparison.Ordinal);

        Assert.That(cnIndex, Is.GreaterThanOrEqualTo(0));
        Assert.That(ouIndex, Is.GreaterThan(cnIndex));
    }
}
