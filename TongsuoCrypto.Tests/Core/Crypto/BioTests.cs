using System.Security.Cryptography;
using System.Text;
using NUnit.Framework;
using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Tests.Core.Crypto;

/// <summary>
/// Bio（内存 BIO 包装）测试：内存往返、PEM 字符串往返、写入后读取。
/// </summary>
[TestFixture]
public class BioTests
{
    [Test]
    public void FromReadOnlyMemory_GetMemData_RoundTrip()
    {
        var data = RandomNumberGenerator.GetBytes(256);
        using var bio = Bio.FromReadOnlyMemory(data);
        var result = bio.GetMemData();

        Assert.That(result, Is.EqualTo(data));
    }

    [Test]
    public void Write_Then_Read_Works()
    {
        using var bio = new Bio();
        var data = Encoding.ASCII.GetBytes("hello bio");
        bio.Write(data);

        var buf = new byte[data.Length];
        var read = bio.Read(buf);

        Assert.That(read, Is.EqualTo(data.Length));
        Assert.That(buf, Is.EqualTo(data));
    }

    [Test]
    public void Read_AfterExhausted_ReturnsZero()
    {
        using var bio = Bio.FromReadOnlyMemory(new byte[] { 1, 2, 3 });
        var buf = new byte[16];

        Assert.That(bio.Read(buf), Is.EqualTo(3));
        Assert.That(bio.Read(buf), Is.EqualTo(0)); // EOF
    }

    [Test]
    public void FromPemString_GetPemString_RoundTrip()
    {
        const string pem = "-----BEGIN TEST-----\nAAAA\n-----END TEST-----";
        using var bio = Bio.FromPemString(pem);

        Assert.That(bio.GetPemString(), Is.EqualTo(pem));
    }

    [Test]
    public void EmptyBio_GetMemData_ReturnsEmpty()
    {
        using var bio = new Bio();
        Assert.That(bio.GetMemData(), Is.Empty);
    }

    [Test]
    public void Dispose_IsSafe()
    {
        var bio = Bio.FromReadOnlyMemory(new byte[] { 1, 2, 3 });
        bio.Dispose();
        bio.Dispose(); // 双重释放安全
    }
}
