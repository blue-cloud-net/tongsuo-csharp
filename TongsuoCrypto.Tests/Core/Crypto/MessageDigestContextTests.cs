using System.Text;
using NUnit.Framework;
using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Tests.Core.Crypto;

/// <summary>
/// MessageDigestContext（EVP_MD_CTX 包装）测试：标准向量、流式分块、Reset。
/// </summary>
[TestFixture]
public class MessageDigestContextTests
{
    // GB/T 32905-2016 附录 A：SM3("abc")
    private static readonly byte[] Sm3AbcExpected =
        Convert.FromHexString("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0");

    // NIST FIPS 180-4：SHA-256("abc")
    private static readonly byte[] Sha256AbcExpected =
        Convert.FromHexString("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    [Test]
    public void Sm3_Abc_MatchesKnownVector()
    {
        using var ctx = new MessageDigestContext(MessageDigest.SM3);
        ctx.Init();
        ctx.Update("abc"u8);
        var hash = ctx.DoFinal();

        Assert.That(hash, Is.EqualTo(Sm3AbcExpected));
    }

    [Test]
    public void Sm3_EmptyInput_MatchesKnownVector()
    {
        // GB/T 32905 附录 A：SM3("") = 1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b
        using var ctx = new MessageDigestContext(MessageDigest.SM3);
        ctx.Init();
        var hash = ctx.DoFinal();

        Assert.That(hash, Is.EqualTo(
            Convert.FromHexString("1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b")));
    }

    [Test]
    public void Update_Chunked_MatchesSingleUpdate()
    {
        var data = Encoding.UTF8.GetBytes("The quick brown fox jumps over the lazy dog");

        using var single = new MessageDigestContext(MessageDigest.SM3);
        single.Init();
        single.Update(data);
        var expected = single.DoFinal();

        using var chunked = new MessageDigestContext(MessageDigest.SM3);
        chunked.Init();
        chunked.Update(data.AsSpan(0, 7));
        chunked.Update(data.AsSpan(7, 13));
        chunked.Update(data.AsSpan(20));
        var actual = chunked.DoFinal();

        Assert.That(actual, Is.EqualTo(expected));
    }

    [Test]
    public void Sha256_Abc_MatchesKnownVector()
    {
        using var ctx = new MessageDigestContext(MessageDigest.SHA256);
        ctx.Init();
        ctx.Update("abc"u8);
        var hash = ctx.DoFinal();

        Assert.That(hash, Is.EqualTo(Sha256AbcExpected));
    }

    [Test]
    public void MessageDigest_Property_ReturnsBoundAlgorithm()
    {
        using var ctx = new MessageDigestContext(MessageDigest.SM3);
        Assert.That(ctx.MessageDigest, Is.SameAs(MessageDigest.SM3));
    }

    [Test]
    public void Reset_RecomputesSameResult()
    {
        using var ctx = new MessageDigestContext(MessageDigest.SM3);
        ctx.Init();
        ctx.Update("abc"u8);
        var first = ctx.DoFinal();

        ctx.Reset();
        ctx.Init();
        ctx.Update("abc"u8);
        var second = ctx.DoFinal();

        Assert.That(first, Is.EqualTo(second));
        Assert.That(second, Is.EqualTo(Sm3AbcExpected));
    }

    [Test]
    public void Dispose_IsSafe()
    {
        var ctx = new MessageDigestContext(MessageDigest.SM3);
        ctx.Init();
        ctx.Update("abc"u8);
        ctx.Dispose();

        // 释放后再获取属性不应崩溃（句柄已清空，访问 Size 通过算法对象，安全）
        Assert.That(ctx.MessageDigest, Is.SameAs(MessageDigest.SM3));
    }
}
