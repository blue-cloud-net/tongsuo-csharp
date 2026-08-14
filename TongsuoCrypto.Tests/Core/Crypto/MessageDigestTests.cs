using NUnit.Framework;
using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Tests.Core.Crypto;

/// <summary>
/// MessageDigest（EVP_MD 包装）测试：静态预定义实例元数据、CreateByName、所有权。
/// </summary>
[TestFixture]
public class MessageDigestTests
{
    [Test]
    public void StaticInstances_HaveExpectedSizes()
    {
        Assert.That(MessageDigest.MD5.Size, Is.EqualTo(16));
        Assert.That(MessageDigest.SHA1.Size, Is.EqualTo(20));
        Assert.That(MessageDigest.SHA224.Size, Is.EqualTo(28));
        Assert.That(MessageDigest.SHA256.Size, Is.EqualTo(32));
        Assert.That(MessageDigest.SHA384.Size, Is.EqualTo(48));
        Assert.That(MessageDigest.SHA512.Size, Is.EqualTo(64));
        Assert.That(MessageDigest.SM3.Size, Is.EqualTo(32));
    }

    [Test]
    public void StaticInstances_HaveExpectedBlockSizes()
    {
        // 块大小（字节）：SM3/SHA256 = 64，SHA512 = 128
        Assert.That(MessageDigest.SM3.BlockSize, Is.EqualTo(64));
        Assert.That(MessageDigest.SHA256.BlockSize, Is.EqualTo(64));
        Assert.That(MessageDigest.SHA512.BlockSize, Is.EqualTo(128));
    }

    [Test]
    public void StaticInstances_HaveExpectedNames()
    {
        Assert.That(MessageDigest.SM3.Name, Is.EqualTo("SM3"));
        Assert.That(MessageDigest.SHA256.Name, Is.EqualTo("SHA256"));
        Assert.That(MessageDigest.MD5.Name, Is.EqualTo("MD5"));
    }

    [Test]
    public void StaticInstances_AreNotOwned()
    {
        // 静态预定义实例不拥有所有权，Dispose 不应释放底层描述符
        Assert.That(MessageDigest.SM3.IsOwner, Is.False);
        Assert.That(MessageDigest.SHA256.IsOwner, Is.False);
        Assert.That(MessageDigest.MD5.IsOwner, Is.False);
    }

    [Test]
    public void StaticInstances_Dispose_IsSafe()
    {
        // 静态实例 Dispose 不应抛异常（OnDispose 为空操作，不释放常量描述符）
        var sm3 = MessageDigest.SM3;
        sm3.Dispose();
        Assert.That(sm3.Size, Is.EqualTo(32));
    }

    [Test]
    public void CreateByName_ValidName_ReturnsInstance()
    {
        using var md = MessageDigest.CreateByName("SM3");
        Assert.That(md, Is.Not.Null);
        Assert.That(md!.Size, Is.EqualTo(32));
        Assert.That(md.Name, Is.EqualTo("SM3"));
    }

    [Test]
    public void CreateByName_CaseInsensitive_ReturnsInstance()
    {
        using var md = MessageDigest.CreateByName("sm3");
        Assert.That(md, Is.Not.Null);
        Assert.That(md!.Size, Is.EqualTo(32));
    }

    [Test]
    public void CreateByName_UnknownName_ReturnsNull()
    {
        var md = MessageDigest.CreateByName("NO_SUCH_DIGEST_XYZ");
        Assert.That(md, Is.Null);
    }
}
