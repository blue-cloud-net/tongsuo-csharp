using NUnit.Framework;
using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Tests.Core.Crypto;

/// <summary>
/// Cipher（EVP_CIPHER 包装）测试：静态预定义实例元数据、CreateByName、所有权。
/// </summary>
[TestFixture]
public class CipherTests
{
    [Test]
    public void Sm4StaticInstances_HaveExpectedMetadata()
    {
        Assert.That(Cipher.SM4_ECB.BlockSize, Is.EqualTo(16));
        Assert.That(Cipher.SM4_CBC.BlockSize, Is.EqualTo(16));
        Assert.That(Cipher.SM4_CBC.KeyLength, Is.EqualTo(16));
        Assert.That(Cipher.SM4_CBC.IVLength, Is.EqualTo(16));
        Assert.That(Cipher.SM4_CTR.IVLength, Is.EqualTo(16));
    }

    [Test]
    public void Aes128_HaveExpectedMetadata()
    {
        Assert.That(Cipher.AES_128_ECB.KeyLength, Is.EqualTo(16));
        Assert.That(Cipher.AES_128_CBC.KeyLength, Is.EqualTo(16));
        Assert.That(Cipher.AES_128_CBC.IVLength, Is.EqualTo(16));
    }

    [Test]
    public void Aes256_HaveExpectedMetadata()
    {
        Assert.That(Cipher.AES_256_ECB.KeyLength, Is.EqualTo(32));
        Assert.That(Cipher.AES_256_CBC.IVLength, Is.EqualTo(16));
        Assert.That(Cipher.AES_256_CTR.KeyLength, Is.EqualTo(32));
    }

    [Test]
    public void GcmInstances_HaveDefaultIvLength()
    {
        // GCM 默认 IV 长度（字节）：12（96 位）
        Assert.That(Cipher.SM4_GCM.IVLength, Is.EqualTo(12));
        Assert.That(Cipher.AES_128_GCM.IVLength, Is.EqualTo(12));
        Assert.That(Cipher.AES_256_GCM.IVLength, Is.EqualTo(12));
    }

    [Test]
    public void StaticInstances_AreNotOwned()
    {
        Assert.That(Cipher.SM4_CBC.IsOwner, Is.False);
        Assert.That(Cipher.AES_128_GCM.IsOwner, Is.False);
        Assert.That(Cipher.SM4_GCM.IsOwner, Is.False);
    }

    [Test]
    public void StaticInstances_Dispose_IsSafe()
    {
        // 静态实例 Dispose 不应抛异常（OnDispose 为空操作）
        var sm4 = Cipher.SM4_CBC;
        sm4.Dispose();
        Assert.That(sm4.KeyLength, Is.EqualTo(16));
    }

    [Test]
    public void CreateByName_ValidName_ReturnsInstance()
    {
        using var c = Cipher.CreateByName("SM4-CBC");
        Assert.That(c, Is.Not.Null);
        Assert.That(c!.Name, Is.EqualTo("SM4-CBC"));
        Assert.That(c.KeyLength, Is.EqualTo(16));
    }

    [Test]
    public void CreateByName_Aes256_ReturnsInstance()
    {
        using var c = Cipher.CreateByName("AES-256-CBC");
        Assert.That(c, Is.Not.Null);
        Assert.That(c!.KeyLength, Is.EqualTo(32));
    }

    [Test]
    public void CreateByName_UnknownName_ReturnsNull()
    {
        var c = Cipher.CreateByName("NO_SUCH_CIPHER_XYZ");
        Assert.That(c, Is.Null);
    }

    [Test]
    public void Name_And_LongName_AreNonEmpty()
    {
        Assert.That(Cipher.SM4_CBC.Name, Is.Not.Empty);
        Assert.That(Cipher.SM4_CBC.LongName, Is.Not.Empty);
        Assert.That(Cipher.AES_128_CBC.Name, Is.Not.Empty);
    }
}
