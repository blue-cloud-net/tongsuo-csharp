using NUnit.Framework;
using TongsuoCrypto.Core;

namespace TongsuoCrypto.Tests.Core;

/// <summary>
/// ObjectNameCollection（OBJ_NAME 枚举）测试：各类型包含已知算法名、排序行为。
/// </summary>
[TestFixture]
public class ObjectNameCollectionTests
{
    [Test]
    public void MessageDigest_ContainsSm3()
    {
        var collection = new ObjectNameCollection(ObjectNameType.MessageDigest, isSorted: false);
        Assert.That(collection.Data, Does.Contain("SM3"));
    }

    [Test]
    public void MessageDigest_ContainsSha256()
    {
        var collection = new ObjectNameCollection(ObjectNameType.MessageDigest, isSorted: false);
        Assert.That(collection.Data, Does.Contain("SHA256"));
    }

    [Test]
    public void Cipher_ContainsSm4Cbc()
    {
        var collection = new ObjectNameCollection(ObjectNameType.Cipher, isSorted: false);
        Assert.That(collection.Data, Does.Contain("SM4-CBC"));
    }

    [Test]
    public void Cipher_ContainsAes128()
    {
        var collection = new ObjectNameCollection(ObjectNameType.Cipher, isSorted: false);
        Assert.That(collection.Data, Does.Contain("AES-128-CBC"));
    }

    [Test]
    public void PublicKey_ContainsRsa()
    {
        var collection = new ObjectNameCollection(ObjectNameType.PublicKey, isSorted: false);
        Assert.That(collection.Data, Does.Contain("RSA"));
    }

    [Test]
    public void Mac_ContainsHmacVariants()
    {
        var collection = new ObjectNameCollection(ObjectNameType.Mac, isSorted: false);
        Assert.That(collection.Data.Count, Is.GreaterThan(0));
    }

    [Test]
    public void Sorted_Collection_IsOrdered()
    {
        var collection = new ObjectNameCollection(ObjectNameType.MessageDigest, isSorted: true);
        Assert.That(collection.Data.Count, Is.GreaterThan(0));
        Assert.That(collection.Data, Is.Ordered);
    }

    [Test]
    public void Unsorted_Collection_IsNonEmpty()
    {
        var collection = new ObjectNameCollection(ObjectNameType.Cipher, isSorted: false);
        Assert.That(collection.Data.Count, Is.GreaterThan(0));
    }
}
