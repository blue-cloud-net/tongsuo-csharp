using NUnit.Framework;
using TongsuoCrypto.Core;

namespace TongsuoCrypto.Tests.Core;

/// <summary>
/// BaseWapper 所有权与释放语义测试。
/// 使用测试子类记录 OnDispose 调用次数，验证 IsOwner 模型与双重释放保护。
/// </summary>
[TestFixture]
public class BaseWapperTests
{
    /// <summary>
    /// 测试子类：重写 OnDispose 以记录调用次数，避免实际释放伪造的句柄。
    /// </summary>
    private sealed class TestWrapper : BaseWapper
    {
        public int OnDisposeCount { get; private set; }

        public TestWrapper(IntPtr ptr, bool takeOwnership = true)
            : base(ptr, takeOwnership)
        {
        }

        protected override void OnDispose()
        {
            OnDisposeCount++;
        }
    }

    [Test]
    public void IsOwner_DefaultsToTrue()
    {
        using var w = new TestWrapper((IntPtr)0x1);
        Assert.That(w.IsOwner, Is.True);
    }

    [Test]
    public void IsOwner_False_WhenTakeOwnershipFalse()
    {
        using var w = new TestWrapper((IntPtr)0x1, takeOwnership: false);
        Assert.That(w.IsOwner, Is.False);
    }

    [Test]
    public void Handle_ReturnsOriginalPointer()
    {
        var ptr = (IntPtr)0x1234;
        using var w = new TestWrapper(ptr);
        Assert.That(w.Handle, Is.EqualTo(ptr));
    }

    [Test]
    public void Dispose_Owner_CallsOnDisposeExactlyOnce()
    {
        var w = new TestWrapper((IntPtr)0x1);
        w.Dispose();
        w.Dispose(); // 双重释放应被忽略
        Assert.That(w.OnDisposeCount, Is.EqualTo(1));
    }

    [Test]
    public void Dispose_NonOwner_DoesNotCallOnDispose()
    {
        var w = new TestWrapper((IntPtr)0x1, takeOwnership: false);
        w.Dispose();
        Assert.That(w.OnDisposeCount, Is.EqualTo(0));
    }

    [Test]
    public void Dispose_ZeroHandle_DoesNotCallOnDispose()
    {
        var w = new TestWrapper(IntPtr.Zero);
        w.Dispose();
        Assert.That(w.OnDisposeCount, Is.EqualTo(0));
    }

    [Test]
    public void Dispose_TwiceWithUsing_IsSafe()
    {
        using var w = new TestWrapper((IntPtr)0x1);
        w.Dispose();
        Assert.That(w.OnDisposeCount, Is.EqualTo(1));
    }
}
