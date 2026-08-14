using System.Security.Cryptography;
using System.Text;
using NUnit.Framework;
using TongsuoCrypto.Crypto.Digest;
using TongsuoCrypto.Tests.Helpers;

namespace TongsuoCrypto.Tests.Crypto.Digest;

/// <summary>
/// SM3 哈希算法铜锁（Tongsuo）openssl CLI 对比测试。
/// 调用 <see cref="OpenSslCommandRunner"/> 封装的铜锁命令行工具，
/// 将 TongsuoCrypto C# 实现的哈希结果与 openssl CLI 输出逐字节比对，
/// 验证两者一致性。
/// </summary>
/// <remarks>
/// 运行前提：系统已安装铜锁并可执行 <c>/opt/tongsuo/bin/openssl</c>（或通过
/// 环境变量 <c>TONGSUO_OPENSSL_BIN</c> 指定路径）。
/// </remarks>
[TestFixture]
[Category("TongsuoCli")]
public class SM3HashTongsuoCliTests
{
    // =========================================================================
    // 随机数据对比
    // =========================================================================

    /// <summary>
    /// 随机数据：TongsuoCrypto SM3 与铜锁 openssl dgst -sm3 输出逐字节一致。
    /// </summary>
    [Test]
    public void HashSm3_RandomData_MatchesTongsuoCli()
    {
        // Arrange
        byte[] data = RandomNumberGenerator.GetBytes(256);

        // Act
        byte[] csharpHash = SM3Hash.HashData(data);
        byte[] cliHash    = OpenSslCommandRunner.HashSm3(data);

        // Assert
        Assert.That(csharpHash, Is.EqualTo(cliHash),
            $"SM3 随机数据：C# 与 openssl CLI 结果不一致。\n  C#：{Convert.ToHexString(csharpHash)}\n CLI：{Convert.ToHexString(cliHash)}");
    }

    /// <summary>
    /// 大块随机数据（1 MB）：结果与铜锁 CLI 一致。
    /// </summary>
    [Test]
    public void HashSm3_LargeRandomData_MatchesTongsuoCli()
    {
        // Arrange
        byte[] data = RandomNumberGenerator.GetBytes(1024 * 1024);

        // Act
        byte[] csharpHash = SM3Hash.HashData(data);
        byte[] cliHash    = OpenSslCommandRunner.HashSm3(data);

        // Assert
        Assert.That(csharpHash, Is.EqualTo(cliHash),
            "SM3 大块数据：C# 与 openssl CLI 结果不一致。");
    }

    // =========================================================================
    // 标准向量对比
    // =========================================================================

    /// <summary>
    /// GB/T 32905 向量 "abc"：C# 实现与铜锁 CLI 输出一致。
    /// </summary>
    [Test]
    public void HashSm3_GBT32905_Vector_Abc_MatchesTongsuoCli()
    {
        // Arrange
        byte[] data = Encoding.UTF8.GetBytes("abc");

        // Act
        byte[] csharpHash = SM3Hash.HashData(data);
        byte[] cliHash    = OpenSslCommandRunner.HashSm3(data);

        // Assert
        Assert.That(csharpHash, Is.EqualTo(cliHash),
            $"SM3 向量 \"abc\"：C# 与 openssl CLI 结果不一致。\n  C#：{Convert.ToHexString(csharpHash)}\n CLI：{Convert.ToHexString(cliHash)}");
    }

    /// <summary>
    /// GB/T 32905 向量（64 字节重复串）：C# 实现与铜锁 CLI 输出一致。
    /// </summary>
    [Test]
    public void HashSm3_GBT32905_Vector_LongString_MatchesTongsuoCli()
    {
        // Arrange
        byte[] data = Encoding.UTF8.GetBytes("abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd");

        // Act
        byte[] csharpHash = SM3Hash.HashData(data);
        byte[] cliHash    = OpenSslCommandRunner.HashSm3(data);

        // Assert
        Assert.That(csharpHash, Is.EqualTo(cliHash),
            $"SM3 长向量：C# 与 openssl CLI 结果不一致。\n  C#：{Convert.ToHexString(csharpHash)}\n CLI：{Convert.ToHexString(cliHash)}");
    }

    /// <summary>
    /// 空字节数组：C# 实现与铜锁 CLI 输出一致。
    /// </summary>
    [Test]
    public void HashSm3_EmptyData_MatchesTongsuoCli()
    {
        // Arrange
        byte[] data = Array.Empty<byte>();

        // Act
        byte[] csharpHash = SM3Hash.HashData(data);
        byte[] cliHash    = OpenSslCommandRunner.HashSm3(data);

        // Assert
        Assert.That(csharpHash, Is.EqualTo(cliHash),
            $"SM3 空输入：C# 与 openssl CLI 结果不一致。\n  C#：{Convert.ToHexString(csharpHash)}\n CLI：{Convert.ToHexString(cliHash)}");
    }
}
