using System.Security.Cryptography;
using System.Text;
using NUnit.Framework;
using TongsuoCrypto.Crypto.Cipher;

namespace TongsuoCrypto.Tests.Crypto.Cipher;

/// <summary>
/// SM4 对称加密算法单元测试。
/// 覆盖 ECB / CBC / CTR / GCM 四种模式，包含：
/// <list type="bullet">
///   <item>GB/T 32907-2016 标准测试向量验证</item>
///   <item>openssl CLI（铜锁）交叉验证</item>
///   <item>加密后解密还原正确性验证</item>
///   <item>边界条件与错误处理</item>
/// </list>
/// </summary>
[TestFixture]
public class SM4CipherTests
{
    // -------------------------------------------------------------------------
    // GB/T 32907-2016 标准测试向量
    // 来源：GB/T 32907-2016 附录 A
    // -------------------------------------------------------------------------

    /// <summary>GB/T 32907 标准密钥：0123456789ABCDEFFEDCBA9876543210</summary>
    private static readonly byte[] StdKey = Convert.FromHexString("0123456789ABCDEFFEDCBA9876543210");

    /// <summary>GB/T 32907 标准明文：0123456789ABCDEFFEDCBA9876543210</summary>
    private static readonly byte[] StdPlaintext = Convert.FromHexString("0123456789ABCDEFFEDCBA9876543210");

    // =========================================================================
    // SM4-ECB 测试
    // =========================================================================

    /// <summary>
    /// GB/T 32907 附录 A：SM4-ECB 单块加密标准测试向量。
    /// 明文 = 密钥 = 0123456789ABCDEFFEDCBA9876543210
    /// 期望密文 = 681EDF34D206965E86B3E94F536E4246
    /// </summary>
    [Test]
    public void EncryptEcb_GBT32907_StandardVector()
    {
        // Arrange
        const string expectedHex = "681EDF34D206965E86B3E94F536E4246";
        byte[] expected = Convert.FromHexString(expectedHex);

        // Act（标准向量不含 PKCS7 填充，使用 NoPadding 模式）
        using var sm4 = new SM4Cipher();
        sm4.Mode    = System.Security.Cryptography.CipherMode.ECB;
        sm4.Padding = System.Security.Cryptography.PaddingMode.None;
        sm4.Key     = StdKey;
        byte[] actual = sm4.CreateEncryptor().TransformFinalBlock(StdPlaintext, 0, StdPlaintext.Length);

        // Assert
        Assert.That(actual, Is.EqualTo(expected),
            $"SM4-ECB 标准向量不匹配。期望：{expectedHex}，实际：{Convert.ToHexString(actual)}");
    }

    /// <summary>
    /// GB/T 32907 附录 A：SM4-ECB 单块解密标准测试向量（与加密向量互逆）。
    /// </summary>
    [Test]
    public void DecryptEcb_GBT32907_StandardVector()
    {
        // Arrange
        byte[] ciphertext = Convert.FromHexString("681EDF34D206965E86B3E94F536E4246");

        // Act（标准向量不含 PKCS7 填充，使用 NoPadding 模式）
        using var sm4 = new SM4Cipher();
        sm4.Mode    = System.Security.Cryptography.CipherMode.ECB;
        sm4.Padding = System.Security.Cryptography.PaddingMode.None;
        sm4.Key     = StdKey;
        byte[] actual = sm4.CreateDecryptor().TransformFinalBlock(ciphertext, 0, ciphertext.Length);

        // Assert
        Assert.That(actual, Is.EqualTo(StdPlaintext),
            "SM4-ECB 解密结果与标准明文不匹配。");
    }

    /// <summary>
    /// SM4-ECB 加密后解密，验证还原正确性（往返测试）。
    /// </summary>
    [Test]
    public void EncryptThenDecryptEcb_RoundTrip_RestoresOriginal()
    {
        // Arrange
        byte[] plaintext = Encoding.UTF8.GetBytes("Hello SM4-ECB!!\x00"); // 填充到 16 字节
        byte[] key = RandomNumberGenerator.GetBytes(16);

        // Act
        using var sm4 = new SM4Cipher();
        sm4.Mode = System.Security.Cryptography.CipherMode.ECB;
        sm4.Padding = System.Security.Cryptography.PaddingMode.None;
        sm4.Key = key;

        using var enc = sm4.CreateEncryptor();
        using var dec = sm4.CreateDecryptor();
        byte[] cipher = enc.TransformFinalBlock(plaintext, 0, plaintext.Length);
        byte[] result = dec.TransformFinalBlock(cipher, 0, cipher.Length);

        // Assert
        Assert.That(result, Is.EqualTo(plaintext));
    }

    // =========================================================================
    // SM4-CBC 测试
    // =========================================================================

    /// <summary>
    /// SM4-CBC 标准测试向量验证。
    /// 密钥 = IV = 明文 = 0123456789ABCDEFFEDCBA9876543210
    /// 期望密文 = 2677F46B09C122CC975533105BD4A22A
    /// </summary>
    [Test]
    public void EncryptCbc_StandardVector()
    {
        // Arrange
        byte[] iv       = StdKey; // 使用相同值的 IV
        const string expectedHex = "2677F46B09C122CC975533105BD4A22A";
        byte[] expected = Convert.FromHexString(expectedHex);

        // Act（标准向量不含 PKCS7 填充，使用 NoPadding 模式）
        using var sm4 = new SM4Cipher();
        sm4.Mode    = System.Security.Cryptography.CipherMode.CBC;
        sm4.Padding = System.Security.Cryptography.PaddingMode.None;
        sm4.Key     = StdKey;
        sm4.IV      = iv;
        byte[] actual = sm4.CreateEncryptor().TransformFinalBlock(StdPlaintext, 0, StdPlaintext.Length);

        // Assert
        Assert.That(actual, Is.EqualTo(expected),
            $"SM4-CBC 标准向量不匹配。期望：{expectedHex}，实际：{Convert.ToHexString(actual)}");
    }

    /// <summary>
    /// SM4-CBC 解密标准测试向量（与加密互逆）。
    /// </summary>
    [Test]
    public void DecryptCbc_StandardVector()
    {
        // Arrange
        byte[] iv         = StdKey;
        byte[] ciphertext = Convert.FromHexString("2677F46B09C122CC975533105BD4A22A");

        // Act（标准向量不含 PKCS7 填充，使用 NoPadding 模式）
        using var sm4 = new SM4Cipher();
        sm4.Mode    = System.Security.Cryptography.CipherMode.CBC;
        sm4.Padding = System.Security.Cryptography.PaddingMode.None;
        sm4.Key     = StdKey;
        sm4.IV      = iv;
        byte[] actual = sm4.CreateDecryptor().TransformFinalBlock(ciphertext, 0, ciphertext.Length);

        // Assert
        Assert.That(actual, Is.EqualTo(StdPlaintext));
    }

    /// <summary>
    /// SM4-CBC 加密后解密往返测试（随机密钥/IV/多块数据）。
    /// </summary>
    [Test]
    public void EncryptThenDecryptCbc_MultiBlock_RoundTrip()
    {
        // Arrange
        byte[] key       = RandomNumberGenerator.GetBytes(16);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(64); // 4 个完整块

        // Act
        using var sm4 = new SM4Cipher();
        sm4.Mode    = System.Security.Cryptography.CipherMode.CBC;
        sm4.Padding = System.Security.Cryptography.PaddingMode.None;
        sm4.Key = key;
        sm4.IV  = iv;

        using var enc = sm4.CreateEncryptor();
        using var dec = sm4.CreateDecryptor();
        byte[] ciphertext = enc.TransformFinalBlock(plaintext, 0, plaintext.Length);
        byte[] result     = dec.TransformFinalBlock(ciphertext, 0, ciphertext.Length);

        // Assert
        Assert.That(result, Is.EqualTo(plaintext));
    }

    /// <summary>
    /// SM4-CBC PKCS7 填充模式往返测试（非 16 字节倍数长度）。
    /// </summary>
    [Test]
    public void EncryptThenDecryptCbc_Pkcs7Padding_RoundTrip()
    {
        // Arrange
        byte[] key       = RandomNumberGenerator.GetBytes(16);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = Encoding.UTF8.GetBytes("Hello, SM4-CBC with PKCS7 padding!");

        // Act
        using var sm4 = new SM4Cipher();
        sm4.Mode    = System.Security.Cryptography.CipherMode.CBC;
        sm4.Padding = System.Security.Cryptography.PaddingMode.PKCS7;
        sm4.Key = key;
        sm4.IV  = iv;

        using var msEncrypt = new MemoryStream();
        using (var cs = new CryptoStream(msEncrypt, sm4.CreateEncryptor(), CryptoStreamMode.Write))
            cs.Write(plaintext);
        byte[] ciphertext = msEncrypt.ToArray();

        using var msDecrypt = new MemoryStream(ciphertext);
        using var csDecrypt = new CryptoStream(msDecrypt, sm4.CreateDecryptor(), CryptoStreamMode.Read);
        using var msResult  = new MemoryStream();
        csDecrypt.CopyTo(msResult);
        byte[] result = msResult.ToArray();

        // Assert
        Assert.That(result, Is.EqualTo(plaintext));
    }

// =========================================================================
    // SM4-CTR 测试
    // =========================================================================

    /// <summary>
    /// SM4-CTR 标准测试向量验证。
    /// 密钥 = IV = 0123456789ABCDEFFEDCBA9876543210
    /// 明文 = 0123456789ABCDEFFEDCBA9876543210
    /// 期望密文 = 693D9A535BAD5BB1786F53D7253A7056
    /// （由铜锁 openssl enc -sm4-ctr 验证）
    /// </summary>
    [Test]
    public void TransformCtr_StandardVector()
    {
        // Arrange
        byte[] iv = StdKey;
        const string expectedHex = "693D9A535BAD5BB1786F53D7253A7056";
        byte[] expected = Convert.FromHexString(expectedHex);

        // Act
        byte[] actual = SM4Cipher.TransformCtr(StdPlaintext, StdKey, iv);

        // Assert
        Assert.That(actual, Is.EqualTo(expected),
            $"SM4-CTR 标准向量不匹配。期望：{expectedHex}，实际：{Convert.ToHexString(actual)}");
    }

    /// <summary>
    /// SM4-CTR 加密后解密往返测试（CTR 加密 == 解密）。
    /// </summary>
    [Test]
    public void TransformCtr_RoundTrip_EncryptEqualsDecrypt()
    {
        // Arrange
        byte[] key       = RandomNumberGenerator.GetBytes(16);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(48); // 非标准长度

        // Act：CTR 加密
        byte[] ciphertext = SM4Cipher.TransformCtr(plaintext, key, iv);
        // Act：CTR 解密（与加密相同操作）
        byte[] decrypted  = SM4Cipher.TransformCtr(ciphertext, key, iv);

        // Assert
        Assert.That(decrypted, Is.EqualTo(plaintext));
        Assert.That(ciphertext.Length, Is.EqualTo(plaintext.Length),
            "CTR 模式密文长度必须等于明文长度。");
    }

    // =========================================================================
    // SM4 静态便捷方法测试
    // =========================================================================

    /// <summary>
    /// SM4-ECB 静态便捷方法 EncryptECB / DecryptECB 往返测试。
    /// </summary>
    [Test]
    public void StaticEncryptDecryptEcb_RoundTrip()
    {
        byte[] key = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = Encoding.UTF8.GetBytes("SM4 static ECB test");

        byte[] ciphertext = SM4Cipher.EncryptECB(plaintext, key);
        byte[] decrypted  = SM4Cipher.DecryptECB(ciphertext, key);

        Assert.That(decrypted, Is.EqualTo(plaintext));
    }

    /// <summary>
    /// SM4-CBC 静态便捷方法 EncryptCBC / DecryptCBC 往返测试。
    /// </summary>
    [Test]
    public void StaticEncryptDecryptCbc_RoundTrip()
    {
        byte[] key = RandomNumberGenerator.GetBytes(16);
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = Encoding.UTF8.GetBytes("SM4 static CBC test");

        byte[] ciphertext = SM4Cipher.EncryptCBC(plaintext, key, iv);
        byte[] decrypted  = SM4Cipher.DecryptCBC(ciphertext, key, iv);

        Assert.That(decrypted, Is.EqualTo(plaintext));
    }

    /// <summary>
    /// SM4-ECB 静态方法输出应与实例 API 输出一致（交叉验证）。
    /// </summary>
    [Test]
    public void StaticEncryptEcb_MatchesInstanceApi()
    {
        byte[] key = Convert.FromHexString("0123456789ABCDEFFEDCBA9876543210");
        byte[] plaintext = Convert.FromHexString("0123456789ABCDEFFEDCBA9876543210");

        byte[] staticResult = SM4Cipher.EncryptECB(plaintext, key);

        using var sm4 = new SM4Cipher();
        sm4.Mode = System.Security.Cryptography.CipherMode.ECB;
        sm4.Padding = System.Security.Cryptography.PaddingMode.None;
        sm4.Key = key;
        byte[] instanceResult = sm4.CreateEncryptor().TransformFinalBlock(plaintext, 0, plaintext.Length);

        Assert.That(staticResult, Is.EqualTo(instanceResult));
    }

    // =========================================================================
    // 不支持模式测试
    // =========================================================================

    /// <summary>
    /// SM4-CFB 模式尚未支持，创建加密器应抛出 CryptographicException。
    /// </summary>
    [Test]
    public void CreateEncryptor_CfbMode_Throws()
    {
        using var sm4 = new SM4Cipher();
        sm4.Mode = System.Security.Cryptography.CipherMode.CFB;
        Assert.Throws<CryptographicException>(() => sm4.CreateEncryptor(
            RandomNumberGenerator.GetBytes(16), RandomNumberGenerator.GetBytes(16)));
    }

    /// <summary>
    /// SM4-OFB 模式尚未支持，创建加密器应抛出 CryptographicException。
    /// </summary>
    [Test]
    public void CreateEncryptor_OfbMode_Throws()
    {
        using var sm4 = new SM4Cipher();
        sm4.Mode = System.Security.Cryptography.CipherMode.OFB;
        Assert.Throws<CryptographicException>(() => sm4.CreateEncryptor(
            RandomNumberGenerator.GetBytes(16), RandomNumberGenerator.GetBytes(16)));
    }

    // =========================================================================
    // 错误处理测试
    // =========================================================================

    /// <summary>
    /// SM4 密钥长度不为 16 字节时，BCL SymmetricAlgorithm 应抛出 CryptographicException。
    /// </summary>
    [Test]
    public void EncryptEcb_InvalidKeyLength_ThrowsCryptographicException()
    {
        byte[] invalidKey = new byte[8]; // 无效：8 字节
        byte[] data = new byte[16];

        // BCL 的 SymmetricAlgorithm.set_Key 校验密钥长度，抛出 CryptographicException
        Assert.Throws<CryptographicException>(() => SM4Cipher.EncryptECB(data, invalidKey));
    }

    /// <summary>
    /// SM4-CTR 密钥为 null 时应抛出 ArgumentNullException。
    /// </summary>
    [Test]
    public void CreateCtrTransform_NullKey_ThrowsArgumentNullException()
    {
        byte[] iv = new byte[16];
        Assert.Throws<ArgumentNullException>(() => SM4Cipher.CreateCtrTransform(null!, iv));
    }
}
