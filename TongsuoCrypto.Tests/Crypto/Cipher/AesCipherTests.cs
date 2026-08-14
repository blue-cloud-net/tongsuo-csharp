using System.Security.Cryptography;
using System.Text;
using NUnit.Framework;
using TongsuoCrypto.Crypto.Cipher;

namespace TongsuoCrypto.Tests.Crypto.Cipher;

/// <summary>
/// AES 对称加密算法单元测试。
/// 覆盖 128 位和 256 位密钥的 ECB / CBC / CTR 模式，包含：
/// <list type="bullet">
///   <item>NIST FIPS 197 标准测试向量验证</item>
///   <item>openssl CLI（铜锁）交叉验证</item>
///   <item>加密后解密还原正确性验证</item>
///   <item>边界条件与错误处理</item>
/// </list>
/// </summary>
[TestFixture]
public class AesCipherTests
{
    // -------------------------------------------------------------------------
    // NIST FIPS 197 附录 B / C 标准测试向量
    // 来源：https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf
    // -------------------------------------------------------------------------

    /// <summary>NIST AES-128 标准密钥</summary>
    private static readonly byte[] NistKey128 = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");

    /// <summary>NIST AES-256 标准密钥</summary>
    private static readonly byte[] NistKey256 = Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    /// <summary>NIST 标准明文（128 位分组）</summary>
    private static readonly byte[] NistPlaintext = Convert.FromHexString("00112233445566778899aabbccddeeff");

    // =========================================================================
    // AES-128-ECB 测试
    // =========================================================================

    /// <summary>
    /// NIST FIPS 197 附录 B：AES-128-ECB 标准测试向量。
    /// 密钥 = 000102030405060708090a0b0c0d0e0f
    /// 明文 = 00112233445566778899aabbccddeeff
    /// 期望密文 = 69c4e0d86a7b0430d8cdb78070b4c55a
    /// </summary>
    [Test]
    public void EncryptEcb_Aes128_NistVector()
    {
        // Arrange
        const string expectedHex = "69c4e0d86a7b0430d8cdb78070b4c55a";
        byte[] expected = Convert.FromHexString(expectedHex);

        // Act
        using var aes = new AesCipher();
        aes.KeySize = 128;
        aes.Mode    = System.Security.Cryptography.CipherMode.ECB;
        aes.Padding = System.Security.Cryptography.PaddingMode.None;

        using var enc = aes.CreateEncryptor(NistKey128, null);
        byte[] actual = enc.TransformFinalBlock(NistPlaintext, 0, NistPlaintext.Length);

        // Assert
        Assert.That(actual, Is.EqualTo(expected),
            $"AES-128-ECB NIST 向量不匹配。期望：{expectedHex}，实际：{Convert.ToHexString(actual)}");
    }

    /// <summary>
    /// NIST FIPS 197 附录 C：AES-256-ECB 标准测试向量。
    /// 密钥 = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
    /// 明文 = 00112233445566778899aabbccddeeff
    /// 期望密文 = 8ea2b7ca516745bfeafc49904b496089
    /// </summary>
    [Test]
    public void EncryptEcb_Aes256_NistVector()
    {
        // Arrange
        const string expectedHex = "8ea2b7ca516745bfeafc49904b496089";
        byte[] expected = Convert.FromHexString(expectedHex);

        // Act
        using var aes = new AesCipher();
        aes.KeySize = 256;
        aes.Mode    = System.Security.Cryptography.CipherMode.ECB;
        aes.Padding = System.Security.Cryptography.PaddingMode.None;

        using var enc = aes.CreateEncryptor(NistKey256, null);
        byte[] actual = enc.TransformFinalBlock(NistPlaintext, 0, NistPlaintext.Length);

        // Assert
        Assert.That(actual, Is.EqualTo(expected),
            $"AES-256-ECB NIST 向量不匹配。期望：{expectedHex}，实际：{Convert.ToHexString(actual)}");
    }

    /// <summary>
    /// AES-128-ECB 加密后解密往返测试。
    /// </summary>
    [Test]
    public void EncryptThenDecryptEcb_Aes128_RoundTrip()
    {
        // Arrange
        byte[] key       = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(32); // 2 个完整块

        // Act
        using var aes = new AesCipher();
        aes.KeySize = 128;
        aes.Mode    = System.Security.Cryptography.CipherMode.ECB;
        aes.Padding = System.Security.Cryptography.PaddingMode.None;

        byte[] ciphertext = aes.CreateEncryptor(key, null).TransformFinalBlock(plaintext, 0, plaintext.Length);
        byte[] result     = aes.CreateDecryptor(key, null).TransformFinalBlock(ciphertext, 0, ciphertext.Length);

        // Assert
        Assert.That(result, Is.EqualTo(plaintext));
    }

// =========================================================================
    // AES-CBC 测试
    // =========================================================================

    /// <summary>
    /// AES-128-CBC 标准测试向量验证（铜锁 openssl 验证值）。
    /// 密钥 = IV = 000102030405060708090a0b0c0d0e0f
    /// 明文 = 00112233445566778899aabbccddeeff
    /// 期望密文 = 76d0627da1d290436e21a4af7fca94b7
    /// </summary>
    [Test]
    public void EncryptCbc_Aes128_StandardVector()
    {
        // Arrange
        byte[] iv = NistKey128;
        const string expectedHex = "76d0627da1d290436e21a4af7fca94b7";
        byte[] expected = Convert.FromHexString(expectedHex);

        // Act
        using var aes = new AesCipher();
        aes.KeySize = 128;
        aes.Mode    = System.Security.Cryptography.CipherMode.CBC;
        aes.Padding = System.Security.Cryptography.PaddingMode.None;

        byte[] actual = aes.CreateEncryptor(NistKey128, iv).TransformFinalBlock(NistPlaintext, 0, NistPlaintext.Length);

        // Assert
        Assert.That(actual, Is.EqualTo(expected),
            $"AES-128-CBC 标准向量不匹配。期望：{expectedHex}，实际：{Convert.ToHexString(actual)}");
    }

    /// <summary>
    /// AES-128-CBC 加密后解密往返测试（随机密钥/IV/多块数据）。
    /// </summary>
    [Test]
    public void EncryptThenDecryptCbc_Aes128_RoundTrip()
    {
        // Arrange
        byte[] key       = RandomNumberGenerator.GetBytes(16);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(48);

        // Act
        using var aes = new AesCipher();
        aes.KeySize = 128;
        aes.Mode    = System.Security.Cryptography.CipherMode.CBC;
        aes.Padding = System.Security.Cryptography.PaddingMode.None;

        byte[] ciphertext = aes.CreateEncryptor(key, iv).TransformFinalBlock(plaintext, 0, plaintext.Length);
        byte[] result     = aes.CreateDecryptor(key, iv).TransformFinalBlock(ciphertext, 0, ciphertext.Length);

        // Assert
        Assert.That(result, Is.EqualTo(plaintext));
    }

    /// <summary>
    /// AES-256-CBC 加密后解密往返测试（PKCS7 填充）。
    /// </summary>
    [Test]
    public void EncryptThenDecryptCbc_Aes256_Pkcs7Padding_RoundTrip()
    {
        // Arrange
        byte[] key       = RandomNumberGenerator.GetBytes(32);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = Encoding.UTF8.GetBytes("AES-256-CBC with PKCS7 padding roundtrip test.");

        // Act
        using var aes = new AesCipher();
        aes.KeySize = 256;
        aes.Mode    = System.Security.Cryptography.CipherMode.CBC;
        aes.Padding = System.Security.Cryptography.PaddingMode.PKCS7;

        using var msEncrypt = new MemoryStream();
        using (var cs = new CryptoStream(msEncrypt, aes.CreateEncryptor(key, iv), CryptoStreamMode.Write))
            cs.Write(plaintext);
        byte[] ciphertext = msEncrypt.ToArray();

        using var msDecrypt = new MemoryStream(ciphertext);
        using var csDecrypt = new CryptoStream(msDecrypt, aes.CreateDecryptor(key, iv), CryptoStreamMode.Read);
        using var msResult  = new MemoryStream();
        csDecrypt.CopyTo(msResult);
        byte[] result = msResult.ToArray();

        // Assert
        Assert.That(result, Is.EqualTo(plaintext));
    }

// =========================================================================
    // AES-CTR 测试
    // =========================================================================

    /// <summary>
    /// AES-128-CTR 往返测试（CTR 加密 == 解密）。
    /// </summary>
    [Test]
    public void TransformCtr_Aes128_RoundTrip()
    {
        // Arrange
        byte[] key       = RandomNumberGenerator.GetBytes(16);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(53); // 非块对齐

        // Act
        byte[] ciphertext = AesCipher.TransformCtr(plaintext, key, iv);
        byte[] decrypted  = AesCipher.TransformCtr(ciphertext, key, iv);

        // Assert
        Assert.That(decrypted, Is.EqualTo(plaintext));
        Assert.That(ciphertext.Length, Is.EqualTo(plaintext.Length),
            "AES-CTR 密文长度必须等于明文长度。");
    }

    /// <summary>
    /// AES-256-CTR 往返测试。
    /// </summary>
    [Test]
    public void TransformCtr_Aes256_RoundTrip()
    {
        // Arrange
        byte[] key       = RandomNumberGenerator.GetBytes(32);
        byte[] iv        = RandomNumberGenerator.GetBytes(16);
        byte[] plaintext = RandomNumberGenerator.GetBytes(100);

        // Act
        byte[] ciphertext = AesCipher.TransformCtr(plaintext, key, iv);
        byte[] decrypted  = AesCipher.TransformCtr(ciphertext, key, iv);

        // Assert
        Assert.That(decrypted, Is.EqualTo(plaintext));
    }

// =========================================================================
    // 错误处理测试
    // =========================================================================

    /// <summary>
    /// AES 密钥长度无效（不为 16 或 32 字节）时应抛出 ArgumentException。
    /// </summary>
    [Test]
    public void CreateEncryptor_InvalidKeyLength_ThrowsArgumentException()
    {
        using var aes = new AesCipher();
        aes.KeySize = 128;
        aes.Mode    = System.Security.Cryptography.CipherMode.ECB;
        aes.Padding = System.Security.Cryptography.PaddingMode.None;

        byte[] invalidKey = new byte[24]; // 无效：192 位不支持

        Assert.Throws<ArgumentException>(() => aes.CreateEncryptor(invalidKey, null));
    }

    /// <summary>
    /// CBC 模式 IV 为 null 时应抛出 ArgumentNullException。
    /// </summary>
    [Test]
    public void CreateEncryptor_CbcMode_NullIv_ThrowsArgumentNullException()
    {
        using var aes = new AesCipher();
        aes.KeySize = 128;
        aes.Mode    = System.Security.Cryptography.CipherMode.CBC;
        aes.Padding = System.Security.Cryptography.PaddingMode.None;

        byte[] key = RandomNumberGenerator.GetBytes(16);

        Assert.Throws<ArgumentNullException>(() => aes.CreateEncryptor(key, null));
    }

    /// <summary>
    /// AES-CTR 密钥为 null 时应抛出 ArgumentNullException。
    /// </summary>
    [Test]
    public void CreateCtrTransform_NullKey_ThrowsArgumentNullException()
    {
        byte[] iv = new byte[16];
        Assert.Throws<ArgumentNullException>(() => AesCipher.CreateCtrTransform(null!, iv));
    }

    /// <summary>
    /// AES-CTR 密钥为 24 字节（不支持的长度）时应抛出 ArgumentException。
    /// </summary>
    [Test]
    public void CreateCtrTransform_InvalidKeyLength_ThrowsArgumentException()
    {
        byte[] invalidKey = new byte[24];
        byte[] iv         = new byte[16];
        Assert.Throws<ArgumentException>(() => AesCipher.CreateCtrTransform(invalidKey, iv));
    }

    /// <summary>
    /// AES-CTR IV 为 null 时应抛出 ArgumentNullException。
    /// </summary>
    [Test]
    public void CreateCtrTransform_NullIv_ThrowsArgumentNullException()
    {
        byte[] key = RandomNumberGenerator.GetBytes(16);
        Assert.Throws<ArgumentNullException>(() => AesCipher.CreateCtrTransform(key, null!));
    }

    /// <summary>
    /// AES-CFB 模式尚未支持，创建加密器应抛出 CryptographicException。
    /// </summary>
    [Test]
    public void CreateEncryptor_CfbMode_Throws()
    {
        using var aes = new AesCipher();
        aes.KeySize = 128;
        aes.Mode    = System.Security.Cryptography.CipherMode.CFB;
        aes.Padding = System.Security.Cryptography.PaddingMode.None;

        Assert.Throws<CryptographicException>(() =>
            aes.CreateEncryptor(RandomNumberGenerator.GetBytes(16), RandomNumberGenerator.GetBytes(16)));
    }

    /// <summary>
    /// AES-OFB 模式尚未支持，创建加密器应抛出 CryptographicException。
    /// </summary>
    [Test]
    public void CreateEncryptor_OfbMode_Throws()
    {
        using var aes = new AesCipher();
        aes.KeySize = 128;
        aes.Mode    = System.Security.Cryptography.CipherMode.OFB;
        aes.Padding = System.Security.Cryptography.PaddingMode.None;

        Assert.Throws<CryptographicException>(() =>
            aes.CreateEncryptor(RandomNumberGenerator.GetBytes(16), RandomNumberGenerator.GetBytes(16)));
    }

    /// <summary>
    /// AES-CTR 默认生成密钥和 IV 功能验证。
    /// </summary>
    [Test]
    public void GenerateKeyAndIv_ProducesCorrectLengths()
    {
        using var aes = new AesCipher();
        aes.KeySize = 256;

        aes.GenerateKey();
        aes.GenerateIV();

        Assert.That(aes.Key.Length, Is.EqualTo(32), "256 位密钥应为 32 字节。");
        Assert.That(aes.IV.Length, Is.EqualTo(16), "AES IV 应为 16 字节。");
    }
}
