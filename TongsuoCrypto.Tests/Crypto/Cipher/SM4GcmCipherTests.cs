using System.Security.Cryptography;
using System.Text;
using NUnit.Framework;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using TongsuoCrypto.Crypto.Cipher;

namespace TongsuoCrypto.Tests.Crypto.Cipher;

/// <summary>
/// SM4-GCM（AEAD 认证加密）独立测试。
/// 覆盖：加解密往返、AAD、篡改检测、非法参数、BouncyCastle 交叉验证。
/// （注：openssl enc 不支持 GCM 模式，故交叉验证采用 BouncyCastle）
/// </summary>
[TestFixture]
public class SM4GcmCipherTests
{
    /// <summary>
    /// 用 BouncyCastle 的 SM4-GCM 加密（GcmBlockCipher + SM4Engine），返回密文与标签。
    /// </summary>
    private static (byte[] ciphertext, byte[] tag) EncryptWithBouncyCastle(
        byte[] key, byte[] nonce, byte[] plaintext, byte[] aad)
    {
        var cipher = new GcmBlockCipher(new SM4Engine());
        cipher.Init(true, new AeadParameters(
            new KeyParameter(key), SM4GcmCipher.TagSize * 8, nonce, aad));

        var output = new byte[cipher.GetOutputSize(plaintext.Length)];
        var len = cipher.ProcessBytes(plaintext, 0, plaintext.Length, output, 0);
        len += cipher.DoFinal(output, len);

        var tagSize = SM4GcmCipher.TagSize;
        return (
            output.AsSpan(0, len - tagSize).ToArray(),
            output.AsSpan(len - tagSize, tagSize).ToArray());
    }

    [Test]
    public void EncryptDecrypt_NoAad_RoundTrip()
    {
        using var gcm = new SM4GcmCipher();
        var key = RandomNumberGenerator.GetBytes(SM4GcmCipher.KeySize);
        var nonce = RandomNumberGenerator.GetBytes(SM4GcmCipher.NonceSize);
        var plaintext = RandomNumberGenerator.GetBytes(64);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[SM4GcmCipher.TagSize];

        gcm.Encrypt(key, nonce, plaintext, ciphertext, tag);

        var decrypted = new byte[plaintext.Length];
        gcm.Decrypt(key, nonce, ciphertext, tag, decrypted);

        Assert.That(decrypted, Is.EqualTo(plaintext));
    }

    [Test]
    public void EncryptDecrypt_WithAad_RoundTrip()
    {
        using var gcm = new SM4GcmCipher();
        var key = RandomNumberGenerator.GetBytes(SM4GcmCipher.KeySize);
        var nonce = RandomNumberGenerator.GetBytes(SM4GcmCipher.NonceSize);
        var plaintext = Encoding.UTF8.GetBytes("SM4-GCM with AAD");
        var aad = Encoding.UTF8.GetBytes("header:v1");
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[SM4GcmCipher.TagSize];

        gcm.Encrypt(key, nonce, plaintext, ciphertext, tag, aad);

        var decrypted = new byte[plaintext.Length];
        gcm.Decrypt(key, nonce, ciphertext, tag, decrypted, aad);

        Assert.That(decrypted, Is.EqualTo(plaintext));
    }

    [Test]
    public void Encrypt_MatchesBouncyCastle_WithAad()
    {
        using var gcm = new SM4GcmCipher();
        var key = Convert.FromHexString("0123456789ABCDEFFEDCBA9876543210");
        var nonce = RandomNumberGenerator.GetBytes(SM4GcmCipher.NonceSize);
        var plaintext = Encoding.UTF8.GetBytes("SM4-GCM cross-check with BouncyCastle");
        var aad = Encoding.UTF8.GetBytes("additional authenticated data");
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[SM4GcmCipher.TagSize];

        gcm.Encrypt(key, nonce, plaintext, ciphertext, tag, aad);

        var (bcCiphertext, bcTag) = EncryptWithBouncyCastle(key, nonce, plaintext, aad);
        Assert.That(ciphertext, Is.EqualTo(bcCiphertext));
        Assert.That(tag, Is.EqualTo(bcTag));
    }

    [Test]
    public void Decrypt_TamperedCiphertext_Throws()
    {
        using var gcm = new SM4GcmCipher();
        var key = RandomNumberGenerator.GetBytes(SM4GcmCipher.KeySize);
        var nonce = RandomNumberGenerator.GetBytes(SM4GcmCipher.NonceSize);
        var plaintext = RandomNumberGenerator.GetBytes(32);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[SM4GcmCipher.TagSize];
        gcm.Encrypt(key, nonce, plaintext, ciphertext, tag);

        ciphertext[0] ^= 0xFF;

        var decrypted = new byte[plaintext.Length];
        Assert.Throws<CryptographicException>(() =>
            gcm.Decrypt(key, nonce, ciphertext, tag, decrypted));
    }

    [Test]
    public void Decrypt_TamperedTag_Throws()
    {
        using var gcm = new SM4GcmCipher();
        var key = RandomNumberGenerator.GetBytes(SM4GcmCipher.KeySize);
        var nonce = RandomNumberGenerator.GetBytes(SM4GcmCipher.NonceSize);
        var plaintext = RandomNumberGenerator.GetBytes(32);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[SM4GcmCipher.TagSize];
        gcm.Encrypt(key, nonce, plaintext, ciphertext, tag);

        tag[0] ^= 0xFF;

        var decrypted = new byte[plaintext.Length];
        Assert.Throws<CryptographicException>(() =>
            gcm.Decrypt(key, nonce, ciphertext, tag, decrypted));
    }

    [Test]
    public void Decrypt_WrongAad_Throws()
    {
        using var gcm = new SM4GcmCipher();
        var key = RandomNumberGenerator.GetBytes(SM4GcmCipher.KeySize);
        var nonce = RandomNumberGenerator.GetBytes(SM4GcmCipher.NonceSize);
        var plaintext = RandomNumberGenerator.GetBytes(32);
        var aad = Encoding.UTF8.GetBytes("correct aad");
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[SM4GcmCipher.TagSize];
        gcm.Encrypt(key, nonce, plaintext, ciphertext, tag, aad);

        var wrongAad = Encoding.UTF8.GetBytes("wrong aad");
        var decrypted = new byte[plaintext.Length];
        Assert.Throws<CryptographicException>(() =>
            gcm.Decrypt(key, nonce, ciphertext, tag, decrypted, wrongAad));
    }

    [Test]
    public void InvalidKeyLength_Throws()
    {
        using var gcm = new SM4GcmCipher();
        var key = new byte[15];
        var nonce = new byte[SM4GcmCipher.NonceSize];
        var plaintext = new byte[16];
        var ciphertext = new byte[16];
        var tag = new byte[SM4GcmCipher.TagSize];

        Assert.Throws<ArgumentException>(() => gcm.Encrypt(key, nonce, plaintext, ciphertext, tag));
    }

    [Test]
    public void InvalidNonceLength_Throws()
    {
        using var gcm = new SM4GcmCipher();
        var key = new byte[SM4GcmCipher.KeySize];
        var nonce = new byte[11];
        var plaintext = new byte[16];
        var ciphertext = new byte[16];
        var tag = new byte[SM4GcmCipher.TagSize];

        Assert.Throws<ArgumentException>(() => gcm.Encrypt(key, nonce, plaintext, ciphertext, tag));
    }

    [Test]
    public void InvalidTagLength_Throws()
    {
        using var gcm = new SM4GcmCipher();
        var key = new byte[SM4GcmCipher.KeySize];
        var nonce = new byte[SM4GcmCipher.NonceSize];
        var plaintext = new byte[16];
        var ciphertext = new byte[16];
        var tag = new byte[15];

        Assert.Throws<ArgumentException>(() => gcm.Encrypt(key, nonce, plaintext, ciphertext, tag));
    }

    [Test]
    public void EmptyPlaintext_Works()
    {
        using var gcm = new SM4GcmCipher();
        var key = RandomNumberGenerator.GetBytes(SM4GcmCipher.KeySize);
        var nonce = RandomNumberGenerator.GetBytes(SM4GcmCipher.NonceSize);
        var ciphertext = Array.Empty<byte>();
        var tag = new byte[SM4GcmCipher.TagSize];

        gcm.Encrypt(key, nonce, Array.Empty<byte>(), ciphertext, tag);

        var decrypted = Array.Empty<byte>();
        gcm.Decrypt(key, nonce, ciphertext, tag, decrypted);
    }
}
