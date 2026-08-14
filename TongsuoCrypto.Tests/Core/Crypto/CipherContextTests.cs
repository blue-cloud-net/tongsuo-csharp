using System.Security.Cryptography;
using System.Text;
using NUnit.Framework;
using TongsuoCrypto.Core.Crypto;
using TongsuoCrypto.Exceptions;

namespace TongsuoCrypto.Tests.Core.Crypto;

/// <summary>
/// CipherContext（EVP_CIPHER_CTX 包装）测试：ECB / CBC 往返、流式 Update + DoFinal、GCM 认证加密。
/// </summary>
[TestFixture]
public class CipherContextTests
{
    [Test]
    public void Sm4Cbc_Pkcs7_EncryptDecrypt_RoundTrip()
    {
        var key = RandomNumberGenerator.GetBytes(16);
        var iv = RandomNumberGenerator.GetBytes(16);
        var plaintext = Encoding.UTF8.GetBytes("Hello SM4 CBC roundtrip with padding");
        var buffer = new byte[plaintext.Length + 16];

        byte[] ciphertext;
        using (var ctx = new CipherContext(Cipher.SM4_CBC))
        {
            ctx.Init(key, iv, forEncryption: true);
            ctx.Update(plaintext, buffer, out var len1);
            ctx.DoFinal(buffer.AsSpan(len1), out var len2);
            ciphertext = buffer.AsSpan(0, len1 + len2).ToArray();
        }

        // PKCS7 填充：密文长度应为明文的块对齐长度
        Assert.That(ciphertext.Length, Is.EqualTo(32));

        byte[] decrypted;
        using (var ctx = new CipherContext(Cipher.SM4_CBC))
        {
            ctx.Init(key, iv, forEncryption: false);
            ctx.Update(ciphertext, buffer, out var len1);
            ctx.DoFinal(buffer.AsSpan(len1), out var len2);
            decrypted = buffer.AsSpan(0, len1 + len2).ToArray();
        }

        Assert.That(decrypted, Is.EqualTo(plaintext));
    }

    [Test]
    public void Sm4Ecb_NoPadding_BlockAligned_RoundTrip()
    {
        var key = RandomNumberGenerator.GetBytes(16);
        var plaintext = RandomNumberGenerator.GetBytes(32); // 恰好 2 个块
        var buffer = new byte[48];

        byte[] ciphertext;
        using (var ctx = new CipherContext(Cipher.SM4_ECB))
        {
            ctx.Init(key, null, true, CipherPaddingMode.None);
            ctx.Update(plaintext, buffer, out var l1);
            ctx.DoFinal(buffer.AsSpan(l1), out var l2);
            ciphertext = buffer.AsSpan(0, l1 + l2).ToArray();
        }

        Assert.That(ciphertext.Length, Is.EqualTo(32));

        byte[] decrypted;
        using (var ctx = new CipherContext(Cipher.SM4_ECB))
        {
            ctx.Init(key, null, false, CipherPaddingMode.None);
            ctx.Update(ciphertext, buffer, out var l1);
            ctx.DoFinal(buffer.AsSpan(l1), out var l2);
            decrypted = buffer.AsSpan(0, l1 + l2).ToArray();
        }

        Assert.That(decrypted, Is.EqualTo(plaintext));
    }

    [Test]
    public void Sm4Ctr_Streaming_MultipleUpdates_RoundTrip()
    {
        var key = RandomNumberGenerator.GetBytes(16);
        var iv = RandomNumberGenerator.GetBytes(16);
        var plaintext = RandomNumberGenerator.GetBytes(100);
        var output = new byte[plaintext.Length];

        using (var ctx = new CipherContext(Cipher.SM4_CTR))
        {
            ctx.Init(key, iv, true);
            // 分多次 Update
            var offset = 0;
            ctx.Update(plaintext.AsSpan(0, 10), output.AsSpan(offset, 10), out var n1);
            offset += n1;
            ctx.Update(plaintext.AsSpan(10, 40), output.AsSpan(offset, 40), out var n2);
            offset += n2;
            ctx.Update(plaintext.AsSpan(50), output.AsSpan(offset, 50), out var n3);
            offset += n3;
            ctx.DoFinal(output.AsSpan(offset), out var n4);
            offset += n4;
            Assert.That(offset, Is.EqualTo(plaintext.Length));
        }

        var decrypted = new byte[plaintext.Length];
        using (var ctx = new CipherContext(Cipher.SM4_CTR))
        {
            ctx.Init(key, iv, false);
            ctx.Update(output, decrypted, out _);
            ctx.DoFinal(new byte[16], out _);
        }

        Assert.That(decrypted, Is.EqualTo(plaintext));
    }

    [Test]
    public void Sm4Gcm_EncryptDecrypt_WithAad_RoundTrip()
    {
        var key = RandomNumberGenerator.GetBytes(16);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plaintext = RandomNumberGenerator.GetBytes(100);
        var aad = Encoding.UTF8.GetBytes("associated data");
        var output = new byte[plaintext.Length];
        var tag = new byte[16];

        using (var ctx = new CipherContext(Cipher.SM4_GCM))
        {
            ctx.InitGcm(key, nonce, forEncryption: true);
            ctx.SetAad(aad);
            ctx.Update(plaintext, output, out _);
            ctx.DoFinal(new byte[16], out _);
            ctx.GetGcmTag(tag);
        }

        // 标签非零（确实生成了认证标签）
        Assert.That(tag, Has.Some.Not.EqualTo(0));

        var decrypted = new byte[plaintext.Length];
        using (var ctx = new CipherContext(Cipher.SM4_GCM))
        {
            ctx.InitGcm(key, nonce, forEncryption: false);
            ctx.SetAad(aad);
            ctx.Update(output, decrypted, out _);
            ctx.SetGcmTag(tag);
            ctx.DoFinal(new byte[16], out _);
        }

        Assert.That(decrypted, Is.EqualTo(plaintext));
    }

    [Test]
    public void Sm4Gcm_TamperedTag_DoFinal_Throws()
    {
        var key = RandomNumberGenerator.GetBytes(16);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plaintext = RandomNumberGenerator.GetBytes(64);
        var output = new byte[plaintext.Length];
        var tag = new byte[16];

        using (var ctx = new CipherContext(Cipher.SM4_GCM))
        {
            ctx.InitGcm(key, nonce, true);
            ctx.Update(plaintext, output, out _);
            ctx.DoFinal(new byte[16], out _);
            ctx.GetGcmTag(tag);
        }

        tag[0] ^= 0xFF; // 篡改认证标签

        var decrypted = new byte[plaintext.Length];
        using (var ctx = new CipherContext(Cipher.SM4_GCM))
        {
            ctx.InitGcm(key, nonce, false);
            ctx.Update(output, decrypted, out _);
            ctx.SetGcmTag(tag);

            Assert.Throws<OpenSSLCryptoException>(() => ctx.DoFinal(new byte[16], out _));
        }
    }

    [Test]
    public void Sm4Gcm_WrongAad_DoFinal_Throws()
    {
        var key = RandomNumberGenerator.GetBytes(16);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var plaintext = RandomNumberGenerator.GetBytes(64);
        var aad = Encoding.UTF8.GetBytes("correct aad");
        var wrongAad = Encoding.UTF8.GetBytes("wrong aad");
        var output = new byte[plaintext.Length];
        var tag = new byte[16];

        using (var ctx = new CipherContext(Cipher.SM4_GCM))
        {
            ctx.InitGcm(key, nonce, true);
            ctx.SetAad(aad);
            ctx.Update(plaintext, output, out _);
            ctx.DoFinal(new byte[16], out _);
            ctx.GetGcmTag(tag);
        }

        var decrypted = new byte[plaintext.Length];
        using (var ctx = new CipherContext(Cipher.SM4_GCM))
        {
            ctx.InitGcm(key, nonce, false);
            ctx.SetAad(wrongAad);
            ctx.Update(output, decrypted, out _);
            ctx.SetGcmTag(tag);

            Assert.Throws<OpenSSLCryptoException>(() => ctx.DoFinal(new byte[16], out _));
        }
    }

    [Test]
    public void Cipher_Property_ReturnsBoundAlgorithm()
    {
        using var ctx = new CipherContext(Cipher.SM4_CBC);
        Assert.That(ctx.Cipher, Is.SameAs(Cipher.SM4_CBC));
    }
}
