using System.Text;
using NUnit.Framework;
using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Tests.Core.Crypto;

/// <summary>
/// EvpPkeyContext（EVP_PKEY_CTX 包装）测试：加解密、RSA OAEP、ECDH 派生。
/// （密钥生成相关方法由 EvpPkey.Generate* 间接覆盖）
/// </summary>
[TestFixture]
public class EvpPkeyContextTests
{
    // RSA_PKCS1_OAEP_PADDING
    private const int RsaOaepPadding = 4;

    [Test]
    public void Sm2_EncryptDecrypt_RoundTrip()
    {
        using var key = EvpPkey.GenerateSm2();
        var plaintext = Encoding.UTF8.GetBytes("SM2 context payload");

        byte[] ciphertext;
        using (var ctx = new EvpPkeyContext(key))
        {
            ctx.EncryptInit();
            ciphertext = ctx.Encrypt(plaintext);
        }

        Assert.That(ciphertext, Is.Not.EqualTo(plaintext));

        using var decCtx = new EvpPkeyContext(key);
        decCtx.DecryptInit();
        var decrypted = decCtx.Decrypt(ciphertext);

        Assert.That(decrypted, Is.EqualTo(plaintext));
    }

    [Test]
    public void Rsa_Oaep_EncryptDecrypt_RoundTrip()
    {
        using var key = EvpPkey.GenerateRsa(2048);
        var plaintext = Encoding.UTF8.GetBytes("RSA OAEP context payload");

        byte[] ciphertext;
        using (var ctx = new EvpPkeyContext(key))
        {
            ctx.EncryptInit();
            ctx.SetRsaPadding(RsaOaepPadding);
            ciphertext = ctx.Encrypt(plaintext);
        }

        using var decCtx = new EvpPkeyContext(key);
        decCtx.DecryptInit();
        decCtx.SetRsaPadding(RsaOaepPadding);
        var decrypted = decCtx.Decrypt(ciphertext);

        Assert.That(decrypted, Is.EqualTo(plaintext));
    }

    [Test]
    public void Ecdh_Derive_ProducesSharedSecret()
    {
        using var alice = EvpPkey.GenerateEcP256();
        using var bob = EvpPkey.GenerateEcP256();

        byte[] aliceSecret;
        using (var aliceCtx = new EvpPkeyContext(alice))
        {
            using var bobPub = EvpPkey.ImportFromPublicKeyPem(bob.ExportPublicKeyPem());
            aliceCtx.DeriveInit();
            aliceCtx.DeriveSetPeer(bobPub);
            aliceSecret = aliceCtx.Derive();
        }

        byte[] bobSecret;
        using (var bobCtx = new EvpPkeyContext(bob))
        {
            using var alicePub = EvpPkey.ImportFromPublicKeyPem(alice.ExportPublicKeyPem());
            bobCtx.DeriveInit();
            bobCtx.DeriveSetPeer(alicePub);
            bobSecret = bobCtx.Derive();
        }

        Assert.That(aliceSecret, Is.EqualTo(bobSecret));
        // P-256 ECDH 原始共享密钥为 32 字节
        Assert.That(aliceSecret.Length, Is.EqualTo(32));
    }
}
