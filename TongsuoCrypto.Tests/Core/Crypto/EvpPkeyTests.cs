using System.Text;
using NUnit.Framework;
using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Tests.Core.Crypto;

/// <summary>
/// EvpPkey（EVP_PKEY 包装）测试：生成、导入导出、签名验签、加解密、ECDH。
/// </summary>
[TestFixture]
public class EvpPkeyTests
{
    [Test]
    public void GenerateSm2_HasExpectedTypeAndBits()
    {
        using var key = EvpPkey.GenerateSm2();
        Assert.That(key.IsSm2, Is.True);
        Assert.That(key.IsRsa, Is.False);
        Assert.That(key.IsEc, Is.False);
        Assert.That(key.Bits, Is.EqualTo(256));
    }

    [Test]
    public void GenerateRsa_HasExpectedTypeAndBits()
    {
        using var key = EvpPkey.GenerateRsa(2048);
        Assert.That(key.IsRsa, Is.True);
        Assert.That(key.Bits, Is.EqualTo(2048));
    }

    [Test]
    public void GenerateEcP256_IsEc_Bits256()
    {
        using var key = EvpPkey.GenerateEcP256();
        Assert.That(key.IsEc, Is.True);
        Assert.That(key.Bits, Is.EqualTo(256));
    }

    [Test]
    public void GenerateEcP384_IsEc_Bits384()
    {
        using var key = EvpPkey.GenerateEcP384();
        Assert.That(key.IsEc, Is.True);
        Assert.That(key.Bits, Is.EqualTo(384));
    }

    [Test]
    public void PrivateKeyPem_RoundTrip()
    {
        using var original = EvpPkey.GenerateSm2();
        var pem = original.ExportPrivateKeyPem();
        using var restored = EvpPkey.ImportFromPrivateKeyPem(pem);

        Assert.That(restored.IsSm2, Is.True);
        Assert.That(restored.Bits, Is.EqualTo(256));
    }

    [Test]
    public void PublicKeyPem_RoundTrip()
    {
        using var original = EvpPkey.GenerateSm2();
        var pem = original.ExportPublicKeyPem();
        using var restored = EvpPkey.ImportFromPublicKeyPem(pem);

        Assert.That(restored.IsSm2, Is.True);
    }

    [Test]
    public void PrivateKeyDer_RoundTrip()
    {
        using var original = EvpPkey.GenerateEcP256();
        var der = original.ExportPrivateKeyDer();
        using var restored = EvpPkey.ImportFromPrivateKeyDer(der);

        Assert.That(restored.IsEc, Is.True);
        Assert.That(restored.Bits, Is.EqualTo(256));
    }

    [Test]
    public void PublicKeyDer_RoundTrip()
    {
        using var original = EvpPkey.GenerateEcP256();
        var der = original.ExportPublicKeyDer();
        using var restored = EvpPkey.ImportFromPublicKeyDer(der);

        Assert.That(restored.IsEc, Is.True);
    }

    [Test]
    public void Sm2_SignVerify_Succeeds()
    {
        using var key = EvpPkey.GenerateSm2();
        var data = Encoding.UTF8.GetBytes("SM2 sign data");
        var sig = key.DigestSign(data, MessageDigest.SM3);

        Assert.That(key.DigestVerify(data, sig, MessageDigest.SM3), Is.True);
    }

    [Test]
    public void Sm2_SignVerify_TamperedData_Fails()
    {
        using var key = EvpPkey.GenerateSm2();
        var data = Encoding.UTF8.GetBytes("data");
        var sig = key.DigestSign(data, MessageDigest.SM3);

        data[0] ^= 0x01;
        Assert.That(key.DigestVerify(data, sig, MessageDigest.SM3), Is.False);
    }

    [Test]
    public void Sm2_CustomUserId_SignVerify()
    {
        using var key = EvpPkey.GenerateSm2();
        var userId = Encoding.UTF8.GetBytes("1234567812345678");
        var otherId = Encoding.UTF8.GetBytes("1234567812345679");
        var data = Encoding.UTF8.GetBytes("SM2 with custom user id");
        var sig = key.DigestSign(data, MessageDigest.SM3, userId);

        Assert.That(key.DigestVerify(data, sig, MessageDigest.SM3, userId), Is.True);
        // 使用不同 userId 验签应失败
        Assert.That(key.DigestVerify(data, sig, MessageDigest.SM3, otherId), Is.False);
    }

    [Test]
    public void Rsa_SignVerify_Succeeds()
    {
        using var key = EvpPkey.GenerateRsa(2048);
        var data = Encoding.UTF8.GetBytes("RSA sign data");
        var sig = key.DigestSign(data, MessageDigest.SHA256);

        Assert.That(key.DigestVerify(data, sig, MessageDigest.SHA256), Is.True);
    }

    [Test]
    public void Sm2_AsymmetricEncryptDecrypt_RoundTrip()
    {
        using var key = EvpPkey.GenerateSm2();
        var plaintext = Encoding.UTF8.GetBytes("SM2 encrypt me");
        var ciphertext = key.AsymmetricEncrypt(plaintext);

        Assert.That(ciphertext, Is.Not.EqualTo(plaintext));
        var decrypted = key.AsymmetricDecrypt(ciphertext);
        Assert.That(decrypted, Is.EqualTo(plaintext));
    }

    [Test]
    public void Rsa_OaepEncryptDecrypt_RoundTrip()
    {
        using var key = EvpPkey.GenerateRsa(2048);
        var plaintext = Encoding.UTF8.GetBytes("RSA OAEP payload");
        var ciphertext = key.RsaOaepEncrypt(plaintext);

        Assert.That(ciphertext, Is.Not.EqualTo(plaintext));
        var decrypted = key.RsaOaepDecrypt(ciphertext);
        Assert.That(decrypted, Is.EqualTo(plaintext));
    }

    [Test]
    public void Ecdh_DeriveSharedSecret_MatchesBothSides()
    {
        using var alice = EvpPkey.GenerateEcP256();
        using var bob = EvpPkey.GenerateEcP256();

        using var bobPub = EvpPkey.ImportFromPublicKeyPem(bob.ExportPublicKeyPem());
        var aliceSecret = alice.DeriveEcdhSecret(bobPub);

        using var alicePub = EvpPkey.ImportFromPublicKeyPem(alice.ExportPublicKeyPem());
        var bobSecret = bob.DeriveEcdhSecret(alicePub);

        Assert.That(aliceSecret, Is.EqualTo(bobSecret));
        Assert.That(aliceSecret, Is.Not.Empty);
    }
}
