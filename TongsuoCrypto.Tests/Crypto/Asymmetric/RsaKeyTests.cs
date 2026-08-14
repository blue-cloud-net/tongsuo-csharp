using System.Text;
using NUnit.Framework;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Tests.Crypto.Asymmetric;

/// <summary>
/// RSA 密钥对测试：密钥生成、PEM/DER 导入导出、签名验签（RSA+SHA256）、OAEP 加解密。
/// 交叉验证使用 BouncyCastle。
/// </summary>
[TestFixture]
public class RsaKeyTests
{
    private static readonly byte[] TestMessage = Encoding.UTF8.GetBytes("Hello, RSA World!");

    #region 密钥生成

    [Test]
    public void GenerateKeyPair_2048_KeySizeIs2048()
    {
        using var key = RsaKey.GenerateKeyPair(2048);
        Assert.That(key.KeySize, Is.EqualTo(2048));
    }

    [Test]
    public void GenerateKeyPair_ReturnsDifferentKeys()
    {
        using var key1 = RsaKey.GenerateKeyPair();
        using var key2 = RsaKey.GenerateKeyPair();

        Assert.That(key1.ExportPublicKeyDer(), Is.Not.EqualTo(key2.ExportPublicKeyDer()));
    }

    #endregion

    #region PEM / DER 导入导出

    [Test]
    public void ExportImport_PrivateKeyPem_RoundTrip()
    {
        using var original = RsaKey.GenerateKeyPair();
        var pem = original.ExportPrivateKeyPem();

        Assert.That(pem, Does.StartWith("-----BEGIN"));
        using var restored = RsaKey.ImportFromPrivateKeyPem(pem);
        Assert.That(restored.ExportPrivateKeyDer(), Is.EqualTo(original.ExportPrivateKeyDer()));
    }

    [Test]
    public void ExportImport_PublicKeyPem_RoundTrip()
    {
        using var original = RsaKey.GenerateKeyPair();
        var pubPem = original.ExportPublicKeyPem();

        Assert.That(pubPem, Does.StartWith("-----BEGIN PUBLIC KEY-----"));
        using var restored = RsaKey.ImportFromPublicKeyPem(pubPem);
        Assert.That(restored.ExportPublicKeyDer(), Is.EqualTo(original.ExportPublicKeyDer()));
    }

    [Test]
    public void ExportImport_PrivateKeyDer_RoundTrip()
    {
        using var original = RsaKey.GenerateKeyPair();
        var der = original.ExportPrivateKeyDer();
        using var restored = RsaKey.ImportFromPrivateKeyDer(der);

        Assert.That(restored.ExportPublicKeyDer(), Is.EqualTo(original.ExportPublicKeyDer()));
    }

    [Test]
    public void ExportImport_PublicKeyDer_RoundTrip()
    {
        using var original = RsaKey.GenerateKeyPair();
        var pubDer = original.ExportPublicKeyDer();
        using var restored = RsaKey.ImportFromPublicKeyDer(pubDer);

        Assert.That(restored.ExportPublicKeyDer(), Is.EqualTo(pubDer));
    }

    #endregion

    #region 签名 / 验签

    [Test]
    public void SignVerify_DefaultSha256_Succeeds()
    {
        using var key = RsaKey.GenerateKeyPair();
        var sig = key.Sign(TestMessage);

        Assert.That(key.Verify(TestMessage, sig), Is.True);
    }

    [Test]
    public void SignVerify_ExplicitSha512Digest_Succeeds()
    {
        using var key = RsaKey.GenerateKeyPair();
        var sig = key.Sign(TestMessage, MessageDigest.SHA512);

        Assert.That(key.Verify(TestMessage, sig, MessageDigest.SHA512), Is.True);
    }

    [Test]
    public void SignVerify_ExplicitSha256Digest_Succeeds()
    {
        using var key = RsaKey.GenerateKeyPair();
        var sig = key.Sign(TestMessage, MessageDigest.SHA256);

        Assert.That(key.Verify(TestMessage, sig, MessageDigest.SHA256), Is.True);
    }

    [Test]
    public void SignVerify_TamperedData_Fails()
    {
        using var key = RsaKey.GenerateKeyPair();
        var sig = key.Sign(TestMessage);
        var tampered = (byte[])TestMessage.Clone();
        tampered[0] ^= 0xFF;

        Assert.That(key.Verify(tampered, sig), Is.False);
    }

    [Test]
    public void SignVerify_TamperedSignature_Fails()
    {
        using var key = RsaKey.GenerateKeyPair();
        var sig = (byte[])key.Sign(TestMessage).Clone();
        sig[0] ^= 0xFF;

        Assert.That(key.Verify(TestMessage, sig), Is.False);
    }

    [Test]
    public void SignVerify_WrongKey_Fails()
    {
        using var key1 = RsaKey.GenerateKeyPair();
        using var key2 = RsaKey.GenerateKeyPair();
        var sig = key1.Sign(TestMessage);

        Assert.That(key2.Verify(TestMessage, sig), Is.False);
    }

    [Test]
    public void Sign_EmptyData_Succeeds()
    {
        using var key = RsaKey.GenerateKeyPair();
        var sig = key.Sign(ReadOnlySpan<byte>.Empty);

        Assert.That(key.Verify(ReadOnlySpan<byte>.Empty, sig), Is.True);
    }

    /// <summary>
    /// TongsuoCrypto 签名，BouncyCastle 验签（SHA256withRSA）。
    /// </summary>
    [Test]
    public void Sign_TongsuoCrypto_Verify_BouncyCastle()
    {
        using var key = RsaKey.GenerateKeyPair();
        var pubDer = key.ExportPublicKeyDer();
        var sig = key.Sign(TestMessage);

        var pubKeyParam = PublicKeyFactory.CreateKey(pubDer);
        var verifier = SignerUtilities.GetSigner("SHA256withRSA");
        verifier.Init(false, pubKeyParam);
        verifier.BlockUpdate(TestMessage, 0, TestMessage.Length);
        var bcResult = verifier.VerifySignature(sig);

        Assert.That(bcResult, Is.True);
    }

    /// <summary>
    /// BouncyCastle 签名，TongsuoCrypto 验签（SHA256withRSA）。
    /// </summary>
    [Test]
    public void Sign_BouncyCastle_Verify_TongsuoCrypto()
    {
        // BouncyCastle 生成 RSA 密钥对
        var gen = new RsaKeyPairGenerator();
        gen.Init(new RsaKeyGenerationParameters(
            Org.BouncyCastle.Math.BigInteger.ValueOf(65537),
            new SecureRandom(), 2048, 80));
        var bcKeyPair = gen.GenerateKeyPair();

        // BouncyCastle 签名
        var signer = SignerUtilities.GetSigner("SHA256withRSA");
        signer.Init(true, bcKeyPair.Private);
        signer.BlockUpdate(TestMessage, 0, TestMessage.Length);
        var sig = signer.GenerateSignature();

        // 导出 BouncyCastle 公钥为 SubjectPublicKeyInfo DER
        var pubKeyInfo = Org.BouncyCastle.X509.SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(bcKeyPair.Public);
        var pubDer = pubKeyInfo.GetEncoded();

        using var pubKey = RsaKey.ImportFromPublicKeyDer(pubDer);
        Assert.That(pubKey.Verify(TestMessage, sig), Is.True);
    }

    #endregion

    #region 加密 / 解密（OAEP）

    [Test]
    public void EncryptDecrypt_OaepSha1_RoundTrip()
    {
        using var key = RsaKey.GenerateKeyPair();
        var ciphertext = key.Encrypt(TestMessage);
        var plaintext = key.Decrypt(ciphertext);

        Assert.That(plaintext, Is.EqualTo(TestMessage));
    }

    [Test]
    public void Encrypt_ProducesDifferentCiphertextEachTime()
    {
        using var key = RsaKey.GenerateKeyPair();
        var c1 = key.Encrypt(TestMessage);
        var c2 = key.Encrypt(TestMessage);

        // OAEP 包含随机 seed，每次密文不同
        Assert.That(c1, Is.Not.EqualTo(c2));
    }

    [Test]
    public void Decrypt_WithWrongKey_ThrowsOrReturnsWrong()
    {
        using var key1 = RsaKey.GenerateKeyPair();
        using var key2 = RsaKey.GenerateKeyPair();
        var ciphertext = key1.Encrypt(TestMessage);

        Assert.That(() => key2.Decrypt(ciphertext), Throws.Exception);
    }

    #endregion
}
