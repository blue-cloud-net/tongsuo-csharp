using System.Text;
using NUnit.Framework;
using Org.BouncyCastle.Asn1.GM;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Exceptions;

namespace TongsuoCrypto.Tests.Crypto.Asymmetric;

/// <summary>
/// SM2 密钥对测试：密钥生成、PEM/DER 导入导出、签名验签（SM2withSM3）、加密解密。
/// 交叉验证使用 BouncyCastle。
/// </summary>
[TestFixture]
public class Sm2KeyTests
{
    private static readonly byte[] TestMessage = Encoding.UTF8.GetBytes("Hello, SM2 World!");

    #region 密钥生成

    [Test]
    public void GenerateKeyPair_ReturnsDifferentKeys()
    {
        using var key1 = Sm2Key.GenerateKeyPair();
        using var key2 = Sm2Key.GenerateKeyPair();

        var pub1 = key1.ExportPublicKeyDer();
        var pub2 = key2.ExportPublicKeyDer();

        Assert.That(pub1, Is.Not.EqualTo(pub2));
    }

    [Test]
    public void GenerateKeyPair_CanExportAndImportPrivateKey()
    {
        using var key = Sm2Key.GenerateKeyPair();
        var pem = key.ExportPrivateKeyPem();

        Assert.That(pem, Does.StartWith("-----BEGIN"));
        using var imported = Sm2Key.ImportFromPrivateKeyPem(pem);
        Assert.That(imported.ExportPublicKeyDer(), Is.EqualTo(key.ExportPublicKeyDer()));
    }

    [Test]
    public void DefaultUserId_IsStandardValue()
    {
        // GM/T 0003 规定的默认用户标识：1234567812345678
        Assert.That(Encoding.ASCII.GetString(Sm2Key.DefaultUserId), Is.EqualTo("1234567812345678"));
        Assert.That(Sm2Key.DefaultUserId.Length, Is.EqualTo(16));
    }

    #endregion

    #region PEM / DER 导入导出

    [Test]
    public void ExportImport_PrivateKeyPem_RoundTrip()
    {
        using var original = Sm2Key.GenerateKeyPair();
        var pem = original.ExportPrivateKeyPem();
        using var restored = Sm2Key.ImportFromPrivateKeyPem(pem);

        Assert.That(restored.ExportPrivateKeyDer(), Is.EqualTo(original.ExportPrivateKeyDer()));
    }

    [Test]
    public void ExportImport_PublicKeyPem_RoundTrip()
    {
        using var original = Sm2Key.GenerateKeyPair();
        var pubPem = original.ExportPublicKeyPem();

        Assert.That(pubPem, Does.StartWith("-----BEGIN PUBLIC KEY-----"));
        using var restored = Sm2Key.ImportFromPublicKeyPem(pubPem);
        Assert.That(restored.ExportPublicKeyDer(), Is.EqualTo(original.ExportPublicKeyDer()));
    }

    [Test]
    public void ExportImport_PrivateKeyDer_RoundTrip()
    {
        using var original = Sm2Key.GenerateKeyPair();
        var der = original.ExportPrivateKeyDer();
        using var restored = Sm2Key.ImportFromPrivateKeyDer(der);

        Assert.That(restored.ExportPublicKeyDer(), Is.EqualTo(original.ExportPublicKeyDer()));
    }

    [Test]
    public void ExportImport_PublicKeyDer_RoundTrip()
    {
        using var original = Sm2Key.GenerateKeyPair();
        var pubDer = original.ExportPublicKeyDer();
        using var restored = Sm2Key.ImportFromPublicKeyDer(pubDer);

        Assert.That(restored.ExportPublicKeyDer(), Is.EqualTo(pubDer));
    }

    #endregion

    #region 签名 / 验签

    [Test]
    public void SignVerify_SameKey_Succeeds()
    {
        using var key = Sm2Key.GenerateKeyPair();
        var sig = key.Sign(TestMessage);

        Assert.That(key.Verify(TestMessage, sig), Is.True);
    }

    [Test]
    public void SignVerify_TamperedData_Fails()
    {
        using var key = Sm2Key.GenerateKeyPair();
        var sig = key.Sign(TestMessage);
        var tampered = (byte[])TestMessage.Clone();
        tampered[0] ^= 0xFF;

        Assert.That(key.Verify(tampered, sig), Is.False);
    }

    [Test]
    public void SignVerify_TamperedSignature_Fails()
    {
        using var key = Sm2Key.GenerateKeyPair();
        var sig = (byte[])key.Sign(TestMessage).Clone();
        sig[sig.Length - 1] ^= 0xFF;

        Assert.That(key.Verify(TestMessage, sig), Is.False);
    }

    [Test]
    public void SignVerify_WrongKey_Fails()
    {
        using var key1 = Sm2Key.GenerateKeyPair();
        using var key2 = Sm2Key.GenerateKeyPair();
        var sig = key1.Sign(TestMessage);

        Assert.That(key2.Verify(TestMessage, sig), Is.False);
    }

    [Test]
    public void SignVerify_CustomUserId_Succeeds()
    {
        using var key = Sm2Key.GenerateKeyPair();
        var userId = Encoding.ASCII.GetBytes("custom_id_1234567");
        var sig = key.Sign(TestMessage, userId);

        Assert.That(key.Verify(TestMessage, sig, userId), Is.True);
    }

    [Test]
    public void SignVerify_MismatchedUserId_Fails()
    {
        using var key = Sm2Key.GenerateKeyPair();
        var userId1 = Encoding.ASCII.GetBytes("user_id_aaa_12345");
        var userId2 = Encoding.ASCII.GetBytes("user_id_bbb_12345");
        var sig = key.Sign(TestMessage, userId1);

        Assert.That(key.Verify(TestMessage, sig, userId2), Is.False);
    }

    [Test]
    public void Sign_EmptyData_Succeeds()
    {
        using var key = Sm2Key.GenerateKeyPair();
        var sig = key.Sign(ReadOnlySpan<byte>.Empty);

        Assert.That(key.Verify(ReadOnlySpan<byte>.Empty, sig), Is.True);
    }

    /// <summary>
    /// TongsuoCrypto 签名，BouncyCastle 验签（交叉验证）。
    /// </summary>
    [Test]
    public void Sign_TongsuoCrypto_Verify_BouncyCastle()
    {
        using var key = Sm2Key.GenerateKeyPair();
        var pubDer = key.ExportPublicKeyDer();
        var sig = key.Sign(TestMessage);

        // BouncyCastle 验签
        var pubKeyParam = (ECPublicKeyParameters)PublicKeyFactory.CreateKey(pubDer);
        var signer = new SM2Signer();
        signer.Init(false, new ParametersWithID(pubKeyParam, Sm2Key.DefaultUserId));
        signer.BlockUpdate(TestMessage, 0, TestMessage.Length);
        var bcResult = signer.VerifySignature(sig);

        Assert.That(bcResult, Is.True);
    }

    /// <summary>
    /// BouncyCastle 签名，TongsuoCrypto 验签（交叉验证）。
    /// </summary>
    [Test]
    public void Sign_BouncyCastle_Verify_TongsuoCrypto()
    {
        // BouncyCastle 生成 SM2 密钥对
        var gen = new ECKeyPairGenerator();
        gen.Init(new ECKeyGenerationParameters(
            new ECDomainParameters(GMNamedCurves.GetByName("sm2p256v1")), new SecureRandom()));
        var bcKeyPair = gen.GenerateKeyPair();

        // BouncyCastle 签名
        var signer = new SM2Signer();
        signer.Init(true, new ParametersWithID(bcKeyPair.Private, Sm2Key.DefaultUserId));
        signer.BlockUpdate(TestMessage, 0, TestMessage.Length);
        var sig = signer.GenerateSignature();

        // 导出 BouncyCastle 公钥为 SubjectPublicKeyInfo DER
        var pubKeyInfo = Org.BouncyCastle.X509.SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(bcKeyPair.Public);
        var pubDer = pubKeyInfo.GetEncoded();

        // TongsuoCrypto 验签
        using var pubKey = Sm2Key.ImportFromPublicKeyDer(pubDer);
        Assert.That(pubKey.Verify(TestMessage, sig), Is.True);
    }

    #endregion

    #region 加密 / 解密

    [Test]
    public void EncryptDecrypt_RoundTrip()
    {
        using var key = Sm2Key.GenerateKeyPair();
        var ciphertext = key.Encrypt(TestMessage);
        var plaintext = key.Decrypt(ciphertext);

        Assert.That(plaintext, Is.EqualTo(TestMessage));
    }

    [Test]
    public void Encrypt_ProducesDifferentCiphertextEachTime()
    {
        using var key = Sm2Key.GenerateKeyPair();
        var c1 = key.Encrypt(TestMessage);
        var c2 = key.Encrypt(TestMessage);

        // SM2 加密包含随机点，每次密文不同
        Assert.That(c1, Is.Not.EqualTo(c2));
    }

    [Test]
    public void Decrypt_WithWrongKey_ThrowsOrReturnsWrong()
    {
        using var key1 = Sm2Key.GenerateKeyPair();
        using var key2 = Sm2Key.GenerateKeyPair();
        var ciphertext = key1.Encrypt(TestMessage);

        Assert.That(() => key2.Decrypt(ciphertext), Throws.Exception);
    }

    [Test]
    public void EncryptDecrypt_EmptyPlaintext_ThrowsOrSucceeds()
    {
        // SM2 encryption of empty plaintext is implementation-defined.
        // Tongsuo rejects it with an error, which is acceptable behaviour.
        using var key = Sm2Key.GenerateKeyPair();
        var empty = Array.Empty<byte>();
        try
        {
            var ciphertext = key.Encrypt(empty);
            var decrypted  = key.Decrypt(ciphertext);
            Assert.That(decrypted, Is.EqualTo(empty));
        }
        catch (OpenSSLCryptoException)
        {
            // Acceptable: native SM2 may not support empty plaintext.
            Assert.Pass("Native SM2 rejected empty plaintext (acceptable).");
        }
    }

    #endregion
}
