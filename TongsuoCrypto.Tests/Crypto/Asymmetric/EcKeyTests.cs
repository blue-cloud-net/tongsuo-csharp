using System.Text;
using NUnit.Framework;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Tests.Crypto.Asymmetric;

/// <summary>
/// EC 密钥对测试：P-256 / P-384 密钥生成、PEM/DER 导入导出、ECDSA 签名验签、ECDH 密钥协商。
/// 交叉验证使用 BouncyCastle。
/// </summary>
[TestFixture]
public class EcKeyTests
{
    private static readonly byte[] TestMessage = Encoding.UTF8.GetBytes("Hello, ECDSA World!");

    #region 密钥生成

    [Test]
    public void GenerateP256_KeySizeIs256()
    {
        using var key = EcKey.GenerateP256();
        Assert.That(key.KeySize, Is.EqualTo(256));
    }

    [Test]
    public void GenerateP384_KeySizeIs384()
    {
        using var key = EcKey.GenerateP384();
        Assert.That(key.KeySize, Is.EqualTo(384));
    }

    [Test]
    public void GenerateP256_ReturnsDifferentKeys()
    {
        using var key1 = EcKey.GenerateP256();
        using var key2 = EcKey.GenerateP256();

        Assert.That(key1.ExportPublicKeyDer(), Is.Not.EqualTo(key2.ExportPublicKeyDer()));
    }

    #endregion

    #region PEM / DER 导入导出

    [Test]
    public void ExportImport_PrivateKeyPem_RoundTrip()
    {
        using var original = EcKey.GenerateP256();
        var pem = original.ExportPrivateKeyPem();

        Assert.That(pem, Does.StartWith("-----BEGIN"));
        using var restored = EcKey.ImportFromPrivateKeyPem(pem);
        Assert.That(restored.ExportPrivateKeyDer(), Is.EqualTo(original.ExportPrivateKeyDer()));
    }

    [Test]
    public void ExportImport_PublicKeyPem_RoundTrip()
    {
        using var original = EcKey.GenerateP256();
        var pubPem = original.ExportPublicKeyPem();

        Assert.That(pubPem, Does.StartWith("-----BEGIN PUBLIC KEY-----"));
        using var restored = EcKey.ImportFromPublicKeyPem(pubPem);
        Assert.That(restored.ExportPublicKeyDer(), Is.EqualTo(original.ExportPublicKeyDer()));
    }

    [Test]
    public void ExportImport_PrivateKeyDer_RoundTrip()
    {
        using var original = EcKey.GenerateP256();
        var der = original.ExportPrivateKeyDer();
        using var restored = EcKey.ImportFromPrivateKeyDer(der);

        Assert.That(restored.ExportPublicKeyDer(), Is.EqualTo(original.ExportPublicKeyDer()));
    }

    [Test]
    public void ExportImport_PublicKeyDer_RoundTrip()
    {
        using var original = EcKey.GenerateP384();
        var pubDer = original.ExportPublicKeyDer();
        using var restored = EcKey.ImportFromPublicKeyDer(pubDer);

        Assert.That(restored.ExportPublicKeyDer(), Is.EqualTo(pubDer));
    }

    #endregion

    #region ECDSA 签名 / 验签

    [Test]
    public void SignVerify_P256_Succeeds()
    {
        using var key = EcKey.GenerateP256();
        var sig = key.Sign(TestMessage);

        Assert.That(key.Verify(TestMessage, sig), Is.True);
    }

    [Test]
    public void SignVerify_ExplicitSha256Digest_Succeeds()
    {
        using var key = EcKey.GenerateP256();
        var sig = key.Sign(TestMessage, MessageDigest.SHA256);

        Assert.That(key.Verify(TestMessage, sig, MessageDigest.SHA256), Is.True);
    }

    [Test]
    public void SignVerify_ExplicitDigest_TamperedData_Fails()
    {
        using var key = EcKey.GenerateP256();
        var sig = key.Sign(TestMessage, MessageDigest.SHA256);
        var tampered = (byte[])TestMessage.Clone();
        tampered[0] ^= 0xFF;

        Assert.That(key.Verify(tampered, sig, MessageDigest.SHA256), Is.False);
    }

    [Test]
    public void SignVerify_P384_Succeeds()
    {
        using var key = EcKey.GenerateP384();
        var sig = key.Sign(TestMessage);

        Assert.That(key.Verify(TestMessage, sig), Is.True);
    }

    [Test]
    public void SignVerify_TamperedData_Fails()
    {
        using var key = EcKey.GenerateP256();
        var sig = key.Sign(TestMessage);
        var tampered = (byte[])TestMessage.Clone();
        tampered[0] ^= 0xFF;

        Assert.That(key.Verify(tampered, sig), Is.False);
    }

    [Test]
    public void SignVerify_TamperedSignature_Fails()
    {
        using var key = EcKey.GenerateP256();
        var sig = (byte[])key.Sign(TestMessage).Clone();
        sig[sig.Length - 1] ^= 0xFF;

        Assert.That(key.Verify(TestMessage, sig), Is.False);
    }

    [Test]
    public void SignVerify_WrongKey_Fails()
    {
        using var key1 = EcKey.GenerateP256();
        using var key2 = EcKey.GenerateP256();
        var sig = key1.Sign(TestMessage);

        Assert.That(key2.Verify(TestMessage, sig), Is.False);
    }

    [Test]
    public void Sign_EmptyData_Succeeds()
    {
        using var key = EcKey.GenerateP256();
        var sig = key.Sign(ReadOnlySpan<byte>.Empty);

        Assert.That(key.Verify(ReadOnlySpan<byte>.Empty, sig), Is.True);
    }

    /// <summary>
    /// TongsuoCrypto 签名，BouncyCastle 验签（SHA256withECDSA）。
    /// </summary>
    [Test]
    public void Sign_TongsuoCrypto_Verify_BouncyCastle_P256()
    {
        using var key = EcKey.GenerateP256();
        var pubDer = key.ExportPublicKeyDer();
        var sig = key.Sign(TestMessage);

        var pubKeyParam = PublicKeyFactory.CreateKey(pubDer);
        var verifier = SignerUtilities.GetSigner("SHA256withECDSA");
        verifier.Init(false, pubKeyParam);
        verifier.BlockUpdate(TestMessage, 0, TestMessage.Length);
        var bcResult = verifier.VerifySignature(sig);

        Assert.That(bcResult, Is.True);
    }

    /// <summary>
    /// BouncyCastle 签名，TongsuoCrypto 验签（SHA256withECDSA P-256）。
    /// </summary>
    [Test]
    public void Sign_BouncyCastle_Verify_TongsuoCrypto_P256()
    {
        var gen = new ECKeyPairGenerator();
        gen.Init(new ECKeyGenerationParameters(
            new ECDomainParameters(ECNamedCurveTable.GetByName("prime256v1")), new SecureRandom()));
        var bcKeyPair = gen.GenerateKeyPair();

        var signer = SignerUtilities.GetSigner("SHA256withECDSA");
        signer.Init(true, bcKeyPair.Private);
        signer.BlockUpdate(TestMessage, 0, TestMessage.Length);
        var sig = signer.GenerateSignature();

        var pubKeyInfo = Org.BouncyCastle.X509.SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(bcKeyPair.Public);
        var pubDer = pubKeyInfo.GetEncoded();

        using var pubKey = EcKey.ImportFromPublicKeyDer(pubDer);
        Assert.That(pubKey.Verify(TestMessage, sig), Is.True);
    }

    #endregion

    #region ECDH 密钥协商

    [Test]
    public void DeriveSharedSecret_P256_BothSidesSameSecret()
    {
        using var alice = EcKey.GenerateP256();
        using var bob = EcKey.GenerateP256();

        // 需要对端公钥，但 EcKey.DeriveSharedSecret 接受 EcKey（含私钥）
        // 这里用同一私钥模拟 alice 用 bob 公钥派生，bob 用 alice 公钥派生
        var aliceSecret = alice.DeriveSharedSecret(bob);
        var bobSecret = bob.DeriveSharedSecret(alice);

        Assert.That(aliceSecret, Is.EqualTo(bobSecret));
    }

    [Test]
    public void DeriveSharedSecret_P384_BothSidesSameSecret()
    {
        using var alice = EcKey.GenerateP384();
        using var bob = EcKey.GenerateP384();

        var aliceSecret = alice.DeriveSharedSecret(bob);
        var bobSecret = bob.DeriveSharedSecret(alice);

        Assert.That(aliceSecret, Is.EqualTo(bobSecret));
    }

    [Test]
    public void DeriveSharedSecret_DifferentPeers_DifferentSecrets()
    {
        using var alice = EcKey.GenerateP256();
        using var bob = EcKey.GenerateP256();
        using var carol = EcKey.GenerateP256();

        var secret1 = alice.DeriveSharedSecret(bob);
        var secret2 = alice.DeriveSharedSecret(carol);

        Assert.That(secret1, Is.Not.EqualTo(secret2));
    }

    [Test]
    public void DeriveSharedSecret_SecretLength_Is32BytesForP256()
    {
        using var alice = EcKey.GenerateP256();
        using var bob = EcKey.GenerateP256();

        var secret = alice.DeriveSharedSecret(bob);

        // P-256 共享密钥为 32 字节
        Assert.That(secret.Length, Is.EqualTo(32));
    }

    [Test]
    public void DeriveSharedSecret_SecretLength_Is48BytesForP384()
    {
        using var alice = EcKey.GenerateP384();
        using var bob = EcKey.GenerateP384();

        var secret = alice.DeriveSharedSecret(bob);

        // P-384 共享密钥为 48 字节
        Assert.That(secret.Length, Is.EqualTo(48));
    }

    #endregion
}
