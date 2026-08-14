using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Crypto.Asymmetric;

/// <summary>
/// SM2 非对称密钥对，支持加密/解密、签名/验签（SM2withSM3）及 PEM/DER 导入导出。
/// <para>
/// 遵循 GM/T 0003 系列标准；签名默认使用 SM3 摘要，默认用户 ID 为 ASCII "1234567812345678"（GB/T 规定）。
/// </para>
/// </summary>
public sealed class Sm2Key : IDisposable
{
    private readonly EvpPkey _key;
    private bool _disposed;

    /// <summary>SM2 签名默认用户 ID（GB/T 32918 规定）</summary>
    public static readonly byte[] DefaultUserId = Encoding.ASCII.GetBytes("1234567812345678");

    private Sm2Key(EvpPkey key) => _key = key;

    internal EvpPkey EvpPkey => _key;

    #region 密钥对生成

    /// <summary>生成新的 SM2 密钥对。</summary>
    public static Sm2Key GenerateKeyPair()
    {
        using var ctx = new EvpPkeyContext(TongsuoCryptoNative.EvpPkeySm2);
        ctx.KeygenInit();
        return new Sm2Key(ctx.Keygen());
    }

    #endregion

    #region PEM 导入导出

    /// <summary>从不加密的 PEM 私钥字符串导入（含公钥信息）。</summary>
    public static Sm2Key ImportFromPrivateKeyPem(string pem) => new(EvpPkey.ImportFromPrivateKeyPem(pem));

    /// <summary>从 PEM 格式公钥字符串导入（仅含公钥）。</summary>
    public static Sm2Key ImportFromPublicKeyPem(string pem) => new(EvpPkey.ImportFromPublicKeyPem(pem));

    /// <summary>从 DER 格式私钥字节导入。</summary>
    public static Sm2Key ImportFromPrivateKeyDer(ReadOnlySpan<byte> der) => new(EvpPkey.ImportFromPrivateKeyDer(der));

    /// <summary>从 DER 格式公钥字节（SubjectPublicKeyInfo）导入。</summary>
    public static Sm2Key ImportFromPublicKeyDer(ReadOnlySpan<byte> der) => new(EvpPkey.ImportFromPublicKeyDer(der));

    /// <summary>导出私钥为不加密的 PEM 字符串（PKCS#8 格式）。</summary>
    public string ExportPrivateKeyPem() => _key.ExportPrivateKeyPem();

    /// <summary>导出公钥为 SubjectPublicKeyInfo PEM 字符串。</summary>
    public string ExportPublicKeyPem() => _key.ExportPublicKeyPem();

    /// <summary>导出私钥为 DER 字节。</summary>
    public byte[] ExportPrivateKeyDer() => _key.ExportPrivateKeyDer();

    /// <summary>导出公钥为 DER 字节（SubjectPublicKeyInfo）。</summary>
    public byte[] ExportPublicKeyDer() => _key.ExportPublicKeyDer();

    #endregion

    #region 签名 / 验签（SM2withSM3）

    /// <summary>
    /// 使用 SM2 私钥对数据进行签名（SM2withSM3）。
    /// </summary>
    /// <param name="data">待签名数据</param>
    /// <param name="userId">用户 ID，null 时使用 <see cref="DefaultUserId"/></param>
    /// <returns>DER 编码的 SM2 签名</returns>
    public byte[] Sign(ReadOnlySpan<byte> data, byte[]? userId = null)
        => _key.DigestSign(data, MessageDigest.SM3, userId ?? DefaultUserId);

    /// <summary>
    /// 使用 SM2 公钥验证签名（SM2withSM3）。
    /// </summary>
    /// <param name="data">原始数据</param>
    /// <param name="signature">DER 编码的签名</param>
    /// <param name="userId">用户 ID，null 时使用 <see cref="DefaultUserId"/></param>
    /// <returns>签名有效返回 true，无效返回 false</returns>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, byte[]? userId = null)
        => _key.DigestVerify(data, signature, MessageDigest.SM3, userId ?? DefaultUserId);

    #endregion

    #region 加密 / 解密（SM2）

    /// <summary>
    /// 使用 SM2 公钥加密数据（C1C3C2 格式，GM/T 0003）。
    /// </summary>
    public byte[] Encrypt(ReadOnlySpan<byte> plaintext)
    {
        using var ctx = new EvpPkeyContext(_key);
        ctx.EncryptInit();
        return ctx.Encrypt(plaintext);
    }

    /// <summary>
    /// 使用 SM2 私钥解密数据。
    /// </summary>
    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext)
    {
        using var ctx = new EvpPkeyContext(_key);
        ctx.DecryptInit();
        return ctx.Decrypt(ciphertext);
    }

    #endregion

    public void Dispose()
    {
        if (!_disposed)
        {
            _key.Dispose();
            _disposed = true;
        }
    }
}
