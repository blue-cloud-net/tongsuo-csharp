using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Crypto.Asymmetric;

/// <summary>
/// ECDSA / ECDH 樱圆曲线密鑰对，支持签名/验签（ECDSA）和 Diffie-Hellman 密鑰协商（ECDH）。
/// <para>支持曲线：P-256、P-384。不适用于 SM2 密鑰，SM2 请使用 <see cref="Sm2Key"/>。</para>
/// </summary>
public sealed class EcKey : IDisposable
{
    private readonly EvpPkey _key;
    private bool _disposed;

    private EcKey(EvpPkey key) => _key = key;

    internal EvpPkey EvpPkey => _key;

    /// <summary>获取密鑰位长（P-256 为 256，P-384 为 384）。</summary>
    public int KeySize => _key.Bits;

    #region 密鑰对生成

    /// <summary>生成 P-256 EC 密鑰对。</summary>
    public static EcKey GenerateP256() => new(EvpPkey.GenerateEcP256());

    /// <summary>生成 P-384 EC 密鑰对。</summary>
    public static EcKey GenerateP384() => new(EvpPkey.GenerateEcP384());

    #endregion

    #region PEM 导入导出

    /// <summary>从不加密 PEM 私鑰字符串导入。</summary>
    public static EcKey ImportFromPrivateKeyPem(string pem) => new(EvpPkey.ImportFromPrivateKeyPem(pem));

    /// <summary>从 PEM 公鑰字符串导入。</summary>
    public static EcKey ImportFromPublicKeyPem(string pem) => new(EvpPkey.ImportFromPublicKeyPem(pem));

    /// <summary>从 DER 私鑰字节导入。</summary>
    public static EcKey ImportFromPrivateKeyDer(ReadOnlySpan<byte> der) => new(EvpPkey.ImportFromPrivateKeyDer(der));

    /// <summary>从 DER 公鑰字节导入。</summary>
    public static EcKey ImportFromPublicKeyDer(ReadOnlySpan<byte> der) => new(EvpPkey.ImportFromPublicKeyDer(der));

    /// <summary>导出私鑰为不加密 PEM 字符串。</summary>
    public string ExportPrivateKeyPem() => _key.ExportPrivateKeyPem();

    /// <summary>导出公鑰为 SubjectPublicKeyInfo PEM 字符串。</summary>
    public string ExportPublicKeyPem() => _key.ExportPublicKeyPem();

    /// <summary>导出私鑰为 DER 字节。</summary>
    public byte[] ExportPrivateKeyDer() => _key.ExportPrivateKeyDer();

    /// <summary>导出公鑰为 DER 字节。</summary>
    public byte[] ExportPublicKeyDer() => _key.ExportPublicKeyDer();

    #endregion

    #region ECDSA 签名 / 验签

    /// <summary>使用 EC 私鑰对数据进行 ECDSA 签名。</summary>
    /// <param name="data">待签名数据</param>
    /// <param name="digest">摘要算法，默认 SHA-256</param>
    /// <returns>DER 编码的 ECDSA 签名</returns>
    public byte[] Sign(ReadOnlySpan<byte> data, MessageDigest? digest = null)
        => _key.DigestSign(data, digest ?? MessageDigest.SHA256);

    /// <summary>使用 EC 公鑰验证 ECDSA 签名。</summary>
    /// <param name="data">原始数据</param>
    /// <param name="signature">DER 编码的签名</param>
    /// <param name="digest">摘要算法，默认 SHA-256</param>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, MessageDigest? digest = null)
        => _key.DigestVerify(data, signature, digest ?? MessageDigest.SHA256);

    #endregion

    #region ECDH 密鑰协商

    /// <summary>
    /// 使用本方私鑰与对方公鑰执行 ECDH 密鑰协商，返回原始共享密鑰。
    /// </summary>
    /// <param name="peerPublicKey">对方公鑰（同一曲线）</param>
    public byte[] DeriveSharedSecret(EcKey peerPublicKey) => _key.DeriveEcdhSecret(peerPublicKey._key);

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
