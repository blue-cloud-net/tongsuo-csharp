using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Crypto.Asymmetric;

/// <summary>
/// RSA 非对称密鑰对，支持加密/解密（OAEP 填充）和签名/验签（PKCS#1 v1.5 或 PSS）。
/// </summary>
public sealed class RsaKey : IDisposable
{
    private readonly EvpPkey _key;
    private bool _disposed;

    private RsaKey(EvpPkey key) => _key = key;

    internal EvpPkey EvpPkey => _key;

    /// <summary>获取 RSA 密鑰位长（如 2048、4096）。</summary>
    public int KeySize => _key.Bits;

    #region 密鑰对生成

    /// <summary>生成 RSA 密鑰对。</summary>
    public static RsaKey GenerateKeyPair(int keySize = 2048) => new(EvpPkey.GenerateRsa(keySize));

    #endregion

    #region PEM 导入导出

    /// <summary>从不加密 PEM 私鑰字符串导入。</summary>
    public static RsaKey ImportFromPrivateKeyPem(string pem) => new(EvpPkey.ImportFromPrivateKeyPem(pem));

    /// <summary>从 PEM 公鑰字符串导入。</summary>
    public static RsaKey ImportFromPublicKeyPem(string pem) => new(EvpPkey.ImportFromPublicKeyPem(pem));

    /// <summary>从 DER 私鑰字节导入。</summary>
    public static RsaKey ImportFromPrivateKeyDer(ReadOnlySpan<byte> der) => new(EvpPkey.ImportFromPrivateKeyDer(der));

    /// <summary>从 DER 公鑰字节导入。</summary>
    public static RsaKey ImportFromPublicKeyDer(ReadOnlySpan<byte> der) => new(EvpPkey.ImportFromPublicKeyDer(der));

    /// <summary>导出私鑰为不加密 PEM 字符串。</summary>
    public string ExportPrivateKeyPem() => _key.ExportPrivateKeyPem();

    /// <summary>导出公鑰为 SubjectPublicKeyInfo PEM 字符串。</summary>
    public string ExportPublicKeyPem() => _key.ExportPublicKeyPem();

    /// <summary>导出私鑰为 DER 字节。</summary>
    public byte[] ExportPrivateKeyDer() => _key.ExportPrivateKeyDer();

    /// <summary>导出公鑰为 DER 字节。</summary>
    public byte[] ExportPublicKeyDer() => _key.ExportPublicKeyDer();

    #endregion

    #region 签名 / 验签

    /// <summary>使用 RSA 私鑰签名（PKCS#1 v1.5 填充）。</summary>
    /// <param name="data">待签名数据</param>
    /// <param name="digest">摘要算法，默认 SHA-256</param>
    public byte[] Sign(ReadOnlySpan<byte> data, MessageDigest? digest = null)
        => _key.DigestSign(data, digest ?? MessageDigest.SHA256);

    /// <summary>使用 RSA 公鑰验证签名。</summary>
    /// <param name="data">原始数据</param>
    /// <param name="signature">签名字节</param>
    /// <param name="digest">摘要算法，默认 SHA-256</param>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, MessageDigest? digest = null)
        => _key.DigestVerify(data, signature, digest ?? MessageDigest.SHA256);

    #endregion

    #region 加密 / 解密（OAEP）

    /// <summary>使用 RSA 公鑰加密（OAEP 填充）。</summary>
    public byte[] Encrypt(ReadOnlySpan<byte> plaintext) => _key.RsaOaepEncrypt(plaintext);

    /// <summary>使用 RSA 私鑰解密（OAEP 填充）。</summary>
    public byte[] Decrypt(ReadOnlySpan<byte> ciphertext) => _key.RsaOaepDecrypt(ciphertext);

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
