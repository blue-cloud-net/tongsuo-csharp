using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Core.X509;

/// <summary>
/// X509_CRL（证书吊销列表）的托管包装。
/// 使用完毕后必须 <see cref="BaseWapper.Dispose"/>。
/// </summary>
public class X509Crl : BaseWapper
{
    /// <summary>
    /// 包装已有的 X509_CRL 指针。
    /// </summary>
    public X509Crl(IntPtr ptr, bool takeOwnership = true)
        : base(ptr, takeOwnership)
    {
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("X509_CRL 指针为空。");
    }

    /// <summary>
    /// 获取 CRL 颁发者名称，不拥有所有权。
    /// </summary>
    public X509Name IssuerName
    {
        get
        {
            var ptr = TongsuoCryptoNative.X509_CRL_get_issuer(Handle);
            return new X509Name(ptr, false);
        }
    }

    /// <summary>
    /// 验证 CRL 签名（X509_CRL_verify）。
    /// </summary>
    public bool Verify(EvpPkey issuerPublicKey)
        => TongsuoCryptoNative.X509_CRL_verify(Handle, issuerPublicKey.Handle) == 1;

    /// <summary>
    /// 检查指定序列号是否在 CRL 中被吊销（X509_CRL_get0_by_serial）。
    /// </summary>
    /// <param name="serial">序列号（ASN1_INTEGER*）</param>
    /// <returns>已被吊销返回 true</returns>
    public bool IsRevoked(IntPtr serial)
    {
        var code = TongsuoCryptoNative.X509_CRL_get0_by_serial(Handle, out _, serial);
        return code >= 1;
    }

    protected override void OnDispose()
        => TongsuoCryptoNative.X509_CRL_free(Handle);

    #region PEM / DER 导入导出

    /// <summary>从 PEM 字符串加载 CRL。</summary>
    public static X509Crl FromPem(string pem)
    {
        using var bio = Bio.FromPemString(pem);
        var ptr = TongsuoCryptoNative.PEM_read_bio_X509_CRL(bio.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("PEM_read_bio_X509_CRL 失败：无效的 CRL PEM。");
        return new X509Crl(ptr, true);
    }

    /// <summary>从 DER 字节加载 CRL。</summary>
    public static X509Crl FromDer(ReadOnlySpan<byte> der)
    {
        using var bio = Bio.FromReadOnlyMemory(der);
        var ptr = TongsuoCryptoNative.d2i_X509_CRL_bio(bio.Handle, IntPtr.Zero);
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("d2i_X509_CRL_bio 失败：无效的 CRL DER。");
        return new X509Crl(ptr, true);
    }

    /// <summary>导出 CRL 为 PEM 字符串。</summary>
    public string ToPem()
    {
        using var bio = new Bio();
        var code = TongsuoCryptoNative.PEM_write_bio_X509_CRL(bio.Handle, Handle);
        if (code <= 0) throw new OpenSSLCryptoException("PEM_write_bio_X509_CRL 失败。", code);
        return bio.GetPemString();
    }

    /// <summary>导出 CRL 为 DER 字节。</summary>
    public byte[] ToDer()
    {
        using var bio = new Bio();
        var code = TongsuoCryptoNative.i2d_X509_CRL_bio(bio.Handle, Handle);
        if (code <= 0) throw new OpenSSLCryptoException("i2d_X509_CRL_bio 失败。", code);
        return bio.GetMemData();
    }

    /// <summary>
    /// 检查指定 X509 证书是否在本 CRL 中被吊销（通过序列号查找）。
    /// </summary>
    public bool IsCertRevoked(X509Cert cert)
    {
        var serial = TongsuoCryptoNative.X509_get_serialNumber(cert.Handle);
        if (serial == IntPtr.Zero)
            throw new OpenSSLCryptoException("X509_get_serialNumber 返回空指针。");
        return IsRevoked(serial);
    }

    #endregion
}
