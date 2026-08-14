using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Core.X509;

/// <summary>
/// X509_REQ（证书签名请求 / CSR）的托管包装。
/// 使用完毕后必须 <see cref="BaseWapper.Dispose"/>。
/// </summary>
public class X509Req : BaseWapper
{
    /// <summary>
    /// 创建新的空 X509_REQ 对象（X509_REQ_new）。
    /// </summary>
    public X509Req()
        : base(CreateNew(), true)
    {
    }

    /// <summary>
    /// 包装已有的 X509_REQ 指针。
    /// </summary>
    public X509Req(IntPtr ptr, bool takeOwnership = true)
        : base(ptr, takeOwnership)
    {
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("X509_REQ 指针为空。");
    }

    private static IntPtr CreateNew()
    {
        var ptr = TongsuoCryptoNative.X509_REQ_new();
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("X509_REQ_new 失败。");
        return ptr;
    }

    /// <summary>
    /// 获取 CSR 主体名称，不拥有所有权。
    /// </summary>
    public X509Name SubjectName
    {
        get
        {
            var ptr = TongsuoCryptoNative.X509_REQ_get_subject_name(Handle);
            return new X509Name(ptr, false);
        }
    }

    /// <summary>
    /// 设置 CSR 版本（X509_REQ_set_version，通常为 0）。
    /// </summary>
    public void SetVersion(long version)
    {
        var code = TongsuoCryptoNative.X509_REQ_set_version(Handle, version);
        if (code <= 0)
            throw new OpenSSLCryptoException("X509_REQ_set_version 失败。", code);
    }

    /// <summary>
    /// 设置 CSR 主体名称（X509_REQ_set_subject_name）。
    /// </summary>
    public void SetSubjectName(X509Name name)
    {
        var code = TongsuoCryptoNative.X509_REQ_set_subject_name(Handle, name.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("X509_REQ_set_subject_name 失败。", code);
    }

    /// <summary>
    /// 设置 CSR 公钥（X509_REQ_set_pubkey）。
    /// </summary>
    public void SetPublicKey(EvpPkey pkey)
    {
        var code = TongsuoCryptoNative.X509_REQ_set_pubkey(Handle, pkey.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("X509_REQ_set_pubkey 失败。", code);
    }

    /// <summary>
    /// 获取 CSR 中的公钥（X509_REQ_get_pubkey），返回新对象，由调用方负责 Dispose。
    /// </summary>
    public EvpPkey GetPublicKey()
    {
        var ptr = TongsuoCryptoNative.X509_REQ_get_pubkey(Handle);
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("X509_REQ_get_pubkey 失败。");
        return new EvpPkey(ptr, true);
    }

    /// <summary>
    /// 对 CSR 进行签名（X509_REQ_sign）。
    /// </summary>
    public void Sign(EvpPkey privateKey, MessageDigest digest)
    {
        var code = TongsuoCryptoNative.X509_REQ_sign(Handle, privateKey.Handle, digest.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("X509_REQ_sign 失败。", code);
    }

    /// <summary>
    /// 验证 CSR 的自签名（X509_REQ_verify）。
    /// </summary>
    /// <returns>签名有效返回 true</returns>
    public bool Verify(EvpPkey publicKey)
        => TongsuoCryptoNative.X509_REQ_verify(Handle, publicKey.Handle) == 1;

    protected override void OnDispose()
        => TongsuoCryptoNative.X509_REQ_free(Handle);

    #region PEM / DER 导入导出

    /// <summary>从 PEM 字符串加载 CSR。</summary>
    public static X509Req FromPem(string pem)
    {
        using var bio = Bio.FromPemString(pem);
        var ptr = TongsuoCryptoNative.PEM_read_bio_X509_REQ(bio.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("PEM_read_bio_X509_REQ 失败：无效的 CSR PEM。");
        return new X509Req(ptr, true);
    }

    /// <summary>从 DER 字节加载 CSR。</summary>
    public static X509Req FromDer(ReadOnlySpan<byte> der)
    {
        using var bio = Bio.FromReadOnlyMemory(der);
        var ptr = TongsuoCryptoNative.d2i_X509_REQ_bio(bio.Handle, IntPtr.Zero);
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("d2i_X509_REQ_bio 失败：无效的 CSR DER。");
        return new X509Req(ptr, true);
    }

    /// <summary>导出 CSR 为 PEM 字符串。</summary>
    public string ToPem()
    {
        using var bio = new Bio();
        var code = TongsuoCryptoNative.PEM_write_bio_X509_REQ(bio.Handle, Handle);
        if (code <= 0) throw new OpenSSLCryptoException("PEM_write_bio_X509_REQ 失败。", code);
        return bio.GetPemString();
    }

    /// <summary>导出 CSR 为 DER 字节。</summary>
    public byte[] ToDer()
    {
        using var bio = new Bio();
        var code = TongsuoCryptoNative.i2d_X509_REQ_bio(bio.Handle, Handle);
        if (code <= 0) throw new OpenSSLCryptoException("i2d_X509_REQ_bio 失败。", code);
        return bio.GetMemData();
    }

    #endregion
}
