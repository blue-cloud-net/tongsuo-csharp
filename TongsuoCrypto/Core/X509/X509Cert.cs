using TongsuoCrypto.Core.Crypto;

namespace TongsuoCrypto.Core.X509;

/// <summary>
/// X509 证书的托管包装（EVP_PKEY 无关的 X509* 句柄）。
/// 使用完毕后必须 <see cref="BaseWapper.Dispose"/>。
/// </summary>
public class X509Cert : BaseWapper
{
    /// <summary>
    /// 创建新的空 X509 对象（X509_new）。
    /// </summary>
    public X509Cert()
        : base(CreateNew(), true)
    {
    }

    /// <summary>
    /// 包装已有的 X509 指针。
    /// </summary>
    /// <param name="ptr">X509 指针（不得为 IntPtr.Zero）</param>
    /// <param name="takeOwnership">是否拥有所有权</param>
    public X509Cert(IntPtr ptr, bool takeOwnership = true)
        : base(ptr, takeOwnership)
    {
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("X509 指针为空。");
    }

    private static IntPtr CreateNew()
    {
        var ptr = TongsuoCryptoNative.X509_new();
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("X509_new 失败。");
        return ptr;
    }

    #region 属性读取

    /// <summary>
    /// 获取证书版本（0=V1，1=V2，2=V3）。
    /// </summary>
    public long Version => TongsuoCryptoNative.X509_get_version(Handle);

    /// <summary>
    /// 获取证书主体名（X509_get_subject_name），返回内部指针，不拥有所有权。
    /// </summary>
    public X509Name SubjectName
    {
        get
        {
            var ptr = TongsuoCryptoNative.X509_get_subject_name(Handle);
            return new X509Name(ptr, false);
        }
    }

    /// <summary>
    /// 获取证书颁发者名（X509_get_issuer_name），返回内部指针，不拥有所有权。
    /// </summary>
    public X509Name IssuerName
    {
        get
        {
            var ptr = TongsuoCryptoNative.X509_get_issuer_name(Handle);
            return new X509Name(ptr, false);
        }
    }

    /// <summary>
    /// 获取证书生效时间（UTC）。
    /// </summary>
    public DateTimeOffset NotBefore => GetTime(TongsuoCryptoNative.X509_get0_notBefore(Handle));

    /// <summary>
    /// 获取证书过期时间（UTC）。
    /// </summary>
    public DateTimeOffset NotAfter => GetTime(TongsuoCryptoNative.X509_get0_notAfter(Handle));

    private static DateTimeOffset GetTime(IntPtr asn1TimePtr)
    {
        if (asn1TimePtr == IntPtr.Zero)
            return DateTimeOffset.MinValue;
        var tm = new Asn1Tm();
        if (TongsuoCryptoNative.ASN1_TIME_to_tm(asn1TimePtr, ref tm) != 1)
            return DateTimeOffset.MinValue;
        return tm.ToDateTimeOffset();
    }

    #endregion

    #region 属性设置

    /// <summary>
    /// 设置证书版本（X509_set_version），V3 传 2。
    /// </summary>
    public void SetVersion(long version)
    {
        var code = TongsuoCryptoNative.X509_set_version(Handle, version);
        if (code <= 0)
            throw new OpenSSLCryptoException("X509_set_version 失败。", code);
    }

    /// <summary>
    /// 设置序列号（通过 X509_get_serialNumber + ASN1_INTEGER_set）。
    /// </summary>
    public void SetSerialNumber(long serial)
    {
        var serialNum = TongsuoCryptoNative.X509_get_serialNumber(Handle);
        if (serialNum == IntPtr.Zero)
            throw new OpenSSLCryptoException("X509_get_serialNumber 返回空指针。");
        var code = TongsuoCryptoNative.ASN1_INTEGER_set(serialNum, serial);
        if (code <= 0)
            throw new OpenSSLCryptoException("ASN1_INTEGER_set 失败。", code);
    }

    /// <summary>
    /// 设置生效时间为当前时间（X509_gmtime_adj，adj=0）。
    /// </summary>
    public void SetNotBeforeNow()
    {
        var tm = TongsuoCryptoNative.X509_gmtime_adj(IntPtr.Zero, 0);
        try
        {
            var code = TongsuoCryptoNative.X509_set1_notBefore(Handle, tm);
            if (code <= 0)
                throw new OpenSSLCryptoException("X509_set1_notBefore 失败。", code);
        }
        finally
        {
            TongsuoCryptoNative.ASN1_TIME_free(tm);
        }
    }

    /// <summary>
    /// 设置过期时间为当前时间加指定天数。
    /// </summary>
    public void SetNotAfterDays(int days)
    {
        var tm = TongsuoCryptoNative.X509_gmtime_adj(IntPtr.Zero, (long)days * 86400);
        try
        {
            var code = TongsuoCryptoNative.X509_set1_notAfter(Handle, tm);
            if (code <= 0)
                throw new OpenSSLCryptoException("X509_set1_notAfter 失败。", code);
        }
        finally
        {
            TongsuoCryptoNative.ASN1_TIME_free(tm);
        }
    }

    /// <summary>
    /// 设置主体名称（X509_set_subject_name）。
    /// </summary>
    public void SetSubjectName(X509Name name)
    {
        var code = TongsuoCryptoNative.X509_set_subject_name(Handle, name.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("X509_set_subject_name 失败。", code);
    }

    /// <summary>
    /// 设置颁发者名称（X509_set_issuer_name）。
    /// </summary>
    public void SetIssuerName(X509Name name)
    {
        var code = TongsuoCryptoNative.X509_set_issuer_name(Handle, name.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("X509_set_issuer_name 失败。", code);
    }

    /// <summary>
    /// 设置公钥（X509_set_pubkey）。
    /// </summary>
    public void SetPublicKey(EvpPkey pkey)
    {
        var code = TongsuoCryptoNative.X509_set_pubkey(Handle, pkey.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("X509_set_pubkey 失败。", code);
    }

    #endregion

    #region 签名与验签

    /// <summary>
    /// 对证书进行签名（X509_sign）。
    /// </summary>
    /// <param name="privateKey">签名私钥</param>
    /// <param name="digest">摘要算法（如 MessageDigest.SM3）</param>
    public void Sign(EvpPkey privateKey, MessageDigest digest)
    {
        var code = TongsuoCryptoNative.X509_sign(Handle, privateKey.Handle, digest.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("X509_sign 失败。", code);
    }

    /// <summary>
    /// 验证证书签名（X509_verify）。
    /// </summary>
    /// <param name="issuerPublicKey">颁发者公钥</param>
    /// <returns>签名有效返回 true</returns>
    public bool Verify(EvpPkey issuerPublicKey)
    {
        var code = TongsuoCryptoNative.X509_verify(Handle, issuerPublicKey.Handle);
        return code == 1;
    }

    /// <summary>
    /// 检查证书与私钥是否匹配（X509_check_private_key）。
    /// </summary>
    public bool MatchesPrivateKey(EvpPkey privateKey)
        => TongsuoCryptoNative.X509_check_private_key(Handle, privateKey.Handle) == 1;

    #endregion

    protected override void OnDispose()
        => TongsuoCryptoNative.X509_free(Handle);

    #region PEM / DER 导入导出

    /// <summary>从 PEM 字符串加载证书（调用方负责 Dispose）。</summary>
    public static X509Cert FromPem(string pem)
    {
        using var bio = Bio.FromPemString(pem);
        var ptr = TongsuoCryptoNative.PEM_read_bio_X509(bio.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("PEM_read_bio_X509 失败：无效的证书 PEM。");
        return new X509Cert(ptr, true);
    }

    /// <summary>从 DER 字节加载证书。</summary>
    public static X509Cert FromDer(ReadOnlySpan<byte> der)
    {
        using var bio = Bio.FromReadOnlyMemory(der);
        var ptr = TongsuoCryptoNative.d2i_X509_bio(bio.Handle, IntPtr.Zero);
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("d2i_X509_bio 失败：无效的证书 DER。");
        return new X509Cert(ptr, true);
    }

    /// <summary>导出证书为 PEM 字符串。</summary>
    public string ToPem()
    {
        using var bio = new Bio();
        var code = TongsuoCryptoNative.PEM_write_bio_X509(bio.Handle, Handle);
        if (code <= 0) throw new OpenSSLCryptoException("PEM_write_bio_X509 失败。", code);
        return bio.GetPemString();
    }

    /// <summary>导出证书为 DER 字节。</summary>
    public byte[] ToDer()
    {
        using var bio = new Bio();
        var code = TongsuoCryptoNative.i2d_X509_bio(bio.Handle, Handle);
        if (code <= 0) throw new OpenSSLCryptoException("i2d_X509_bio 失败。", code);
        return bio.GetMemData();
    }

    /// <summary>
    /// 获取证书内嵌公鑰（X509_get0_pubkey）。
    /// 返回对象不持有所有权，其生命周期由证书管理，不得单独 Dispose。
    /// </summary>
    public EvpPkey GetPublicKeyBorrowed()
    {
        var ptr = TongsuoCryptoNative.X509_get0_pubkey(Handle);
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("无法获取证书公鑰（X509_get0_pubkey）。");
        return new EvpPkey(ptr, false);
    }

    #endregion
}
