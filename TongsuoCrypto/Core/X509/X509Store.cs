namespace TongsuoCrypto.Core.X509;

/// <summary>
/// X509_STORE 证书验证存储的托管包装。
/// 用于存储受信任的 CA 证书，支持证书链验证。
/// 使用完毕后必须 <see cref="BaseWapper.Dispose"/>。
/// </summary>
public class X509Store : BaseWapper
{
    /// <summary>
    /// 创建新的空 X509_STORE（X509_STORE_new）。
    /// </summary>
    public X509Store()
        : base(CreateNew(), true)
    {
    }

    /// <summary>
    /// 包装已有的 X509_STORE 指针（不拥有所有权）。
    /// </summary>
    internal X509Store(IntPtr ptr, bool takeOwnership)
        : base(ptr, takeOwnership)
    {
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("X509_STORE 指针为空。");
    }

    private static IntPtr CreateNew()
    {
        var ptr = TongsuoCryptoNative.X509_STORE_new();
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("X509_STORE_new 失败。");
        return ptr;
    }

    /// <summary>
    /// 向存储中添加受信 CA 证书（X509_STORE_add_cert）。
    /// </summary>
    public void AddCert(X509Cert cert)
    {
        var code = TongsuoCryptoNative.X509_STORE_add_cert(Handle, cert.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("X509_STORE_add_cert 失败。", code);
    }

    /// <summary>
    /// 验证证书是否被信任（使用 X509_STORE_CTX_init + X509_verify_cert）。
    /// </summary>
    /// <param name="cert">待验证的证书</param>
    /// <returns>验证通过返回 true</returns>
    public bool VerifyCert(X509Cert cert)
    {
        var ctxPtr = TongsuoCryptoNative.X509_STORE_CTX_new();
        if (ctxPtr == IntPtr.Zero)
            throw new OpenSSLCryptoException("X509_STORE_CTX_new 失败。");
        try
        {
            var code = TongsuoCryptoNative.X509_STORE_CTX_init(ctxPtr, Handle, cert.Handle, IntPtr.Zero);
            if (code <= 0)
                throw new OpenSSLCryptoException("X509_STORE_CTX_init 失败。", code);

            return TongsuoCryptoNative.X509_verify_cert(ctxPtr) == 1;
        }
        finally
        {
            TongsuoCryptoNative.X509_STORE_CTX_free(ctxPtr);
        }
    }

    protected override void OnDispose()
        => TongsuoCryptoNative.X509_STORE_free(Handle);
}
