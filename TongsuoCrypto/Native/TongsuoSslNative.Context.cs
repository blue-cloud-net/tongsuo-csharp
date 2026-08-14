namespace TongsuoCrypto.Native;

internal static partial class TongsuoSslNative
{
    // SSL_VERIFY 常量
    internal const int SslVerifyNone = 0;
    internal const int SslVerifyPeer = 1;
    internal const int SslVerifyFailIfNoPeerCert = 2;

    // SSL_ERROR 常量
    internal const int SslErrorNone = 0;
    internal const int SslErrorSsl = 1;
    internal const int SslErrorWantRead = 2;
    internal const int SslErrorWantWrite = 3;
    internal const int SslErrorSyscall = 5;
    internal const int SslErrorZeroReturn = 6;

    // ---- SSL_CTX ----

    /// <summary>创建客户端 TLS 上下文（最高协商 TLSv1.3）</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr TLS_client_method();

    /// <summary>创建服务端 TLS 上下文</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr TLS_server_method();

    /// <summary>根据方法创建 SSL_CTX</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr SSL_CTX_new(IntPtr method);

    /// <summary>释放 SSL_CTX</summary>
    [LibraryImport(LibraryName)]
    internal static partial void SSL_CTX_free(IntPtr ctx);

    /// <summary>加载证书到上下文（不转移所有权）</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_CTX_use_certificate(IntPtr ctx, IntPtr x509);

    /// <summary>加载私钥到上下文（不转移所有权）</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_CTX_use_PrivateKey(IntPtr ctx, IntPtr pkey);

    /// <summary>检查证书与私钥是否匹配</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_CTX_check_private_key(IntPtr ctx);

    /// <summary>设置验证模式（0=不验证，1=验证对端）</summary>
    [LibraryImport(LibraryName)]
    internal static partial void SSL_CTX_set_verify(IntPtr ctx, int mode, IntPtr verify_callback);

    /// <summary>获取 SSL_CTX 关联的证书存储（借用引用，不持有所有权）</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr SSL_CTX_get_cert_store(IntPtr ctx);

    /// <summary>向信任库添加 CA 证书（不转移所有权）</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_CTX_load_verify_locations(IntPtr ctx, IntPtr CAfile, IntPtr CApath);
}
