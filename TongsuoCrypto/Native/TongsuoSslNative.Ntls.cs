namespace TongsuoCrypto.Native;

/// <summary>
/// 国密 NTLS（双证书 TLS）专用 P/Invoke 绑定。
/// 铜锁 (Tongsuo) 扩展支持 GB/T 38636-2020 规定的国密 TLS 协议。
/// </summary>
internal static partial class TongsuoSslNative
{
    /// <summary>NTLS 客户端握手方法</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr NTLS_client_method();

    /// <summary>NTLS 服务端握手方法</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr NTLS_server_method();

    /// <summary>启用 SSL_CTX 的 NTLS 扩展（必须在创建 SSL 前调用）</summary>
    [LibraryImport(LibraryName)]
    internal static partial void SSL_CTX_enable_ntls(IntPtr ctx);

    /// <summary>加载签名证书（国密双证书 — 签名证书）</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_CTX_use_sign_certificate(IntPtr ctx, IntPtr x509);

    /// <summary>加载签名私钥</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_CTX_use_sign_PrivateKey(IntPtr ctx, IntPtr pkey);

    /// <summary>加载加密证书（国密双证书 — 加密证书）</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_CTX_use_enc_certificate(IntPtr ctx, IntPtr x509);

    /// <summary>加载加密私钥</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_CTX_use_enc_PrivateKey(IntPtr ctx, IntPtr pkey);
}
