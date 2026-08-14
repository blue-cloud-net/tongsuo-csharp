using TongsuoCrypto.Core.Crypto;
using TongsuoCrypto.Core.X509;

namespace TongsuoCrypto.Core.Ssl;

/// <summary>
/// SSL_CTX 句柄包装，管理 TLS/NTLS 上下文的生命周期。
/// </summary>
internal sealed class SslContext : BaseWapper
{
    internal SslContext(IntPtr ptr) : base(ptr, true)
    {
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("SSL_CTX_new 失败：方法不支持或内存不足。");
    }

    protected override void OnDispose() => TongsuoSslNative.SSL_CTX_free(Handle);

    #region 工厂方法

    /// <summary>创建标准 TLS 客户端上下文（TLS_client_method）。</summary>
    internal static SslContext CreateTlsClient()
        => new(TongsuoSslNative.SSL_CTX_new(TongsuoSslNative.TLS_client_method()));

    /// <summary>创建标准 TLS 服务端上下文（TLS_server_method）。</summary>
    internal static SslContext CreateTlsServer()
        => new(TongsuoSslNative.SSL_CTX_new(TongsuoSslNative.TLS_server_method()));

    /// <summary>创建国密 NTLS 客户端上下文（NTLS_client_method），并自动启用 NTLS 扩展。</summary>
    internal static SslContext CreateNtlsClient()
    {
        var ctx = new SslContext(TongsuoSslNative.SSL_CTX_new(TongsuoSslNative.NTLS_client_method()));
        ctx.EnableNtls();
        return ctx;
    }

    /// <summary>创建国密 NTLS 服务端上下文（NTLS_server_method），并自动启用 NTLS 扩展。</summary>
    internal static SslContext CreateNtlsServer()
    {
        var ctx = new SslContext(TongsuoSslNative.SSL_CTX_new(TongsuoSslNative.NTLS_server_method()));
        ctx.EnableNtls();
        return ctx;
    }

    /// <summary>基于本上下文创建 SSL 连接对象（SSL_new）。</summary>
    internal SslConnection CreateConnection()
        => new(TongsuoSslNative.SSL_new(Handle));

    #endregion

    /// <summary>加载证书（不转移所有权）</summary>
    internal void UseCertificate(X509Cert cert)
    {
        var code = TongsuoSslNative.SSL_CTX_use_certificate(Handle, cert.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("SSL_CTX_use_certificate 失败。", code);
    }

    /// <summary>加载私钥（不转移所有权）</summary>
    internal void UsePrivateKey(EvpPkey key)
    {
        var code = TongsuoSslNative.SSL_CTX_use_PrivateKey(Handle, key.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("SSL_CTX_use_PrivateKey 失败。", code);
    }

    /// <summary>向信任 CA 存储添加证书（不转移所有权）</summary>
    internal void AddCaCert(X509Cert caCert)
    {
        var store = TongsuoSslNative.SSL_CTX_get_cert_store(Handle);
        if (store == IntPtr.Zero)
            throw new OpenSSLCryptoException("SSL_CTX_get_cert_store 返回 null。");
        var code = TongsuoCryptoNative.X509_STORE_add_cert(store, caCert.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("X509_STORE_add_cert 失败。", code);
    }

    /// <summary>设置客户端证书验证模式</summary>
    internal void SetVerifyMode(int mode)
        => TongsuoSslNative.SSL_CTX_set_verify(Handle, mode, IntPtr.Zero);

    /// <summary>
    /// 配置证书验证策略（高层 API，避免 Crypto 层直接使用 mode 常量）。
    /// </summary>
    /// <param name="verifyPeer">是否验证对端证书</param>
    /// <param name="requireCertificate">是否强制要求对端提供证书（双向 TLS）</param>
    internal void ConfigureVerify(bool verifyPeer, bool requireCertificate = false)
    {
        int mode = TongsuoSslNative.SslVerifyNone;
        if (verifyPeer) mode |= TongsuoSslNative.SslVerifyPeer;
        if (requireCertificate) mode |= TongsuoSslNative.SslVerifyFailIfNoPeerCert;
        TongsuoSslNative.SSL_CTX_set_verify(Handle, mode, IntPtr.Zero);
    }

    /// <summary>加载签名证书（NTLS 双证书）</summary>
    internal void UseSignCertificate(X509Cert cert)
    {
        var code = TongsuoSslNative.SSL_CTX_use_sign_certificate(Handle, cert.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("SSL_CTX_use_sign_certificate 失败。", code);
    }

    /// <summary>加载签名私钥（NTLS 双证书）</summary>
    internal void UseSignPrivateKey(EvpPkey key)
    {
        var code = TongsuoSslNative.SSL_CTX_use_sign_PrivateKey(Handle, key.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("SSL_CTX_use_sign_PrivateKey 失败。", code);
    }

    /// <summary>加载加密证书（NTLS 双证书）</summary>
    internal void UseEncCertificate(X509Cert cert)
    {
        var code = TongsuoSslNative.SSL_CTX_use_enc_certificate(Handle, cert.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("SSL_CTX_use_enc_certificate 失败。", code);
    }

    /// <summary>加载加密私钥（NTLS 双证书）</summary>
    internal void UseEncPrivateKey(EvpPkey key)
    {
        var code = TongsuoSslNative.SSL_CTX_use_enc_PrivateKey(Handle, key.Handle);
        if (code <= 0)
            throw new OpenSSLCryptoException("SSL_CTX_use_enc_PrivateKey 失败。", code);
    }

    /// <summary>启用 NTLS 扩展</summary>
    internal void EnableNtls() => TongsuoSslNative.SSL_CTX_enable_ntls(Handle);

    // 允许 SslContext 访问 X509Cert 的 Handle（跨 namespace 的友元访问通过 internal 实现）
}

// X509Cert 是 Core/X509 中的类，SslContext 在 Core/Ssl 中，均为 internal，同 assembly 可互访
