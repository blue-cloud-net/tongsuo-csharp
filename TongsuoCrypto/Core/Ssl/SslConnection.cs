namespace TongsuoCrypto.Core.Ssl;

/// <summary>
/// SSL 连接（SSL*）句柄包装，管理单个 TLS/NTLS 握手连接的生命周期。
/// </summary>
internal sealed class SslConnection : BaseWapper
{
    // SSL_CTRL_SET_TLSEXT_HOSTNAME = 55
    private const int SslCtrlSetTlsextHostname = 55;

    internal SslConnection(IntPtr ptr) : base(ptr, true)
    {
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("SSL_new 失败：SSL_CTX 无效或内存不足。");
    }

    protected override void OnDispose() => TongsuoSslNative.SSL_free(Handle);

    /// <summary>绑定套接字文件描述符</summary>
    internal void SetFd(int fd)
    {
        var code = TongsuoSslNative.SSL_set_fd(Handle, fd);
        if (code <= 0)
            throw new OpenSSLCryptoException("SSL_set_fd 失败。", code);
    }

    /// <summary>设置 SNI 主机名（客户端 TLS 握手前调用）</summary>
    internal void SetHostName(string hostName)
        => TongsuoSslNative.SSL_ctrl(Handle, SslCtrlSetTlsextHostname, 0, hostName);

    /// <summary>发起客户端 TLS 握手</summary>
    internal void Connect()
    {
        var code = TongsuoSslNative.SSL_connect(Handle);
        if (code <= 0)
        {
            var err = TongsuoSslNative.SSL_get_error(Handle, code);
            throw new OpenSSLCryptoException($"SSL_connect 失败（SSL_error={err}）。", code);
        }
    }

    /// <summary>接受服务端 TLS 握手</summary>
    internal void Accept()
    {
        var code = TongsuoSslNative.SSL_accept(Handle);
        if (code <= 0)
        {
            var err = TongsuoSslNative.SSL_get_error(Handle, code);
            throw new OpenSSLCryptoException($"SSL_accept 失败（SSL_error={err}）。", code);
        }
    }

    /// <summary>
    /// 从 TLS 连接读取数据。
    /// </summary>
    /// <returns>实际读取的字节数；0 表示连接已关闭；-1 表示错误</returns>
    internal int Read(Span<byte> buffer)
    {
        var n = TongsuoSslNative.SSL_read(Handle, buffer, buffer.Length);
        if (n < 0)
        {
            var err = TongsuoSslNative.SSL_get_error(Handle, n);
            if (err == TongsuoSslNative.SslErrorZeroReturn)
                return 0;
            throw new OpenSSLCryptoException($"SSL_read 失败（SSL_error={err}）。", n);
        }
        return n;
    }

    /// <summary>
    /// 向 TLS 连接写入数据。
    /// </summary>
    internal int Write(ReadOnlySpan<byte> buffer)
    {
        var n = TongsuoSslNative.SSL_write(Handle, buffer, buffer.Length);
        if (n <= 0)
        {
            var err = TongsuoSslNative.SSL_get_error(Handle, n);
            throw new OpenSSLCryptoException($"SSL_write 失败（SSL_error={err}）。", n);
        }
        return n;
    }

    /// <summary>发送 TLS close_notify，优雅关闭连接</summary>
    internal void Shutdown()
    {
        // SSL_shutdown 可能需要调用两次（双向 shutdown）
        var code = TongsuoSslNative.SSL_shutdown(Handle);
        if (code == 0)
            TongsuoSslNative.SSL_shutdown(Handle); // 等待对端的 close_notify
    }

    /// <summary>获取对端证书（调用方负责释放）</summary>
    internal IntPtr GetPeerCertificate()
        => TongsuoSslNative.SSL_get_peer_certificate(Handle);
}
