namespace TongsuoCrypto.Native;

internal static partial class TongsuoSslNative
{
    /// <summary>基于 SSL_CTX 创建 SSL 连接对象</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr SSL_new(IntPtr ctx);

    /// <summary>释放 SSL 对象</summary>
    [LibraryImport(LibraryName)]
    internal static partial void SSL_free(IntPtr ssl);

    /// <summary>将套接字文件描述符绑定到 SSL 对象</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_set_fd(IntPtr ssl, int fd);

    /// <summary>客户端发起 TLS 握手</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_connect(IntPtr ssl);

    /// <summary>服务端接受 TLS 握手</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_accept(IntPtr ssl);

    /// <summary>从 TLS 连接读取数据</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_read(IntPtr ssl, Span<byte> buf, int num);

    /// <summary>向 TLS 连接写入数据</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_write(IntPtr ssl, ReadOnlySpan<byte> buf, int num);

    /// <summary>关闭 TLS 连接（双向 shutdown）</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_shutdown(IntPtr ssl);

    /// <summary>获取上一次操作的 SSL 错误码</summary>
    [LibraryImport(LibraryName)]
    internal static partial int SSL_get_error(IntPtr ssl, int ret);

    /// <summary>获取对端证书（返回 X509*，调用方须调用 X509_free 释放）</summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr SSL_get_peer_certificate(IntPtr ssl);

    /// <summary>获取 SSL 关联的服务端名称（SNI）</summary>
    [LibraryImport(LibraryName, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial string? SSL_get_servername(IntPtr ssl, int type);

    /// <summary>SSL_set_tlsext_host_name（宏，实际调用 SSL_ctrl）</summary>
    [LibraryImport(LibraryName, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint SSL_ctrl(IntPtr ssl, int cmd, nint larg, string? parg);
}
