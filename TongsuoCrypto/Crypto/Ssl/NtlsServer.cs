using System.Net;
using System.Net.Sockets;
using TongsuoCrypto.Core.Ssl;
using TongsuoCrypto.Core.X509;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Crypto.X509;

namespace TongsuoCrypto.Crypto.Ssl;

/// <summary>
/// 铜锁 NTLS 服务端（国密双证书 TLS，GB/T 38636-2020）。
/// 必须提供签名证书+签名私钥、加密证书+加密私钥（两组 SM2 密钥对）。
/// </summary>
public sealed class NtlsServer : IDisposable
{
    private readonly SslContext _ctx;
    private readonly Socket _listener;
    private bool _disposed;

    private NtlsServer(SslContext ctx, Socket listener)
    {
        _ctx = ctx;
        _listener = listener;
    }

    /// <summary>
    /// 创建并绑定 NTLS 服务端监听器（国密双证书）。
    /// </summary>
    /// <param name="endpoint">监听地址</param>
    /// <param name="signCert">服务端签名证书（SM2）</param>
    /// <param name="signKey">服务端签名私钥</param>
    /// <param name="encCert">服务端加密证书（SM2）</param>
    /// <param name="encKey">服务端加密私钥</param>
    /// <param name="caCerts">可选：用于验证客户端证书的 CA 列表</param>
    /// <param name="requireClientCert">是否要求客户端提供证书</param>
    /// <param name="backlog">监听队列长度，默认 128</param>
    public static NtlsServer Create(
        IPEndPoint endpoint,
        Certificate signCert,
        Sm2Key signKey,
        Certificate encCert,
        Sm2Key encKey,
        IEnumerable<Certificate>? caCerts = null,
        bool requireClientCert = false,
        int backlog = 128)
    {
        var ctx = SslContext.CreateNtlsServer();

        // 加载签名双证书
        ctx.UseSignCertificate(signCert.CoreCert);
        ctx.UseSignPrivateKey(signKey.EvpPkey);

        // 加载加密双证书
        ctx.UseEncCertificate(encCert.CoreCert);
        ctx.UseEncPrivateKey(encKey.EvpPkey);

        if (caCerts != null)
        {
            foreach (var ca in caCerts)
                ctx.AddCaCert(ca.CoreCert);
        }

        ctx.ConfigureVerify(requireClientCert, requireClientCert);

        var listener = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(endpoint);
        listener.Listen(backlog);

        return new NtlsServer(ctx, listener);
    }

    /// <summary>接受一个 NTLS 客户端连接并完成握手。</summary>
    public async Task<TlsStream> AcceptAsync(CancellationToken cancellationToken = default)
    {
        var clientSocket = await _listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var ssl = _ctx.CreateConnection();
            ssl.SetFd((int)clientSocket.Handle);

            await Task.Run(() => ssl.Accept(), cancellationToken).ConfigureAwait(false);

            return new TlsStream(ssl, clientSocket);
        }
        catch
        {
            clientSocket.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            _ctx.Dispose();
            _listener.Dispose();
            _disposed = true;
        }
    }
}
