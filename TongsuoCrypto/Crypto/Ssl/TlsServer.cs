using System.Net;
using System.Net.Sockets;
using TongsuoCrypto.Core.Ssl;
using TongsuoCrypto.Core.X509;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Crypto.X509;

namespace TongsuoCrypto.Crypto.Ssl;

/// <summary>
/// 铜锁 TLS 服务端，通过 <see cref="AcceptAsync"/> 接受客户端 TLS 连接，返回 <see cref="TlsStream"/>。
/// </summary>
public sealed class TlsServer : IDisposable
{
    private readonly SslContext _ctx;
    private readonly Socket _listener;
    private bool _disposed;

    private TlsServer(SslContext ctx, Socket listener)
    {
        _ctx = ctx;
        _listener = listener;
    }

    /// <summary>
    /// 创建并绑定 TLS 服务端监听器。
    /// </summary>
    /// <param name="endpoint">监听地址</param>
    /// <param name="cert">服务端证书</param>
    /// <param name="key">服务端私钥（<see cref="Sm2Key"/>、<see cref="RsaKey"/> 或 <see cref="EcKey"/>）</param>
    /// <param name="caCerts">可选：用于验证客户端证书的 CA 列表</param>
    /// <param name="requireClientCert">是否要求客户端提供证书（双向 TLS）</param>
    /// <param name="backlog">监听队列长度，默认 128</param>
    public static TlsServer Create(
        IPEndPoint endpoint,
        Certificate cert,
        object key,
        IEnumerable<Certificate>? caCerts = null,
        bool requireClientCert = false,
        int backlog = 128)
    {
        var ctx = SslContext.CreateTlsServer();

        // 加载服务端证书和私鑰
        ctx.UseCertificate(cert.CoreCert);
        LoadKey(ctx, key);

        if (caCerts != null)
        {
            foreach (var ca in caCerts)
                ctx.AddCaCert(ca.CoreCert);
        }

        ctx.ConfigureVerify(requireClientCert, requireClientCert);

        var listener = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(endpoint);
        listener.Listen(backlog);

        return new TlsServer(ctx, listener);
    }

    /// <summary>接受一个 TLS 客户端连接并完成握手。</summary>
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

    private static void LoadKey(SslContext ctx, object key)
    {
        // EvpPkey 由调用方（Sm2Key/RsaKey/EcKey）持有，此处不 dispose
        var evpKey = key switch
        {
            Sm2Key sm2 => sm2.EvpPkey,
            RsaKey rsa => rsa.EvpPkey,
            EcKey ec => ec.EvpPkey,
            _ => throw new ArgumentException($"不支持的密钥类型：{key.GetType().Name}", nameof(key))
        };
        ctx.UsePrivateKey(evpKey);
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
