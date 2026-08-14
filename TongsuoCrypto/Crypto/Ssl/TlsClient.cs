using System.Net;
using System.Net.Sockets;
using TongsuoCrypto.Core.Ssl;
using TongsuoCrypto.Core.X509;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Crypto.X509;

namespace TongsuoCrypto.Crypto.Ssl;

/// <summary>
/// 铜锁 TLS 客户端，通过 <see cref="ConnectAsync"/> 与服务端建立 TLS 连接，返回 <see cref="TlsStream"/>。
/// </summary>
public static class TlsClient
{
    /// <summary>
    /// 连接 TLS 服务端并完成握手。
    /// </summary>
    /// <param name="host">服务端主机名或 IP 地址</param>
    /// <param name="port">服务端端口</param>
    /// <param name="clientCert">可选：客户端证书（双向 TLS）</param>
    /// <param name="clientKey">可选：客户端私钥（<see cref="Sm2Key"/>、<see cref="RsaKey"/> 或 <see cref="EcKey"/>）</param>
    /// <param name="caCerts">可选：受信任的 CA 证书列表（用于验证服务端证书）</param>
    /// <param name="verifyPeer">是否验证服务端证书，默认 false（仅加密不验证）</param>
    /// <param name="cancellationToken">取消令牌</param>
    /// <returns>已握手的 <see cref="TlsStream"/></returns>
    public static async Task<TlsStream> ConnectAsync(
        string host,
        int port,
        Certificate? clientCert = null,
        object? clientKey = null,
        IEnumerable<Certificate>? caCerts = null,
        bool verifyPeer = false,
        CancellationToken cancellationToken = default)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);

            var ctx = SslContext.CreateTlsClient();

            ConfigureContext(ctx, clientCert, clientKey, caCerts, verifyPeer);

            var ssl = ctx.CreateConnection();
            ctx.Dispose(); // SSL 已引用 CTX，可提前释放外部引用

            ssl.SetFd((int)socket.Handle);
            ssl.SetHostName(host);

            await Task.Run(() => ssl.Connect(), cancellationToken).ConfigureAwait(false);

            return new TlsStream(ssl, socket);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static void ConfigureContext(
        SslContext ctx,
        Certificate? clientCert,
        object? clientKey,
        IEnumerable<Certificate>? caCerts,
        bool verifyPeer)
    {
        if (clientCert != null && clientKey != null)
        {
            ctx.UseCertificate(clientCert.CoreCert);
            LoadKey(ctx, clientKey);
        }

        if (caCerts != null)
        {
            foreach (var ca in caCerts)
                ctx.AddCaCert(ca.CoreCert);
        }

        ctx.ConfigureVerify(verifyPeer);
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
}
