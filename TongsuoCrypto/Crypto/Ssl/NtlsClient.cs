using System.Net.Sockets;
using TongsuoCrypto.Core.Ssl;
using TongsuoCrypto.Core.X509;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Crypto.X509;

namespace TongsuoCrypto.Crypto.Ssl;

/// <summary>
/// 铜锁 NTLS 客户端（国密双证书 TLS，GB/T 38636-2020），
/// 通过 <see cref="ConnectAsync"/> 与 NTLS 服务端建立握手，返回 <see cref="TlsStream"/>。
/// </summary>
/// <remarks>
/// NTLS 使用两张 SM2 证书：签名证书（用于身份认证）+ 加密证书（用于密钥交换）。
/// </remarks>
public static class NtlsClient
{
    /// <summary>
    /// 连接 NTLS 服务端（国密双证书 TLS）。
    /// </summary>
    /// <param name="host">服务端主机名或 IP</param>
    /// <param name="port">服务端端口</param>
    /// <param name="signCert">客户端签名证书（可选，双向 NTLS）</param>
    /// <param name="signKey">客户端签名私钥（可选）</param>
    /// <param name="encCert">客户端加密证书（可选，双向 NTLS）</param>
    /// <param name="encKey">客户端加密私钥（可选）</param>
    /// <param name="caCerts">受信任的 CA 证书列表（用于验证服务端证书）</param>
    /// <param name="verifyPeer">是否验证服务端证书，默认 false</param>
    /// <param name="cancellationToken">取消令牌</param>
    public static async Task<TlsStream> ConnectAsync(
        string host,
        int port,
        Certificate? signCert = null,
        Sm2Key? signKey = null,
        Certificate? encCert = null,
        Sm2Key? encKey = null,
        IEnumerable<Certificate>? caCerts = null,
        bool verifyPeer = false,
        CancellationToken cancellationToken = default)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);

            var ctx = SslContext.CreateNtlsClient();

            // 加载双证书（可选）
            if (signCert != null && signKey != null)
            {
                ctx.UseSignCertificate(signCert.CoreCert);
                ctx.UseSignPrivateKey(signKey.EvpPkey);
            }
            if (encCert != null && encKey != null)
            {
                ctx.UseEncCertificate(encCert.CoreCert);
                ctx.UseEncPrivateKey(encKey.EvpPkey);
            }

            // 加载 CA
            if (caCerts != null)
            {
                foreach (var ca in caCerts)
                    ctx.AddCaCert(ca.CoreCert);
            }

            ctx.ConfigureVerify(verifyPeer);

            var ssl = ctx.CreateConnection();
            ctx.Dispose();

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
}
