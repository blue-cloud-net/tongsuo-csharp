using System.Net;
using System.Net.Sockets;
using System.Text;
using NUnit.Framework;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Crypto.Ssl;
using TongsuoCrypto.Crypto.X509;

namespace TongsuoCrypto.Tests.Crypto.Ssl;

/// <summary>
/// NTLS（国密双证书 TLS，GB/T 38636-2020）回环测试（127.0.0.1）。
/// 服务端需同时提供签名证书 + 加密证书（两组 SM2 密钥对）。
/// </summary>
/// <remarks>
/// 依赖铜锁以 enable-ntls 编译；可通过 --filter "TestCategory!=Ntls" 排除。
/// </remarks>
[TestFixture]
[Category("Ntls")]
public class NtlsTests
{
    /// <summary>获取一个空闲的 TCP 端口（探测式分配）。</summary>
    private static int GetFreeTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        return port;
    }

    [Test]
    public async Task Loopback_ClientWritesServerReads()
    {
        // 服务端双证书：签名对 + 加密对（各一对 SM2 密钥）
        using var signKey = Sm2Key.GenerateKeyPair();
        using var signCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("ntls-sign").Country("CN"),
            signKey, days: 365);
        using var encKey = Sm2Key.GenerateKeyPair();
        using var encCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("ntls-enc").Country("CN"),
            encKey, days: 365);

        var port = GetFreeTcpPort();
        using var server = NtlsServer.Create(
            new IPEndPoint(IPAddress.Loopback, port),
            signCert, signKey, encCert, encKey);

        var serverTask = server.AcceptAsync();
        using var client = await NtlsClient.ConnectAsync("127.0.0.1", port);
        using var serverStream = await serverTask;

        var message = Encoding.UTF8.GetBytes("Hello NTLS from client!");
        await client.WriteAsync(message);

        var buffer = new byte[message.Length];
        var read = 0;
        while (read < message.Length)
            read += await serverStream.ReadAsync(buffer.AsMemory(read));

        Assert.That(buffer, Is.EqualTo(message));
    }

    [Test]
    public async Task Loopback_ServerWritesClientReads()
    {
        using var signKey = Sm2Key.GenerateKeyPair();
        using var signCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("ntls-sign").Country("CN"),
            signKey, days: 365);
        using var encKey = Sm2Key.GenerateKeyPair();
        using var encCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("ntls-enc").Country("CN"),
            encKey, days: 365);

        var port = GetFreeTcpPort();
        using var server = NtlsServer.Create(
            new IPEndPoint(IPAddress.Loopback, port),
            signCert, signKey, encCert, encKey);

        var serverTask = server.AcceptAsync();
        using var client = await NtlsClient.ConnectAsync("127.0.0.1", port);
        using var serverStream = await serverTask;

        var message = Encoding.UTF8.GetBytes("Hello NTLS from server!");
        await serverStream.WriteAsync(message);

        var buffer = new byte[message.Length];
        var read = 0;
        while (read < message.Length)
            read += await client.ReadAsync(buffer.AsMemory(read));

        Assert.That(buffer, Is.EqualTo(message));
    }

    [Test]
    public async Task Loopback_Bidirectional_ExchangesBothWays()
    {
        using var signKey = Sm2Key.GenerateKeyPair();
        using var signCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("ntls-sign").Country("CN"),
            signKey, days: 365);
        using var encKey = Sm2Key.GenerateKeyPair();
        using var encCert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("ntls-enc").Country("CN"),
            encKey, days: 365);

        var port = GetFreeTcpPort();
        using var server = NtlsServer.Create(
            new IPEndPoint(IPAddress.Loopback, port),
            signCert, signKey, encCert, encKey);

        var serverTask = server.AcceptAsync();
        using var client = await NtlsClient.ConnectAsync("127.0.0.1", port);
        using var serverStream = await serverTask;

        var toServer = Encoding.UTF8.GetBytes("client->ntls-server");
        await client.WriteAsync(toServer);
        var serverBuf = new byte[toServer.Length];
        var n1 = await serverStream.ReadAsync(serverBuf);
        Assert.That(serverBuf.AsSpan(0, n1).ToArray(), Is.EqualTo(toServer));

        var toClient = Encoding.UTF8.GetBytes("ntls-server->client");
        await serverStream.WriteAsync(toClient);
        var clientBuf = new byte[toClient.Length];
        var n2 = await client.ReadAsync(clientBuf);
        Assert.That(clientBuf.AsSpan(0, n2).ToArray(), Is.EqualTo(toClient));
    }
}
