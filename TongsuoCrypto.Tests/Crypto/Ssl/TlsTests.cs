using System.Net;
using System.Net.Sockets;
using System.Text;
using NUnit.Framework;
using TongsuoCrypto.Crypto.Asymmetric;
using TongsuoCrypto.Crypto.Ssl;
using TongsuoCrypto.Crypto.X509;

namespace TongsuoCrypto.Tests.Crypto.Ssl;

/// <summary>
/// TLS 客户端/服务端回环测试（127.0.0.1）。
/// 覆盖：TlsServer + TlsClient 建立连接、TlsStream 双向数据交换、流行为属性。
/// </summary>
[TestFixture]
public class TlsTests
{
    /// <summary>获取一个空闲的 TCP 端口（探测式分配）。</summary>
    private static int GetFreeTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        return port;
    }

    /// <summary>生成自签名服务端证书 + RSA 密钥。</summary>
    private static (RsaKey key, Certificate cert) CreateServerIdentity()
    {
        var key = RsaKey.GenerateKeyPair(2048);
        var cert = Certificate.GenerateSelfSigned(
            new X509NameBuilder().CommonName("localhost").Country("CN"),
            key, days: 365);
        return (key, cert);
    }

    [Test]
    public async Task Loopback_ClientWritesServerReads()
    {
        var (key, cert) = CreateServerIdentity();
        using (key)
        using (cert)
        {
            var port = GetFreeTcpPort();
            using var server = TlsServer.Create(
                new IPEndPoint(IPAddress.Loopback, port), cert, key);

            var serverTask = server.AcceptAsync();
            using var client = await TlsClient.ConnectAsync("127.0.0.1", port);
            using var serverStream = await serverTask;

            var message = Encoding.UTF8.GetBytes("Hello TLS from client!");
            await client.WriteAsync(message);

            var buffer = new byte[message.Length];
            var read = 0;
            while (read < message.Length)
                read += await serverStream.ReadAsync(buffer.AsMemory(read));

            Assert.That(buffer, Is.EqualTo(message));
        }
    }

    [Test]
    public async Task Loopback_ServerWritesClientReads()
    {
        var (key, cert) = CreateServerIdentity();
        using (key)
        using (cert)
        {
            var port = GetFreeTcpPort();
            using var server = TlsServer.Create(
                new IPEndPoint(IPAddress.Loopback, port), cert, key);

            var serverTask = server.AcceptAsync();
            using var client = await TlsClient.ConnectAsync("127.0.0.1", port);
            using var serverStream = await serverTask;

            var message = Encoding.UTF8.GetBytes("Hello TLS from server!");
            await serverStream.WriteAsync(message);

            var buffer = new byte[message.Length];
            var read = 0;
            while (read < message.Length)
                read += await client.ReadAsync(buffer.AsMemory(read));

            Assert.That(buffer, Is.EqualTo(message));
        }
    }

    [Test]
    public async Task Loopback_Bidirectional_ExchangesBothWays()
    {
        var (key, cert) = CreateServerIdentity();
        using (key)
        using (cert)
        {
            var port = GetFreeTcpPort();
            using var server = TlsServer.Create(
                new IPEndPoint(IPAddress.Loopback, port), cert, key);

            var serverTask = server.AcceptAsync();
            using var client = await TlsClient.ConnectAsync("127.0.0.1", port);
            using var serverStream = await serverTask;

            // 客户端 → 服务端
            var toServer = Encoding.UTF8.GetBytes("client->server");
            await client.WriteAsync(toServer);
            var serverBuf = new byte[toServer.Length];
            var n1 = await serverStream.ReadAsync(serverBuf);
            Assert.That(serverBuf.AsSpan(0, n1).ToArray(), Is.EqualTo(toServer));

            // 服务端 → 客户端
            var toClient = Encoding.UTF8.GetBytes("server->client");
            await serverStream.WriteAsync(toClient);
            var clientBuf = new byte[toClient.Length];
            var n2 = await client.ReadAsync(clientBuf);
            Assert.That(clientBuf.AsSpan(0, n2).ToArray(), Is.EqualTo(toClient));
        }
    }

    [Test]
    public async Task TlsStream_ReportsStreamBehavior()
    {
        var (key, cert) = CreateServerIdentity();
        using (key)
        using (cert)
        {
            var port = GetFreeTcpPort();
            using var server = TlsServer.Create(
                new IPEndPoint(IPAddress.Loopback, port), cert, key);

            var serverTask = server.AcceptAsync();
            using var client = await TlsClient.ConnectAsync("127.0.0.1", port);
            using var serverStream = await serverTask;

            Assert.That(client.CanRead, Is.True);
            Assert.That(client.CanWrite, Is.True);
            Assert.That(client.CanSeek, Is.False);

            // 不支持的操作应抛出 NotSupportedException
            Assert.Throws<NotSupportedException>(() => _ = client.Length);
            Assert.Throws<NotSupportedException>(() => _ = client.Position);
            Assert.Throws<NotSupportedException>(() => client.Seek(0, SeekOrigin.Begin));
            Assert.Throws<NotSupportedException>(() => client.SetLength(0));
        }
    }
}
