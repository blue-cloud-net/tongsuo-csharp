using System.Net.Sockets;
using TongsuoCrypto.Core.Ssl;

namespace TongsuoCrypto.Crypto.Ssl;

/// <summary>
/// 基于铜锁 TLS/NTLS 连接的 <see cref="Stream"/> 实现，提供加密数据读写能力。
/// <para>
/// 使用 <see cref="TlsClient"/> 或 <see cref="TlsServer"/> 的 <c>ConnectAsync</c> / <c>AcceptAsync</c>
/// 方法获取 <see cref="TlsStream"/> 实例，不应直接构造。
/// </para>
/// </summary>
public sealed class TlsStream : Stream
{
    private readonly SslConnection _ssl;
    private readonly Socket _socket;
    private bool _disposed;

    internal TlsStream(SslConnection ssl, Socket socket)
    {
        _ssl = ssl;
        _socket = socket;
    }

    public override bool CanRead => true;
    public override bool CanWrite => true;
    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush() { /* TLS 无需主动 flush */ }

    // ---- 同步读写 ----

    public override int Read(byte[] buffer, int offset, int count)
        => _ssl.Read(buffer.AsSpan(offset, count));

    public override void Write(byte[] buffer, int offset, int count)
        => _ssl.Write(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer) => _ssl.Read(buffer);

    public override void Write(ReadOnlySpan<byte> buffer) => _ssl.Write(buffer);

    // ---- 异步读写（委托给线程池以避免阻塞 IO 线程）----

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => Task.Run(() => _ssl.Read(buffer.AsSpan(offset, count)), cancellationToken);

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        => new(Task.Run(() => _ssl.Read(buffer.Span), cancellationToken));

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        => Task.Run(() => _ssl.Write(buffer.AsSpan(offset, count)), cancellationToken);

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        => new(Task.Run(() => _ssl.Write(buffer.Span), cancellationToken));

    // ---- Seek（不支持）----

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    // ---- Dispose ----

    protected override void Dispose(bool disposing)
    {
        if (!_disposed)
        {
            if (disposing)
            {
                try { _ssl.Shutdown(); } catch { /* 忽略关闭阶段异常 */ }
                _ssl.Dispose();
                _socket.Dispose();
            }
            _disposed = true;
        }
        base.Dispose(disposing);
    }
}
