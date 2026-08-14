namespace TongsuoCrypto.Core.Crypto;

/// <summary>
/// 内存 BIO 的托管包装（基于 BIO_s_mem）。
/// 用于在内存中读写 PEM/DER 数据，避免依赖文件系统。
/// 使用完毕后必须 <see cref="BaseWapper.Dispose"/>。
/// </summary>
public class Bio : BaseWapper
{
    /// <summary>
    /// 创建一个空的可写内存 BIO（BIO_new(BIO_s_mem())）。
    /// </summary>
    /// <exception cref="OpenSSLCryptoException">创建失败时抛出</exception>
    public Bio()
        : base(CreateMemBio(), true)
    {
    }

    private Bio(IntPtr ptr, bool takeOwnership)
        : base(ptr, takeOwnership)
    {
    }

    private static IntPtr CreateMemBio()
    {
        var ptr = TongsuoCryptoNative.BIO_new(TongsuoCryptoNative.BIO_s_mem());
        if (ptr == IntPtr.Zero)
            throw new OpenSSLCryptoException("BIO_new(BIO_s_mem()) 失败：无法创建内存 BIO。");
        return ptr;
    }

    /// <summary>
    /// 从只读字节数组创建内存 BIO，将数据复制进去（BIO_new + BIO_write）。
    /// 使用 BIO_write 复制而非 BIO_new_mem_buf，确保 BIO 不持有对原始缓冲区的悬空指针。
    /// </summary>
    /// <param name="data">只读数据</param>
    /// <returns>内存 BIO（已包含 data 的副本）</returns>
    /// <exception cref="OpenSSLCryptoException">创建或写入失败时抛出</exception>
    public static Bio FromReadOnlyMemory(ReadOnlySpan<byte> data)
    {
        var bio = new Bio();
        bio.Write(data);
        return bio;
    }

    /// <summary>
    /// 从字符串（PEM 文本）创建只读内存 BIO。
    /// </summary>
    /// <param name="pem">PEM 格式文本</param>
    public static Bio FromPemString(string pem)
    {
        var bytes = Encoding.ASCII.GetBytes(pem);
        return FromReadOnlyMemory(bytes);
    }

    /// <summary>
    /// 向 BIO 写入数据。
    /// </summary>
    /// <param name="data">待写入数据</param>
    /// <exception cref="OpenSSLCryptoException">写入失败时抛出</exception>
    public void Write(ReadOnlySpan<byte> data)
    {
        var written = TongsuoCryptoNative.BIO_write(Handle, data, data.Length);
        if (written <= 0)
            throw new OpenSSLCryptoException("BIO_write 失败。", written);
    }

    /// <summary>
    /// 从 BIO 读取数据。
    /// </summary>
    /// <param name="buffer">接收数据的缓冲区</param>
    /// <returns>实际读取的字节数，EOF 返回 0</returns>
    /// <exception cref="OpenSSLCryptoException">读取错误时抛出</exception>
    public int Read(Span<byte> buffer)
    {
        var read = TongsuoCryptoNative.BIO_read(Handle, buffer, buffer.Length);
        if (read < 0)
            throw new OpenSSLCryptoException("BIO_read 失败。", read);
        return read;
    }

    /// <summary>
    /// 获取内存 BIO 的当前全部数据副本。
    /// 适用于 BIO 写操作完成后，将结果取出。
    /// </summary>
    /// <returns>内存 BIO 中的所有字节</returns>
    public byte[] GetMemData()
    {
        unsafe
        {
            byte* dataPtr = null;
            var len = (int)TongsuoCryptoNative.BIO_ctrl(Handle, TongsuoCryptoNative.BioCmdGetMemData, 0, &dataPtr);
            if (len <= 0 || dataPtr == null)
                return [];
            var result = new byte[len];
            new ReadOnlySpan<byte>(dataPtr, len).CopyTo(result);
            return result;
        }
    }

    /// <summary>
    /// 获取内存 BIO 的当前内容并以 ASCII 字符串返回（用于 PEM 输出）。
    /// </summary>
    public string GetPemString()
        => Encoding.ASCII.GetString(GetMemData());

    protected override void OnDispose()
        => TongsuoCryptoNative.BIO_free(Handle);
}
