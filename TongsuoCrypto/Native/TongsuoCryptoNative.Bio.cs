namespace TongsuoCrypto.Native;

/// <summary>
/// 铜锁(Tongsuo) BIO 相关的 P/Invoke 接口定义
/// </summary>
internal static partial class TongsuoCryptoNative
{
    #region BIO 控制命令常量

    /// <summary>BIO_CTRL_INFO：获取内存 BIO 的当前数据指针和长度</summary>
    internal const int BioCmdGetMemData = 3;

    #endregion

    #region BIO 方法类型

    /// <summary>
    /// 返回内存 BIO 方法（BIO_s_mem）。
    /// 返回的指针为静态对象，无需释放。
    /// </summary>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr BIO_s_mem();

    #endregion

    #region BIO 生命周期管理

    /// <summary>
    /// 创建新的 BIO 对象（BIO_new）。
    /// </summary>
    /// <param name="type">BIO 方法类型指针（如 <see cref="BIO_s_mem"/> 的返回值）</param>
    /// <returns>成功返回 BIO 指针，失败返回 IntPtr.Zero</returns>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr BIO_new(IntPtr type);

    /// <summary>
    /// 用指定只读缓冲区创建内存 BIO（BIO_new_mem_buf）。
    /// 返回的 BIO 不拥有缓冲区，调用方必须确保缓冲区在 BIO 使用期间有效。
    /// </summary>
    /// <param name="buf">只读数据缓冲区</param>
    /// <param name="len">缓冲区长度，传 -1 表示以 null 结尾的字符串</param>
    /// <returns>成功返回 BIO 指针，失败返回 IntPtr.Zero</returns>
    [LibraryImport(LibraryName)]
    internal static partial IntPtr BIO_new_mem_buf(ReadOnlySpan<byte> buf, int len);

    /// <summary>
    /// 释放 BIO 对象（BIO_free）。
    /// </summary>
    /// <param name="bio">要释放的 BIO 指针</param>
    /// <returns>成功返回 1，失败返回 0</returns>
    [LibraryImport(LibraryName)]
    internal static partial int BIO_free(IntPtr bio);

    #endregion

    #region BIO 读写操作

    /// <summary>
    /// 向 BIO 写入数据（BIO_write）。
    /// </summary>
    /// <param name="bio">BIO 指针</param>
    /// <param name="data">待写入数据</param>
    /// <param name="len">写入字节数</param>
    /// <returns>成功写入的字节数；失败返回 0 或负数</returns>
    [LibraryImport(LibraryName)]
    internal static partial int BIO_write(IntPtr bio, ReadOnlySpan<byte> data, int len);

    /// <summary>
    /// 从 BIO 读取数据（BIO_read）。
    /// </summary>
    /// <param name="bio">BIO 指针</param>
    /// <param name="data">接收数据的缓冲区</param>
    /// <param name="len">最大读取字节数</param>
    /// <returns>实际读取的字节数；失败返回 0 或负数；EOF 返回 -1</returns>
    [LibraryImport(LibraryName)]
    internal static partial int BIO_read(IntPtr bio, Span<byte> data, int len);

    #endregion

    #region BIO 控制操作

    /// <summary>
    /// BIO 通用控制函数（BIO_ctrl）。
    /// 用于获取内存 BIO 的数据指针（<see cref="BioCmdGetMemData"/>）等操作。
    /// </summary>
    /// <param name="bio">BIO 指针</param>
    /// <param name="cmd">控制命令（见 BIO_CTRL_* 常量）</param>
    /// <param name="larg">整数参数，含义由 cmd 决定</param>
    /// <param name="parg">指针参数，含义由 cmd 决定</param>
    /// <returns>操作结果，含义由 cmd 决定</returns>
    [LibraryImport(LibraryName)]
    internal static unsafe partial nint BIO_ctrl(IntPtr bio, int cmd, nint larg, void* parg);

    #endregion
}
