namespace TongsuoCrypto.Library.Native;

/// <summary>
/// 铜锁(Tongsuo)加密算法相关的P/Invoke接口定义 - 版本部分
/// </summary>
public static partial class TongsuoCryptoNative
{
    [LibraryImport(LibraryName)]
    public static partial IntPtr OpenSSL_version(int type);

    [LibraryImport(LibraryName)]
    public static partial uint OpenSSL_version_num();

    [LibraryImport(LibraryName)]
    public static partial uint Tongsuo_version_num();
}
