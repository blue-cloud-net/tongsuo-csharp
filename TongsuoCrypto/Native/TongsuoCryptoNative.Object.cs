namespace TongsuoCrypto.Native;

/// <summary>
/// 铜锁(Tongsuo)加密算法相关的P/Invoke接口定义 - MessageDigest 部分
/// </summary>
internal static partial class TongsuoCryptoNative
{


    [LibraryImport(LibraryName)]
    public static partial IntPtr OBJ_nid2ln(int type);

    [LibraryImport(LibraryName)]
    public static partial IntPtr OBJ_nid2sn(int type);

    public delegate void ObjectNameHandler(IntPtr name, IntPtr arg);
    [LibraryImport(LibraryName)]
    public static partial void OBJ_NAME_do_all(int type, ObjectNameHandler fn, IntPtr arg);

    [LibraryImport(LibraryName)]
    public static partial void OBJ_NAME_do_all_sorted(int type, ObjectNameHandler fn, IntPtr arg);
}