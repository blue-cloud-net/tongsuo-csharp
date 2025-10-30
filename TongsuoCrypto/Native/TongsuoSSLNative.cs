using System;
using System.Runtime.InteropServices;

namespace TongsuoCrypto.Library.Native
{
    /// <summary>
    /// 铜锁(Tongsuo) SSL/TLS 相关的P/Invoke接口定义 - 主入口
    /// </summary>
    public static partial class TongsuoSslNative
    {
        /// <summary>
        /// 动态链接库名称
        /// 根据系统选择不同的动态库名称
        /// </summary>
#if WINDOWS
        private const string LibraryName = "libssl.dll";
#elif MACOS
        private const string LibraryName = "libssl.dylib";  
#else
        private const string LibraryName = "/opt/tongsuo/lib64/libssl.so";
#endif
    }
}
